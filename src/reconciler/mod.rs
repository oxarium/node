//! The reconciler: a level-triggered loop that converges the node to the
//! desired state.
//!
//! Every pass observes the runtime (`list`), compares it with the desired
//! state and takes the next step for each instance. Nothing is remembered
//! between passes that cannot be recomputed from the runtime, except crash
//! backoff timers, health-check counters and the restart counter
//! (persisted). A pass runs when the desired state changes, a task exits,
//! a pull or health check finishes, a timer is due, and at least every
//! `resync_interval`.
//!
//! Rules:
//! * Only containers carrying the ownership labels are considered (the
//!   runtime driver filters); everything else on the host is invisible.
//! * An agent restart adopts running containers: nothing is restarted.
//! * A changed generation is replaced make-before-break: the new container
//!   is started and the old one removed once the new one runs (or failed
//!   permanently).
//! * Instances not listed are stopped and removed with their network.
//! * Crashes restart with exponential backoff (1 s → 5 min, reset after
//!   a minute of stable running); failed health checks restart the task.
//! * Operations run at most once per id ([`operations::OperationLog`]).

pub mod operations;
pub mod support;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use self::operations::OperationLog;
use crate::backoff::Backoff;
use crate::network::NetworkDriver;
use crate::protocol::types::{InstanceReport, InstanceState, OperationReport};
use crate::runtime::{CreateRequest, ObservedWorkload, RuntimeDriver, RuntimeError, TaskStatus, WorkloadKey};
use crate::state::StateDir;
use crate::validate::{DesiredInstance, DesiredState, ImageRef, NetworkConfig, OperationKind, RunState};

const STABLE_RUN: Duration = Duration::from_secs(60);
const CRASH_BACKOFF_MIN: Duration = Duration::from_secs(1);
const CRASH_BACKOFF_MAX: Duration = Duration::from_secs(300);
const PULL_BACKOFF_MAX: Duration = Duration::from_secs(300);
const IMAGE_GC_INTERVAL: Duration = Duration::from_secs(600);
const LOG_CAP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct Settings {
    pub run_dir: PathBuf,
    pub log_dir: PathBuf,
    pub stop_timeout: Duration,
    pub pids_limit: u32,
    pub instance_dns: Vec<Ipv4Addr>,
    pub max_log_bytes: u64,
    pub resync_interval: Duration,
}

/// What the agent reports about the node (published after every pass).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeStatus {
    pub observed_generation: u64,
    pub instances: Vec<InstanceReport>,
    pub operations: Vec<OperationReport>,
    pub network_error: Option<String>,
    pub runtime_error: Option<String>,
}

#[derive(Debug)]
enum Event {
    Pulled { image: ImageRef, result: Result<(), RuntimeError> },
    Health { instance_id: String, generation: u64, epoch: u64, result: Result<(), String> },
}

struct PullState {
    in_flight: bool,
    last_error: Option<String>,
    retry_at: Option<Instant>,
    backoff: Backoff,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedInstance {
    generation: u64,
    restarts: u32,
}

#[derive(Default)]
struct Health {
    /// Incremented on every (re)start so late results of a previous task
    /// are ignored.
    epoch: u64,
    failures: u32,
    next_at: Option<Instant>,
    in_flight: bool,
    restart_due: bool,
    last_error: Option<String>,
}

/// Bookkeeping for one instance at its current generation.
struct Tracker {
    generation: u64,
    state: InstanceState,
    message: Option<String>,
    restarts: u32,
    started_at: Option<OffsetDateTime>,
    healthy: Option<bool>,
    address: Option<Ipv4Addr>,
    /// The current generation reached `running` at least once.
    ever_running: bool,
    running_since: Option<Instant>,
    /// Failed in a way that cannot change until the generation does.
    permanent: bool,
    backoff: Backoff,
    retry_at: Option<Instant>,
    /// pid of the task whose exit was already handled.
    handled_exit: Option<u32>,
    last_pid: Option<u32>,
    health: Health,
}

impl Tracker {
    fn new(generation: u64, restarts: u32) -> Self {
        Self {
            generation,
            state: InstanceState::Pending,
            message: None,
            restarts,
            started_at: None,
            healthy: None,
            address: None,
            ever_running: false,
            running_since: None,
            permanent: false,
            backoff: Backoff::new(CRASH_BACKOFF_MIN, CRASH_BACKOFF_MAX),
            retry_at: None,
            handled_exit: None,
            last_pid: None,
            health: Health::default(),
        }
    }

    fn set(&mut self, state: InstanceState, message: Option<String>) {
        self.state = state;
        self.message = message;
    }

    fn fail(&mut self, message: String, permanent: bool) {
        self.state = InstanceState::Failed;
        self.message = Some(message);
        self.healthy = None;
        if permanent {
            self.permanent = true;
            self.retry_at = None;
        } else {
            self.retry_at = Some(Instant::now() + self.backoff.next_delay());
        }
    }

    fn waiting(&self) -> bool {
        self.retry_at.is_some_and(|at| at > Instant::now())
    }

    fn report(&self, id: &str) -> InstanceReport {
        InstanceReport {
            id: id.to_owned(),
            generation: self.generation,
            state: self.state,
            message: self.message.clone(),
            restarts: self.restarts,
            started_at: if self.state == InstanceState::Running { self.started_at } else { None },
            healthy: if self.state == InstanceState::Running { self.healthy } else { None },
            address: self.address.map(|a| a.to_string()),
        }
    }
}

pub struct Reconciler<R, N> {
    runtime: Arc<R>,
    network: Arc<N>,
    settings: Settings,
    state: StateDir,
    ops: OperationLog,
    desired: Arc<DesiredState>,
    desired_rx: watch::Receiver<Option<Arc<DesiredState>>>,
    status_tx: watch::Sender<NodeStatus>,
    events_tx: mpsc::Sender<Event>,
    events_rx: mpsc::Receiver<Event>,
    trackers: BTreeMap<String, Tracker>,
    persisted: BTreeMap<String, PersistedInstance>,
    pulls: HashMap<ImageRef, PullState>,
    applied_network: Option<NetworkConfig>,
    network_error: Option<String>,
    runtime_error: Option<String>,
    last_network_apply: Option<Instant>,
    last_gc: Option<Instant>,
    last_log_cap: Option<Instant>,
    observed_generation: u64,
}

impl<R: RuntimeDriver, N: NetworkDriver> Reconciler<R, N> {
    pub fn new(
        runtime: Arc<R>,
        network: Arc<N>,
        settings: Settings,
        state: StateDir,
        desired_rx: watch::Receiver<Option<Arc<DesiredState>>>,
        status_tx: watch::Sender<NodeStatus>,
    ) -> std::io::Result<Self> {
        let ops = OperationLog::load(state.clone())?;
        let persisted = match state.read_json_opt(&state.runtime_path()) {
            Ok(p) => p.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(error = %e, "ignoring unreadable runtime.json");
                BTreeMap::new()
            }
        };
        let desired = desired_rx.borrow().clone().unwrap_or_else(|| Arc::new(DesiredState::empty()));
        let (events_tx, events_rx) = mpsc::channel(256);
        Ok(Self {
            runtime,
            network,
            settings,
            state,
            ops,
            desired,
            desired_rx,
            status_tx,
            events_tx,
            events_rx,
            trackers: BTreeMap::new(),
            persisted,
            pulls: HashMap::new(),
            applied_network: None,
            network_error: None,
            runtime_error: None,
            last_network_apply: None,
            last_gc: None,
            last_log_cap: None,
            observed_generation: 0,
        })
    }

    /// Runs until the desired-state sender is dropped. Nothing is touched
    /// before a desired state is known (from the cache or the control
    /// plane): an unknown state never removes workloads.
    pub async fn run(mut self) {
        let Ok(first) = self.desired_rx.wait_for(Option::is_some).await.map(|d| d.clone()) else { return };
        if let Some(first) = first {
            self.desired = first;
        }
        let mut exits = self.runtime.watch_exits();
        loop {
            self.pass().await;
            let wake = self.next_wake();
            tokio::select! {
                changed = self.desired_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if let Some(desired) = self.desired_rx.borrow_and_update().clone() {
                        self.desired = desired;
                    }
                }
                Some(event) = self.events_rx.recv() => self.handle_event(event),
                Some(()) = async {
                    match exits.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {}
                () = tokio::time::sleep_until(wake) => {}
            }
            // Coalesce bursts (several exits, results) into one pass.
            while let Ok(event) = self.events_rx.try_recv() {
                self.handle_event(event);
            }
        }
    }

    fn next_wake(&self) -> Instant {
        let mut wake = Instant::now() + self.settings.resync_interval;
        for t in self.trackers.values() {
            if let Some(at) = t.retry_at {
                wake = wake.min(at);
            }
            if let Some(at) = t.health.next_at
                && !t.health.in_flight
            {
                wake = wake.min(at);
            }
        }
        for p in self.pulls.values() {
            if let Some(at) = p.retry_at
                && !p.in_flight
            {
                wake = wake.min(at);
            }
        }
        wake.max(Instant::now() + Duration::from_millis(50))
    }

    fn handle_event(&mut self, event: Event) {
        match event {
            Event::Pulled { image, result } => match result {
                Ok(()) => {
                    tracing::info!(image = %image, "image pulled");
                    self.pulls.remove(&image);
                }
                Err(e) => {
                    tracing::warn!(image = %image, error = %e, "image pull failed");
                    if let Some(p) = self.pulls.get_mut(&image) {
                        p.in_flight = false;
                        p.retry_at = Some(Instant::now() + p.backoff.next_delay());
                        p.last_error = Some(e.to_string());
                    }
                }
            },
            Event::Health { instance_id, generation, epoch, result } => {
                let Some(t) = self.trackers.get_mut(&instance_id) else { return };
                if t.generation != generation || t.health.epoch != epoch {
                    return;
                }
                t.health.in_flight = false;
                let interval = self
                    .desired
                    .instances
                    .iter()
                    .find(|d| d.id == instance_id)
                    .and_then(|d| d.spec.health.as_ref())
                    .map_or(Duration::from_secs(10), |h| Duration::from_secs(u64::from(h.interval_s)));
                t.health.next_at = Some(Instant::now() + interval);
                match result {
                    Ok(()) => {
                        t.health.failures = 0;
                        t.health.last_error = None;
                        t.healthy = Some(true);
                    }
                    Err(e) => {
                        t.health.failures += 1;
                        let threshold = self
                            .desired
                            .instances
                            .iter()
                            .find(|d| d.id == instance_id)
                            .and_then(|d| d.spec.health.as_ref())
                            .map_or(3, |h| h.failure_threshold.max(1));
                        tracing::info!(instance = %instance_id, failures = t.health.failures, error = %e, "health check failed");
                        if t.health.failures >= threshold {
                            t.healthy = Some(false);
                            t.health.restart_due = true;
                        }
                        t.health.last_error = Some(e);
                    }
                }
            }
        }
    }

    /// One convergence pass.
    pub async fn pass(&mut self) {
        let desired = self.desired.clone();
        self.apply_network(&desired).await;

        let observed = match self.runtime.list().await {
            Ok(list) => {
                if self.runtime_error.take().is_some() {
                    tracing::info!("container runtime reachable again");
                }
                list
            }
            Err(e) => {
                if self.runtime_error.is_none() {
                    tracing::error!(error = %e, "container runtime unavailable; instances are left as they are");
                }
                self.runtime_error = Some(e.to_string());
                self.publish();
                return;
            }
        };
        let mut by_instance: HashMap<String, Vec<ObservedWorkload>> = HashMap::new();
        for w in observed {
            by_instance.entry(w.key.instance_id.clone()).or_default().push(w);
        }

        // Addresses in use (labels of every owned container).
        let mut used: HashSet<Ipv4Addr> = by_instance.values().flatten().filter_map(|w| w.address).collect();

        // Listed instances.
        let mut listed: HashSet<&str> = HashSet::new();
        for d in &desired.instances {
            listed.insert(d.id.as_str());
            let workloads = by_instance.remove(&d.id).unwrap_or_default();
            self.converge(d, workloads, &mut used).await;
        }
        for r in &desired.rejected {
            listed.insert(r.id.as_str());
            let workloads = by_instance.remove(&r.id).unwrap_or_default();
            self.remove_all(&workloads).await;
            let restarts = self.restarts_of(&r.id, r.generation);
            let t = self.trackers.entry(r.id.clone()).or_insert_with(|| Tracker::new(r.generation, restarts));
            if t.generation != r.generation {
                *t = Tracker::new(r.generation, 0);
            }
            t.fail(r.message.clone(), true);
        }

        // Not listed: stop and remove.
        let orphans: Vec<ObservedWorkload> = by_instance.into_values().flatten().collect();
        if !orphans.is_empty() {
            for w in &orphans {
                tracing::info!(instance = %w.key.instance_id, generation = w.key.generation, "removing instance that is no longer desired");
            }
            self.remove_all(&orphans).await;
        }
        self.trackers.retain(|id, _| listed.contains(id.as_str()));
        let before = self.persisted.len();
        self.persisted.retain(|id, _| listed.contains(id.as_str()));
        if self.persisted.len() != before {
            self.save_persisted();
        }

        self.run_operations(&desired).await;
        self.schedule_health_checks(&desired);
        self.restart_unhealthy(&desired).await;
        self.housekeeping(&desired).await;
        self.observed_generation = desired.generation;
        self.publish();
    }

    async fn apply_network(&mut self, desired: &DesiredState) {
        if let Some(e) = &desired.network_error {
            self.network_error = Some(e.clone());
        }
        let Some(config) = desired.network.as_ref() else { return };
        let changed = self.applied_network.as_ref() != Some(config);
        let stale = self.last_network_apply.is_none_or(|at| at.elapsed() >= self.settings.resync_interval);
        if !changed && !stale && self.network_error.is_none() {
            return;
        }
        self.last_network_apply = Some(Instant::now());
        match self.network.apply(config).await {
            Ok(()) => {
                if changed {
                    tracing::info!(subnet = %config.instance_subnet, peers = config.peers.len(), "network converged");
                }
                self.applied_network = Some(config.clone());
                self.network_error = desired.network_error.clone();
            }
            Err(e) => {
                if self.network_error.as_deref() != Some(e.0.as_str()) {
                    tracing::error!(error = %e, "cannot converge the node network");
                }
                self.network_error = Some(e.0);
            }
        }
    }

    fn restarts_of(&self, id: &str, generation: u64) -> u32 {
        self.persisted.get(id).filter(|p| p.generation == generation).map_or(0, |p| p.restarts)
    }

    fn save_persisted(&self) {
        if let Err(e) = self.state.write_json(&self.state.runtime_path(), &self.persisted) {
            tracing::warn!(error = %e, "cannot persist runtime.json");
        }
    }

    fn count_restart(&mut self, id: &str) {
        let Some(t) = self.trackers.get_mut(id) else { return };
        t.restarts = t.restarts.saturating_add(1);
        self.persisted.insert(id.to_owned(), PersistedInstance { generation: t.generation, restarts: t.restarts });
        self.save_persisted();
    }

    async fn converge(&mut self, d: &DesiredInstance, workloads: Vec<ObservedWorkload>, used: &mut HashSet<Ipv4Addr>) {
        let restarts = self.restarts_of(&d.id, d.generation);
        let tracker = self.trackers.entry(d.id.clone()).or_insert_with(|| Tracker::new(d.generation, restarts));
        if tracker.generation != d.generation {
            tracing::info!(instance = %d.id, from = tracker.generation, to = d.generation, "generation changed");
            *tracker = Tracker::new(d.generation, restarts);
        }
        let (current, older): (Vec<ObservedWorkload>, Vec<ObservedWorkload>) =
            workloads.into_iter().partition(|w| w.key.generation == d.generation);
        let current = current.into_iter().next();

        if d.desired == RunState::Stopped {
            self.remove_all(&older).await;
            self.converge_stopped(d, current).await;
            return;
        }

        if !self.runtime.sandbox_available(d.spec.sandbox) {
            if let Some(t) = self.trackers.get_mut(&d.id)
                && !t.permanent
            {
                tracing::warn!(instance = %d.id, sandbox = d.spec.sandbox.as_str(), "sandbox runtime is not installed");
                t.fail("sandbox_unavailable".to_owned(), true);
            }
            self.remove_all(&older).await;
            if let Some(c) = current {
                self.remove_all(std::slice::from_ref(&c)).await;
            }
            return;
        }

        match current {
            Some(c) if c.is_running() => self.converge_running(d, &c),
            Some(c) => self.converge_not_running(d, &c).await,
            None => self.converge_absent(d, used).await,
        }

        // Make-before-break: retire older generations once the new one ran
        // (or can never run).
        let retire = self.trackers.get(&d.id).is_some_and(|t| t.ever_running || t.permanent);
        if retire && !older.is_empty() {
            for w in &older {
                tracing::info!(instance = %d.id, generation = w.key.generation, "retiring previous generation");
            }
            self.remove_all(&older).await;
        }
    }

    async fn converge_stopped(&mut self, d: &DesiredInstance, current: Option<ObservedWorkload>) {
        let Some(c) = current else {
            if let Some(t) = self.trackers.get_mut(&d.id) {
                t.set(InstanceState::Stopped, None);
                t.healthy = None;
                t.started_at = None;
            }
            return;
        };
        if let Some(t) = self.trackers.get_mut(&d.id) {
            t.address = c.address;
            t.healthy = None;
        }
        if c.task.is_some() {
            if let Some(t) = self.trackers.get_mut(&d.id) {
                t.set(InstanceState::Stopping, None);
            }
            self.publish();
            tracing::info!(instance = %d.id, "stopping instance (desired state: stopped)");
            if let Err(e) = self.runtime.stop(&c.container_id, self.settings.stop_timeout).await {
                if let Some(t) = self.trackers.get_mut(&d.id) {
                    t.set(InstanceState::Failed, Some(format!("stop failed: {e}")));
                }
                return;
            }
        }
        if let Some(t) = self.trackers.get_mut(&d.id) {
            t.set(InstanceState::Stopped, None);
            t.started_at = None;
            t.running_since = None;
        }
    }

    fn converge_running(&mut self, d: &DesiredInstance, c: &ObservedWorkload) {
        let Some(t) = self.trackers.get_mut(&d.id) else { return };
        let pid = c.task.as_ref().map(|task| task.pid);
        if t.last_pid != pid || t.started_at.is_none() {
            // Adopted after an agent restart, or started by this agent.
            t.last_pid = pid;
            t.started_at = pid.and_then(crate::metrics::process_start_time).or(t.started_at);
            if t.running_since.is_none() {
                t.running_since = Some(Instant::now());
            }
            if t.health.next_at.is_none() {
                t.health = Health { epoch: t.health.epoch.wrapping_add(1), ..Health::default() };
            }
        }
        if t.state != InstanceState::Running {
            tracing::info!(instance = %d.id, generation = d.generation, address = ?c.address, "instance running");
        }
        t.set(InstanceState::Running, None);
        if t.healthy == Some(false) {
            t.message = t.health.last_error.clone().map(|e| format!("health check failing: {e}"));
        }
        t.address = c.address;
        t.ever_running = true;
        t.retry_at = None;
        if t.running_since.is_some_and(|s| s.elapsed() >= STABLE_RUN) {
            t.backoff.reset();
        }
    }

    async fn converge_not_running(&mut self, d: &DesiredInstance, c: &ObservedWorkload) {
        let Some(t) = self.trackers.get_mut(&d.id) else { return };
        t.address = c.address;
        t.healthy = None;
        t.running_since = None;
        if t.health.next_at.is_some() || t.health.in_flight {
            t.health = Health { epoch: t.health.epoch.wrapping_add(1), ..Health::default() };
        }
        if t.permanent {
            return;
        }
        // A task that exited on its own (crash or normal exit).
        if let Some(task) = &c.task
            && let TaskStatus::Stopped { exit_code } = task.status
            && t.handled_exit != Some(task.pid)
        {
            t.handled_exit = Some(task.pid);
            let delay = t.backoff.next_delay();
            t.retry_at = Some(Instant::now() + delay);
            let message = format!("exited with code {exit_code}; restarting in {}s", delay.as_secs().max(1));
            tracing::warn!(instance = %d.id, exit_code, "instance exited; restarting with backoff");
            t.set(InstanceState::Failed, Some(message));
            t.started_at = None;
            return;
        }
        if t.waiting() {
            return;
        }
        let crashed = matches!(c.task.as_ref().map(|x| x.status), Some(TaskStatus::Stopped { .. }));
        let Some(address) = c.address else {
            // Created by us but missing its address label: recreate.
            self.remove_all(std::slice::from_ref(c)).await;
            return;
        };
        if self.start_workload(d, &c.container_id, address).await && crashed {
            self.count_restart(&d.id);
        }
    }

    async fn converge_absent(&mut self, d: &DesiredInstance, used: &mut HashSet<Ipv4Addr>) {
        let Some(t) = self.trackers.get_mut(&d.id) else { return };
        if t.permanent || t.waiting() {
            return;
        }
        // Image.
        if let Some(p) = self.pulls.get(&d.spec.image) {
            if p.in_flight {
                t.set(InstanceState::Pulling, None);
                return;
            }
            if p.retry_at.is_some_and(|at| at > Instant::now()) {
                let message = p.last_error.clone().unwrap_or_default();
                t.set(InstanceState::Failed, Some(format!("image pull failed: {message}")));
                return;
            }
        }
        match self.runtime.image_ready(&d.spec.image).await {
            Ok(true) => {}
            Ok(false) => {
                t.set(InstanceState::Pulling, None);
                self.start_pull(&d.spec.image);
                return;
            }
            Err(e) => {
                t.fail(format!("image: {e}"), false);
                return;
            }
        }
        // Network.
        let Some(subnet) = self.applied_network.as_ref().map(|n| n.instance_subnet) else {
            let message = match &self.network_error {
                Some(e) => format!("waiting for the node network: {e}"),
                None => "waiting for the node network configuration".to_owned(),
            };
            t.set(InstanceState::Pending, Some(message));
            return;
        };
        let Some(address) = support::allocate_address(&subnet, used) else {
            t.fail(format!("no free address in {subnet}"), false);
            return;
        };
        used.insert(address);
        t.set(InstanceState::Starting, None);
        t.address = Some(address);

        let key = WorkloadKey::new(d.id.clone(), d.generation);
        let container_id = key.container_id();
        let etc_dir = support::etc_dir(&self.settings.run_dir, &container_id);
        if let Err(e) = self.network.attach(&container_id, address).await {
            if let Some(t) = self.trackers.get_mut(&d.id) {
                t.fail(format!("network attach failed: {e}"), false);
            }
            return;
        }
        if let Err(e) = support::write_etc_files(&etc_dir, &container_id, address, &self.settings.instance_dns) {
            self.abandon(&d.id, &container_id, address, format!("cannot write instance files: {e}"), false).await;
            return;
        }
        let request = CreateRequest {
            key,
            spec: d.spec.clone(),
            spec_hash: spec_hash(d),
            address,
            netns_path: self.network.netns_path(&container_id),
            hostname: container_id.clone(),
            etc_dir,
            pids_limit: self.settings.pids_limit,
        };
        tracing::info!(instance = %d.id, generation = d.generation, %address, image = %d.spec.image, "creating instance");
        if let Err(e) = self.runtime.create(&request).await {
            let permanent = e.is_permanent();
            self.abandon(&d.id, &container_id, address, format!("create failed: {e}"), permanent).await;
            return;
        }
        self.start_workload(d, &container_id, address).await;
    }

    /// Undoes a half-created instance so its address is free again.
    async fn abandon(&mut self, id: &str, container_id: &str, address: Ipv4Addr, message: String, permanent: bool) {
        tracing::warn!(instance = id, error = %message, "instance could not be created");
        if let Err(e) = self.runtime.remove(container_id, self.settings.stop_timeout).await {
            tracing::warn!(container = container_id, error = %e, "cleanup of a failed create");
        }
        if let Err(e) = self.network.detach(container_id, Some(address)).await {
            tracing::warn!(container = container_id, error = %e, "network cleanup of a failed create");
        }
        support::remove_etc_files(&support::etc_dir(&self.settings.run_dir, container_id));
        if let Some(t) = self.trackers.get_mut(id) {
            t.fail(message, permanent);
            t.address = None;
        }
    }

    /// Ensures network and files, then starts the task. Returns whether it
    /// is running.
    async fn start_workload(&mut self, d: &DesiredInstance, container_id: &str, address: Ipv4Addr) -> bool {
        if let Some(t) = self.trackers.get_mut(&d.id) {
            t.set(InstanceState::Starting, None);
        }
        let prepared = async {
            self.network.attach(container_id, address).await.map_err(|e| format!("network attach failed: {e}"))?;
            support::write_etc_files(
                &support::etc_dir(&self.settings.run_dir, container_id),
                container_id,
                address,
                &self.settings.instance_dns,
            )
            .map_err(|e| format!("cannot write instance files: {e}"))
        }
        .await;
        let result = match prepared {
            Ok(()) => self.runtime.start(container_id).await.map_err(|e| (e.to_string(), e.is_permanent())),
            Err(e) => Err((e, false)),
        };
        let Some(t) = self.trackers.get_mut(&d.id) else { return false };
        match result {
            Ok(pid) => {
                t.last_pid = Some(pid);
                t.started_at = crate::metrics::process_start_time(pid).or_else(|| Some(OffsetDateTime::now_utc()));
                t.set(InstanceState::Running, None);
                t.address = Some(address);
                t.ever_running = true;
                t.running_since = Some(Instant::now());
                t.retry_at = None;
                t.health = Health { epoch: t.health.epoch.wrapping_add(1), ..Health::default() };
                t.healthy = None;
                tracing::info!(instance = %d.id, generation = d.generation, pid, "instance started");
                true
            }
            Err((message, permanent)) => {
                tracing::warn!(instance = %d.id, error = %message, "instance start failed");
                t.fail(format!("start failed: {message}"), permanent);
                false
            }
        }
    }

    fn start_pull(&mut self, image: &ImageRef) {
        let pull = self.pulls.entry(image.clone()).or_insert_with(|| PullState {
            in_flight: false,
            last_error: None,
            retry_at: None,
            backoff: Backoff::new(Duration::from_secs(2), PULL_BACKOFF_MAX),
        });
        if pull.in_flight {
            return;
        }
        pull.in_flight = true;
        tracing::info!(image = %image, "pulling image");
        let runtime = self.runtime.clone();
        let events = self.events_tx.clone();
        let image = image.clone();
        tokio::spawn(async move {
            let result = runtime.pull(&image).await;
            let _ = events.send(Event::Pulled { image, result }).await;
        });
    }

    /// Stops and removes workloads concurrently, with their network and
    /// files.
    async fn remove_all(&self, workloads: &[ObservedWorkload]) {
        let runtime = &self.runtime;
        let network = &self.network;
        let settings = &self.settings;
        join_all(workloads.iter().map(|w| remove_workload(runtime.as_ref(), network.as_ref(), settings, w))).await;
    }

    async fn run_operations(&mut self, desired: &DesiredState) {
        let listed: Vec<String> = desired.operations.iter().map(|o| o.id.clone()).collect();
        for op in &desired.operations {
            if self.ops.contains(&op.id) {
                continue;
            }
            let outcome: Result<serde_json::Value, String> = match &op.kind {
                OperationKind::Unsupported(kind) => {
                    tracing::warn!(operation = %op.id, kind = %kind, "unsupported operation");
                    Err("unsupported_operation".to_owned())
                }
                OperationKind::Invalid(message) => Err(format!("invalid_operation: {message}")),
                OperationKind::InstanceRestart { .. }
                    if op.deadline.is_some_and(|deadline| deadline < OffsetDateTime::now_utc()) =>
                {
                    Err("deadline_exceeded".to_owned())
                }
                OperationKind::InstanceRestart { instance_id } => {
                    // Recorded as running before anything happens: a crash
                    // in between makes it `failed`, never a second run.
                    if let Err(e) = self.ops.begin(&op.id) {
                        tracing::error!(operation = %op.id, error = %e, "cannot record operation; not running it");
                        continue;
                    }
                    self.publish();
                    self.restart_instance(desired, instance_id).await
                }
            };
            let (ok, message, result) = match outcome {
                Ok(result) => (true, None, result),
                Err(message) => (false, Some(message), serde_json::json!({})),
            };
            tracing::info!(operation = %op.id, ok, message = message.as_deref().unwrap_or(""), "operation finished");
            if let Err(e) = self.ops.finish(&op.id, ok, message, result) {
                tracing::error!(operation = %op.id, error = %e, "cannot record operation result");
            }
        }
        if let Err(e) = self.ops.prune(&listed) {
            tracing::warn!(error = %e, "cannot prune the operation log");
        }
    }

    async fn restart_instance(
        &mut self,
        desired: &DesiredState,
        instance_id: &str,
    ) -> Result<serde_json::Value, String> {
        let Some(d) = desired.instances.iter().find(|i| i.id == instance_id) else {
            return Err("instance_not_found".to_owned());
        };
        let running = self.trackers.get(instance_id).is_some_and(|t| t.state == InstanceState::Running);
        if d.desired != RunState::Running || !running {
            return Err("instance_not_running".to_owned());
        }
        let Some(address) = self.trackers.get(instance_id).and_then(|t| t.address) else {
            return Err("instance_not_running".to_owned());
        };
        let container_id = WorkloadKey::new(d.id.clone(), d.generation).container_id();
        tracing::info!(instance = instance_id, "restarting instance (operation)");
        self.runtime
            .stop(&container_id, self.settings.stop_timeout)
            .await
            .map_err(|e| format!("restart_failed: {e}"))?;
        if self.start_workload(d, &container_id, address).await {
            self.count_restart(instance_id);
            let started_at = self.trackers.get(instance_id).and_then(|t| t.started_at);
            Ok(
                serde_json::json!({ "started_at": started_at.and_then(|s| s.format(&time::format_description::well_known::Rfc3339).ok()) }),
            )
        } else {
            let message = self.trackers.get(instance_id).and_then(|t| t.message.clone()).unwrap_or_default();
            Err(format!("restart_failed: {message}"))
        }
    }

    fn schedule_health_checks(&mut self, desired: &DesiredState) {
        let now = Instant::now();
        for d in &desired.instances {
            let Some(health) = d.spec.health.as_ref() else { continue };
            let Some(t) = self.trackers.get_mut(&d.id) else { continue };
            if t.state != InstanceState::Running || t.generation != d.generation {
                continue;
            }
            let Some(address) = t.address else { continue };
            let interval = Duration::from_secs(u64::from(health.interval_s));
            let next_at = *t.health.next_at.get_or_insert(now + interval);
            if t.health.in_flight || next_at > now {
                continue;
            }
            t.health.in_flight = true;
            let events = self.events_tx.clone();
            let (instance_id, generation, epoch) = (d.id.clone(), d.generation, t.health.epoch);
            let (port, path) = (health.port, health.http_path.clone());
            let timeout = Duration::from_secs(u64::from(health.timeout_s.max(1)));
            tokio::spawn(async move {
                let result = support::http_check(address, port, &path, timeout).await;
                let _ = events.send(Event::Health { instance_id, generation, epoch, result }).await;
            });
        }
    }

    /// Restarts instances whose health checks failed `failure_threshold`
    /// times in a row.
    async fn restart_unhealthy(&mut self, desired: &DesiredState) {
        let due: Vec<String> =
            self.trackers.iter().filter(|(_, t)| t.health.restart_due).map(|(id, _)| id.clone()).collect();
        for id in due {
            let Some(d) = desired.instances.iter().find(|i| i.id == id) else { continue };
            let Some(address) = self.trackers.get(&id).and_then(|t| t.address) else { continue };
            let reason = self.trackers.get(&id).and_then(|t| t.health.last_error.clone()).unwrap_or_default();
            let container_id = WorkloadKey::new(d.id.clone(), d.generation).container_id();
            tracing::warn!(instance = %id, reason = %reason, "restarting instance after failed health checks");
            if let Err(e) = self.runtime.stop(&container_id, self.settings.stop_timeout).await {
                tracing::warn!(instance = %id, error = %e, "cannot stop unhealthy instance");
                continue;
            }
            if let Some(t) = self.trackers.get_mut(&id) {
                // Handled here: the exit of the stopped task is not a crash.
                t.handled_exit = t.last_pid;
                t.health.restart_due = false;
            }
            if self.start_workload(d, &container_id, address).await {
                self.count_restart(&id);
            }
        }
    }

    async fn housekeeping(&mut self, desired: &DesiredState) {
        let now = Instant::now();
        if self.last_log_cap.is_none_or(|at| now.duration_since(at) >= LOG_CAP_INTERVAL) {
            self.last_log_cap = Some(now);
            for d in &desired.instances {
                let cid = WorkloadKey::new(d.id.clone(), d.generation).container_id();
                support::cap_log(&self.settings.log_dir, &cid, self.settings.max_log_bytes);
            }
        }
        let pulls_idle = !self.pulls.values().any(|p| p.in_flight);
        if pulls_idle && self.last_gc.is_none_or(|at| now.duration_since(at) >= IMAGE_GC_INTERVAL) {
            self.last_gc = Some(now);
            let mut keep: HashSet<String> =
                desired.instances.iter().map(|d| d.spec.image.as_str().to_owned()).collect();
            if let Ok(list) = self.runtime.list().await {
                keep.extend(list.into_iter().map(|w| w.image));
            } else {
                return;
            }
            if let Err(e) = self.runtime.gc_images(&keep).await {
                tracing::warn!(error = %e, "image garbage collection failed");
            }
        }
    }

    fn publish(&self) {
        let desired = &self.desired;
        let mut instances = Vec::with_capacity(desired.instances.len() + desired.rejected.len());
        for d in &desired.instances {
            if let Some(t) = self.trackers.get(&d.id) {
                instances.push(t.report(&d.id));
            } else {
                instances.push(Tracker::new(d.generation, 0).report(&d.id));
            }
        }
        for r in &desired.rejected {
            let mut report = Tracker::new(r.generation, 0).report(&r.id);
            report.state = InstanceState::Failed;
            report.message = Some(r.message.clone());
            instances.push(report);
        }
        let listed: Vec<String> = desired.operations.iter().map(|o| o.id.clone()).collect();
        let status = NodeStatus {
            observed_generation: self.observed_generation,
            instances,
            operations: self.ops.reports(&listed),
            network_error: self.network_error.clone(),
            runtime_error: self.runtime_error.clone(),
        };
        self.status_tx.send_if_modified(|current| {
            if *current == status {
                false
            } else {
                *current = status;
                true
            }
        });
    }
}

/// Stable digest of an instance spec, recorded on the container for
/// diagnostics (replacement is driven by the generation only, so an agent
/// upgrade that hashes differently never restarts workloads).
pub fn spec_hash(d: &DesiredInstance) -> String {
    use sha2::{Digest, Sha256};
    let text = format!("{:?}", d.spec);
    data_encoding::HEXLOWER.encode(&Sha256::digest(text.as_bytes())[..16])
}

async fn remove_workload<R: RuntimeDriver, N: NetworkDriver>(
    runtime: &R,
    network: &N,
    settings: &Settings,
    w: &ObservedWorkload,
) {
    if let Err(e) = runtime.remove(&w.container_id, settings.stop_timeout).await {
        tracing::warn!(container = %w.container_id, error = %e, "cannot remove container; will retry");
        return;
    }
    if let Err(e) = network.detach(&w.container_id, w.address).await {
        tracing::warn!(container = %w.container_id, error = %e, "cannot detach container network");
    }
    support::remove_etc_files(&support::etc_dir(&settings.run_dir, &w.container_id));
    tracing::info!(container = %w.container_id, "container removed");
}

/// Fencing: stops and removes every owned container and the node network.
/// Used when the control plane revoked the node.
pub async fn fence<R: RuntimeDriver, N: NetworkDriver>(
    runtime: &R,
    network: &N,
    settings: &Settings,
) -> Result<(), String> {
    let workloads = runtime.list().await.map_err(|e| format!("cannot list containers: {e}"))?;
    join_all(workloads.iter().map(|w| remove_workload(runtime, network, settings, w))).await;
    let left = runtime.list().await.map(|l| l.len()).unwrap_or(usize::MAX);
    if let Err(e) = network.teardown().await {
        tracing::warn!(error = %e, "network teardown incomplete");
    }
    if left == 0 { Ok(()) } else { Err(format!("{left} containers could not be removed")) }
}
