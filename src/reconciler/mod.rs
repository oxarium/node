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
//!   is started and the old one told to stop once the new one has run for a
//!   second; it drains beside the passes. One that cannot run leaves the old
//!   one running.
//! * Instances not listed are stopped and removed with their network.
//! * Crashes restart with exponential backoff (1 s → 5 min, reset after
//!   a minute of stable running); failed health checks restart the task.
//! * Operations run at most once per id ([`operations::OperationLog`]). Those on the disks of apps
//!   ([`crate::app::disks`]) go on while the agent restarts.
//! * `postgres` instances are supervised by one task each
//!   ([`crate::postgres::instance`]); the reconciler allocates their
//!   addresses, applies their firewall rules before they start, hands them
//!   their spec and operations and merges their views into the report.
//! * App instances (containers with the iteration-4 fields) are supervised
//!   the same way ([`crate::app::instance`]): sleep, wake, cron and crash
//!   loops need one owner per instance. Plain containers (system
//!   workloads) stay on the path above.
//! * So are sandboxes ([`crate::sandbox::all`]), each of which starts once.

pub mod addresses;
mod ahead;
pub mod identity;
pub mod operations;
pub mod support;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{Notify, OwnedRwLockWriteGuard, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use self::addresses::{Addresses, NoAddress};
use self::ahead::Ahead;
use self::identity::{CertificateIssuer, Identities};
use self::operations::OperationLog;
use crate::app::alarm::Alarms;
use crate::app::build::ArtifactSink;
use crate::app::container::{Stack, Volume};
use crate::app::disks::{self, Job, Jobs};
use crate::app::instance::{self as app_instance, AppContext, Clock};
use crate::app::pressure::Pressure;
use crate::app::spec::{tcp_ports, udp_ports};
use crate::app::stack::{Member, Names, names};
use crate::app::{AppDesired, AppOp, Phase};
use crate::backoff::Backoff;
use crate::network::{AppRules, InstanceRules, NetworkDriver, PostgresIngress, RestrictedRules, SandboxRules};
use crate::postgres::instance::{self as pg_instance, PgContext, Spawned};
use crate::postgres::{OpResult, PgDesired, PgOp, WakeHandle};
use crate::protocol::types::{
    DisksReport, InstanceReport, InstanceState, OperationReport, PrefetchReport, RunReport, RunState as RunOutcome,
    VolumeReport,
};
use crate::runtime::{
    BindMount, CreateRequest, ObservedWorkload, Processes, PullAuth, Puller, RuntimeDriver, RuntimeError, TaskStatus,
    WorkloadKey, WorkloadKind, WorkloadNetwork,
};
use crate::sandbox::all::Sandboxes;
use crate::sandbox::door::Doors;
use crate::sandbox::images::Room;
use crate::state::StateDir;
use crate::storage::{AnyStorage, StorageDriver, UsageMonitor};
use crate::validate::{
    ContainerSpec, DesiredInstance, DesiredSandbox, DesiredState, ImageRef, Ipv4Net, NetworkConfig, NetworkMode,
    OperationKind, RunState, ServiceIdentity,
};
use crate::wake::{Registry, Target};

const STABLE_RUN: Duration = Duration::from_secs(60);
const CRASH_BACKOFF_MIN: Duration = Duration::from_secs(1);
const CRASH_BACKOFF_MAX: Duration = Duration::from_secs(300);
const PULL_BACKOFF_MAX: Duration = Duration::from_secs(300);
const IMAGE_GC_INTERVAL: Duration = Duration::from_secs(600);
const LOG_CAP_INTERVAL: Duration = Duration::from_secs(60);
/// How long a new generation has run when the previous one is told to stop. Until then both
/// serve: the new one has to listen first, and the control plane hears of it while its
/// connections through the old one still last.
const HANDOVER: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub struct Settings {
    pub run_dir: PathBuf,
    pub log_dir: PathBuf,
    pub stop_timeout: Duration,
    pub pids_limit: u32,
    pub instance_dns: Vec<Ipv4Addr>,
    pub max_log_bytes: u64,
    pub resync_interval: Duration,
    /// See [`crate::config::Config::unknown_for`].
    pub unknown_for: Duration,
    /// Static `/etc/hosts` entries for instances (dev only).
    pub extra_hosts: Vec<(String, Ipv4Addr)>,
    /// Injected into workloads with an identity.
    pub node_id: String,
    pub overlay_address: Option<Ipv4Addr>,
    pub advertise_address: Option<IpAddr>,
    pub control_plane_url: String,
    /// Port of the wake API (opened on the overlay interface).
    pub wake_port: Option<u16>,
    /// See [`crate::app::pressure`].
    pub wake_memory_reserve_bytes: u64,
    /// `backup-push` rate limits (#38).
    pub backup_limits: crate::postgres::walg::RateLimits,
    /// How often paid databases ship the WAL they are writing (`None`: off).
    pub wal_tail: Option<Duration>,
    /// Workspaces of `build` instances.
    pub build_dir: PathBuf,
    /// The path whose disk the agent reports (images live there).
    pub disk_path: PathBuf,
    /// No prefetch pull at or above this share of it (default 0.70).
    pub prefetch_disk_max: f64,
    /// See [`crate::config::Config::full_disk_percent`].
    pub full_disk: f64,
    /// `build` instances that run at the same time.
    pub max_builds: usize,
    /// Plain-HTTP hosts presigned uploads may go to (dev only).
    pub insecure_upload_hosts: Vec<String>,
}

/// Collaborators of the reconciler beyond the runtime and the network.
pub struct Services {
    pub storage: Arc<AnyStorage>,
    pub usage: UsageMonitor,
    pub registry: Registry,
    pub issuer: Option<Arc<dyn CertificateIssuer>>,
    /// Takes what builds leave behind.
    pub artifacts: Arc<dyn ArtifactSink>,
    /// Where instance supervisors leave `system` log lines.
    pub logs: crate::logs::LogSink,
}

/// A `postgres` instance task.
struct PgEntry {
    spawned: Spawned,
    address: Ipv4Addr,
    volume_id: String,
    retiring: bool,
}

impl Drop for PgEntry {
    fn drop(&mut self) {
        // Never leave a task acting on its own (agent shutdown, fencing).
        self.spawned.task.abort();
    }
}

/// An app instance task.
struct AppEntry {
    spawned: app_instance::Spawned,
    address: Ipv4Addr,
    /// Its firewall rules (kept while it is being removed).
    rules: Option<AppRules>,
    retiring: bool,
}

impl Drop for AppEntry {
    fn drop(&mut self) {
        self.spawned.task.abort();
    }
}

/// The databases that stay: the desired ones, and those whose entry is refused without asking to
/// stop (what runs is left alone).
fn kept_postgres(desired: &DesiredState) -> HashSet<&str> {
    let refused = desired.rejected.iter().filter(|r| !r.stopped).map(|r| r.id.as_str());
    desired.postgres.iter().map(|p| p.id.as_str()).chain(refused).collect()
}

fn app_volumes(d: &DesiredInstance) -> impl Iterator<Item = &Volume> {
    d.spec.app.iter().flat_map(|app| &app.container.volumes)
}

fn stack_of(spec: &ContainerSpec) -> Option<&Stack> {
    spec.app.as_ref()?.container.stack.as_ref()
}

/// Those of the stack that `spec` belongs to.
fn names_for(spec: &ContainerSpec, stacks: &HashMap<&str, Arc<Names>>) -> Arc<Names> {
    stack_of(spec).and_then(|stack| stacks.get(stack.id.as_str())).cloned().unwrap_or_default()
}

fn app_desired(d: &DesiredInstance, names: Arc<Names>) -> AppDesired {
    AppDesired { generation: d.generation, run: d.desired, spec: Arc::new(d.spec.clone()), names }
}

/// The firewall rules of an isolated app instance.
fn app_rules(d: &DesiredInstance, address: Ipv4Addr) -> Option<AppRules> {
    let isolation = d.spec.app.as_ref()?.isolation.as_ref()?;
    Some(AppRules {
        address,
        tcp_ports: tcp_ports(&d.spec),
        udp_ports: udp_ports(&d.spec),
        group: isolation.group.clone(),
        stack: stack_of(&d.spec).map(|stack| stack.id.clone()),
        ingress_from: isolation.ingress_from.clone(),
        egress_routers: isolation.egress_routers.clone(),
    })
}

/// The rules of a plain instance with `egress_to` (contract "Data API service").
fn restricted_rules(d: &DesiredInstance, address: Ipv4Addr) -> Option<RestrictedRules> {
    if d.spec.is_app() {
        return None;
    }
    let egress_to = d.spec.egress_to.clone()?;
    let data_ports = (d.spec.identity == Some(ServiceIdentity::Data)).then(|| tcp_ports(&d.spec));
    Some(RestrictedRules { address, egress_to, data_ports })
}

/// The control plane takes no report with more volumes.
const MAX_REPORTED_VOLUMES: usize = 1000;

/// A Data API instance runs as this user, whatever its image says (contract: not root).
const DATA_UID: u32 = 65532;

type AckedRuns = Vec<(String, Vec<RunReport>)>;

/// Tells the instance tasks which cron runs the control plane has seen
/// (handed to the reporter).
#[derive(Clone)]
pub struct ReportAcks(mpsc::UnboundedSender<AckedRuns>);

impl ReportAcks {
    /// Call with the instances of a report the control plane accepted.
    pub fn accepted(&self, instances: &[InstanceReport]) {
        let acked: AckedRuns = instances
            .iter()
            .filter_map(|i| {
                let runs: Vec<RunReport> =
                    i.app.as_ref()?.runs.as_ref()?.iter().filter(|r| r.state != RunOutcome::Running).cloned().collect();
                (!runs.is_empty()).then(|| (i.id.clone(), runs))
            })
            .collect();
        if !acked.is_empty() {
            let _ = self.0.send(acked);
        }
    }
}

/// What the agent reports about the node (published after every pass).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeStatus {
    pub observed_generation: u64,
    pub instances: Vec<InstanceReport>,
    pub operations: Vec<OperationReport>,
    pub network_error: Option<String>,
    pub runtime_error: Option<String>,
    pub volumes: Vec<VolumeReport>,
    pub prefetch: Option<Vec<PrefetchReport>>,
    pub disks: Vec<DisksReport>,
}

impl NodeStatus {
    /// Whether `new` differs in more than the usage numbers of app
    /// instances and how far operations on disks are (those travel with
    /// the next periodic report).
    fn notable_change(&self, new: &Self) -> bool {
        self.observed_generation != new.observed_generation
            || self.operations != new.operations
            || self.network_error != new.network_error
            || self.runtime_error != new.runtime_error
            || self.volumes != new.volumes
            || self.prefetch != new.prefetch
            || self.instances.len() != new.instances.len()
            || self.instances.iter().zip(&new.instances).any(|(old, new)| old.notable_change(new))
    }
}

#[derive(Debug)]
enum Event {
    Pulled { image: ImageRef, result: Result<(), RuntimeError> },
    Prefetched { image: ImageRef, result: Result<(), RuntimeError> },
    Health { instance_id: String, generation: u64, epoch: u64, result: Result<(), String> },
    OperationDone { id: String, result: OpResult },
    Retired { container_id: String },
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
    running_since: Option<Instant>,
    /// Since then nobody knows whether it still runs ([`Settings::unknown_for`]).
    unknown_since: Option<Instant>,
    /// When the older generation that still runs is told to stop.
    retire_at: Option<Instant>,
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
            running_since: None,
            unknown_since: None,
            retire_at: None,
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

    /// Nobody knows whether it runs: whether it counts as running for now, which it does `so_long`.
    fn may_still_run(&mut self, so_long: Duration) -> bool {
        self.running_since.is_some() && self.unknown_since.get_or_insert_with(Instant::now).elapsed() < so_long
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
            postgres: None,
            app: None,
            build: None,
            sandbox: None,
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
    /// Containers of older generations that are being removed.
    retiring: HashSet<String>,
    persisted: BTreeMap<String, PersistedInstance>,
    addresses: Addresses,
    pulls: HashMap<ImageRef, PullState>,
    applied_network: Option<NetworkConfig>,
    network_error: Option<String>,
    runtime_error: Option<String>,
    /// Instances with `egress_to`, by address: one that is no longer desired keeps its rules as
    /// long as a container holds the address (its removal may fail and be retried).
    restricted: BTreeMap<Ipv4Addr, RestrictedRules>,
    /// The instance rules last handed to the network driver.
    instance_rules: Option<InstanceRules>,
    last_network_apply: Option<Instant>,
    /// When, and whether the disk was filling up then.
    last_gc: Option<(Instant, bool)>,
    /// The Postgres image this node last ran: kept by image GC (see [`keep_postgres_image`]).
    last_postgres_image: Option<String>,
    /// Images that are fetched before something needs them.
    ahead: Ahead,
    last_log_cap: Option<Instant>,
    observed_generation: u64,
    storage: Arc<AnyStorage>,
    usage: UsageMonitor,
    registry: Registry,
    identities: Identities,
    pg_ctx: Arc<PgContext<R, N>>,
    pg: BTreeMap<String, PgEntry>,
    /// Why a desired `postgres` instance has no task yet.
    pg_waiting: BTreeMap<String, String>,
    pg_changed: Arc<Notify>,
    exits_tx: watch::Sender<u64>,
    /// Workloads of kind postgres seen in the last pass (volume labels).
    pg_observed_volumes: HashSet<String>,
    app_ctx: Arc<AppContext<R, N>>,
    jobs: Arc<Jobs<R, N>>,
    /// Operations that an agent before this one began, until they are taken over.
    left: Vec<Job>,
    /// Those that this one waits for. They end with the reconciler.
    waits: JoinSet<()>,
    apps: BTreeMap<String, AppEntry>,
    /// Why a desired app instance has no task yet.
    app_waiting: BTreeMap<String, String>,
    sandboxes: Sandboxes<R, N>,
    acks_tx: mpsc::UnboundedSender<AckedRuns>,
    acks_rx: mpsc::UnboundedReceiver<AckedRuns>,
}

impl<R: RuntimeDriver + Processes, N: NetworkDriver> Reconciler<R, N> {
    pub fn new(
        runtime: Arc<R>,
        network: Arc<N>,
        settings: Settings,
        state: StateDir,
        desired_rx: watch::Receiver<Option<Arc<DesiredState>>>,
        status_tx: watch::Sender<NodeStatus>,
        services: Services,
    ) -> std::io::Result<Self> {
        let left = disks::left(&settings.run_dir);
        let ops = OperationLog::load(state.clone(), |id| left.iter().any(|job| job.id() == id))?;
        let (exits_tx, exits_rx) = watch::channel(0u64);
        let pg_changed = Arc::new(Notify::new());
        let puller = Arc::new(Puller::new(runtime.clone()));
        // The cgroup that those of all containers are in.
        let all = runtime.cgroup_dir("all").and_then(|one| one.parent().map(Path::to_owned));
        let pressure = Pressure::new(settings.wake_memory_reserve_bytes).within(all.clone());
        // One background-work budget for the node (#38).
        let budget = crate::budget::Budget::system();
        let app_ctx = Arc::new(AppContext {
            runtime: runtime.clone(),
            network: network.clone(),
            puller: puller.clone(),
            state: state.clone(),
            run_dir: settings.run_dir.clone(),
            instance_dns: settings.instance_dns.clone(),
            extra_hosts: settings.extra_hosts.clone(),
            pids_limit: settings.pids_limit,
            exits: exits_rx.clone(),
            changed: pg_changed.clone(),
            pressure: pressure.clone(),
            clock: Clock::system(),
            sample_interval: crate::app::idle::SAMPLE_INTERVAL,
            logs: services.logs.clone(),
            build_dir: settings.build_dir.clone(),
            build_slots: Arc::new(tokio::sync::Semaphore::new(settings.max_builds.max(1))),
            artifacts: services.artifacts.clone(),
            budget: budget.clone(),
            storage: services.storage.clone(),
            volume_locks: Default::default(),
            alarms: Alarms::start(),
        });
        let (acks_tx, acks_rx) = mpsc::unbounded_channel();
        let pg_ctx = Arc::new(PgContext {
            runtime: runtime.clone(),
            network: network.clone(),
            storage: services.storage.clone(),
            puller,
            state: state.clone(),
            run_dir: settings.run_dir.clone(),
            instance_dns: settings.instance_dns.clone(),
            extra_hosts: settings.extra_hosts.clone(),
            usage: services.usage.rx.clone(),
            exits: exits_rx,
            changed: pg_changed.clone(),
            // One base backup at a time per node: each reads the whole
            // database and runs inside its 256 MiB limit on the free tier.
            budget,
            backup_limits: settings.backup_limits,
            wal_tail: settings.wal_tail,
            unknown_for: settings.unknown_for,
            uploader: Arc::new(crate::logs::upload::Uploader::new(settings.insecure_upload_hosts.clone())),
            init_slots: Arc::new(Semaphore::new(4)),
            pressure,
        });
        let room = Room::new(settings.disk_path.clone(), settings.full_disk);
        let sandboxes = Sandboxes::new(app_ctx.clone(), all, room)?;
        let identities = Identities::new(&settings.run_dir, services.issuer.clone());
        let persisted = match state.read_json_opt(&state.runtime_path()) {
            Ok(p) => p.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(error = %e, "ignoring unreadable runtime.json");
                BTreeMap::new()
            }
        };
        let addresses = Addresses::load(&state, Instant::now());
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
            retiring: HashSet::new(),
            persisted,
            addresses,
            pulls: HashMap::new(),
            applied_network: None,
            network_error: None,
            runtime_error: None,
            restricted: BTreeMap::new(),
            instance_rules: None,
            last_network_apply: None,
            last_gc: None,
            last_postgres_image: None,
            ahead: Ahead::default(),
            last_log_cap: None,
            observed_generation: 0,
            storage: services.storage,
            usage: services.usage,
            registry: services.registry.clone(),
            identities,
            pg_ctx,
            pg: BTreeMap::new(),
            pg_waiting: BTreeMap::new(),
            pg_changed,
            exits_tx,
            pg_observed_volumes: HashSet::new(),
            jobs: Arc::new(Jobs::new(app_ctx.clone(), services.registry)),
            left,
            waits: JoinSet::new(),
            app_ctx,
            apps: BTreeMap::new(),
            app_waiting: BTreeMap::new(),
            sandboxes,
            acks_tx,
            acks_rx,
        })
    }

    pub fn pressure(&self) -> Pressure {
        self.app_ctx.pressure.clone()
    }

    pub fn alarms(&self) -> Alarms {
        self.app_ctx.alarms.clone()
    }

    /// Where the commands of sandboxes find these.
    pub fn doors(&self) -> Arc<Doors> {
        self.sandboxes.doors()
    }

    /// The handle through which the reporter confirms accepted reports.
    pub fn acks(&self) -> ReportAcks {
        ReportAcks(self.acks_tx.clone())
    }

    /// Runs until the desired-state sender is dropped. Nothing is touched
    /// before a desired state is known (from the cache or the control
    /// plane): an unknown state never removes workloads.
    pub async fn run(mut self) {
        self.take_over();
        let Ok(first) = self.desired_rx.wait_for(Option::is_some).await.map(|d| d.clone()) else { return };
        if let Some(first) = first {
            self.desired = first;
        }
        let mut exits = self.runtime.watch_exits();
        let mut usage = self.usage.clone();
        let mut need_pass = true;
        loop {
            if need_pass {
                self.pass().await;
            }
            need_pass = true;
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
                } => {
                    self.exits_tx.send_modify(|n| *n = n.wrapping_add(1));
                }
                // Instance tasks changed their view: report without a pass
                // (coalescing bursts such as many wakes at once).
                () = self.pg_changed.notified() => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    need_pass = [self.reap_postgres(), self.reap_apps(), self.sandboxes.reap()].contains(&true);
                    if !need_pass {
                        self.share_names();
                        self.publish();
                    }
                }
                Some(acked) = self.acks_rx.recv() => {
                    need_pass = false;
                    for (id, runs) in acked {
                        if let Some(entry) = self.apps.get(&id) {
                            let _ = entry.spawned.acks.send(runs);
                        }
                    }
                }
                Ok(()) = async { tokio::select! { r = usage.rx.changed() => r, r = usage.apps.changed() => r } } => {
                    need_pass = false;
                    self.publish();
                }
                () = tokio::time::sleep_until(wake) => {}
            }
            // Coalesce bursts (several exits, results) into one pass.
            while let Ok(event) = self.events_rx.try_recv() {
                self.handle_event(event);
                need_pass = true;
            }
        }
    }

    /// Goes on with the operations of the agent before this one, before a container is made or a
    /// volume deleted.
    fn take_over(&mut self) {
        self.jobs.clear_work(&self.left);
        for job in std::mem::take(&mut self.left) {
            if !self.ops.is_running(job.id()) {
                self.jobs.forget(job.id());
                continue;
            }
            tracing::info!(operation = %job.id(), "going on with an operation");
            let (jobs, held) = (self.jobs.clone(), self.jobs.hold(&job));
            self.when_done(job.id().to_owned(), async move { jobs.go_on(&job, held).await });
        }
    }

    /// The result of an operation that goes on beside the passes becomes an event.
    fn when_done(&mut self, id: String, result: impl Future<Output = OpResult> + Send + 'static) {
        while self.waits.try_join_next().is_some() {}
        let events = self.events_tx.clone();
        self.waits.spawn(async move {
            let result = result.await;
            let _ = events.send(Event::OperationDone { id, result }).await;
        });
    }

    fn next_wake(&self) -> Instant {
        let mut wake = Instant::now() + self.settings.resync_interval;
        for t in self.trackers.values() {
            for at in [t.retry_at, t.retire_at].into_iter().flatten() {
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
        for at in [self.addresses.next_free(), self.ahead.next_try(Instant::now())].into_iter().flatten() {
            wake = wake.min(at);
        }
        wake.max(Instant::now() + Duration::from_millis(50))
    }

    fn handle_event(&mut self, event: Event) {
        match event {
            Event::Prefetched { image, result } => {
                match &result {
                    Ok(()) => tracing::info!(image = %image, "image prefetched"),
                    Err(e) => tracing::warn!(image = %image, error = %e, "image prefetch failed"),
                }
                self.ahead.ended(image, result.map_err(|e| e.to_string()), Instant::now());
            }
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
            Event::OperationDone { id, result } => {
                let (ok, message, result) = match result {
                    Ok(result) => (true, None, result),
                    Err(message) => (false, Some(message), serde_json::json!({})),
                };
                tracing::info!(operation = %id, ok, message = message.as_deref().unwrap_or(""), "operation finished");
                match self.ops.finish(&id, ok, message, result) {
                    Ok(()) => self.jobs.forget(&id),
                    Err(e) => tracing::error!(operation = %id, error = %e, "cannot record operation result"),
                }
            }
            Event::Retired { container_id } => {
                self.retiring.remove(&container_id);
            }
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
        self.sandboxes.take_over(&desired);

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
        let mut pg_by_instance: HashMap<String, Vec<ObservedWorkload>> = HashMap::new();
        let mut app_by_instance: HashMap<String, Vec<ObservedWorkload>> = HashMap::new();
        let mut sandboxes = Vec::new();
        self.pg_observed_volumes.clear();
        for w in observed {
            match w.kind {
                WorkloadKind::Postgres => {
                    if let Some(v) = &w.volume {
                        self.pg_observed_volumes.insert(v.clone());
                    }
                    pg_by_instance.entry(w.key.instance_id.clone()).or_default().push(w);
                }
                WorkloadKind::App => app_by_instance.entry(w.key.instance_id.clone()).or_default().push(w),
                WorkloadKind::Sandbox => sandboxes.push(w),
                WorkloadKind::Container => by_instance.entry(w.key.instance_id.clone()).or_default().push(w),
            }
        }

        self.sandboxes.remove_unknown(&desired, sandboxes);

        // Addresses in use (labels of every owned container, instance tasks).
        let mut used: HashMap<Ipv4Addr, &str> = by_instance
            .values()
            .chain(pg_by_instance.values())
            .chain(app_by_instance.values())
            .flatten()
            .filter_map(|w| Some((w.address?, w.key.instance_id.as_str())))
            .collect();
        used.extend(self.pg.iter().map(|(id, e)| (e.address, id.as_str())));
        used.extend(self.apps.iter().map(|(id, e)| (e.address, id.as_str())));
        used.extend(self.sandboxes.addresses());
        self.addresses.observe(&used, Instant::now());

        // Postgres and app addresses first: the firewall rules must cover
        // them before anything starts listening.
        let new_pg = self.allocate_postgres(&desired, &mut pg_by_instance);
        let new_apps = self.allocate_apps(&desired, &mut app_by_instance);
        let new_sandboxes = self.allocate_sandboxes(&desired);
        let rules = self.sandboxes.rules(&desired, &new_sandboxes);
        let sandboxes_ok = self.apply_rules(&desired, &new_pg, &pg_by_instance, &new_apps, &by_instance, rules).await;
        let mut rules_ok = sandboxes_ok;
        if !rules_ok && !new_sandboxes.is_empty() {
            // Nobody else waits when it is their rules that the firewall does not take.
            let rules = self.sandboxes.rules(&desired, &[]);
            rules_ok = self.apply_rules(&desired, &new_pg, &pg_by_instance, &new_apps, &by_instance, rules).await;
        }

        // Listed instances.
        let mut listed: HashSet<&str> = HashSet::new();
        for d in &desired.instances {
            listed.insert(d.id.as_str());
            let workloads = by_instance.remove(&d.id).unwrap_or_default();
            if d.spec.is_app() {
                // Supervised by its own task; a plain container left from
                // a spec without app fields goes first.
                self.trackers.remove(&d.id);
                self.remove_all(&workloads).await;
                continue;
            }
            if self.apps.contains_key(&d.id) {
                // The app task of this id is still cleaning up.
                continue;
            }
            self.converge(d, workloads).await;
        }
        // Refused and never accepted here (a refused entry with an accepted one is carried in
        // `instances`): it starts nothing, and what runs under its id (an agent restarted without
        // the document it ran) stops only when the entry asks for it.
        for r in desired.rejected.iter().filter(|r| !r.sandbox) {
            listed.insert(r.id.as_str());
            let workloads = by_instance.remove(&r.id).unwrap_or_default();
            if r.stopped {
                self.remove_all(&workloads).await;
            }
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
        self.converge_postgres(&desired, new_pg, pg_by_instance, rules_ok);
        self.converge_apps(&desired, new_apps, app_by_instance, rules_ok);
        self.sandboxes.converge(&desired, new_sandboxes, sandboxes_ok).await;
        for p in &desired.postgres {
            listed.insert(p.id.as_str());
        }
        let identity_ids: HashSet<&str> =
            desired.instances.iter().filter(|d| d.spec.identity.is_some()).map(|d| d.id.as_str()).collect();
        self.identities.retain(&|id| identity_ids.contains(id));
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
        self.addresses.save(&self.state).await;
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

    /// Why an instance has no address before the node's subnet is known.
    fn no_network(&self) -> String {
        match &self.network_error {
            Some(e) => format!("waiting for the node network: {e}"),
            None => "waiting for the node network configuration".to_owned(),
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

    async fn converge(&mut self, d: &DesiredInstance, workloads: Vec<ObservedWorkload>) {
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

        if let (Some(identity), Some(c)) = (d.spec.identity, current.as_ref())
            && c.is_running()
            && let Err(e) = self.identities.ensure(&d.id, identity, c.user.unwrap_or((0, 0))).await
        {
            tracing::warn!(instance = %d.id, error = %e, "cannot provision the service certificate");
        }
        match current {
            Some(c) if c.is_running() => self.converge_running(d, &c),
            // As it was at the last look, until there is another.
            Some(c)
                if c.runs().is_none()
                    && self.trackers.get_mut(&d.id).is_some_and(|t| t.may_still_run(self.settings.unknown_for)) => {}
            Some(c) => self.converge_not_running(d, &c).await,
            None => self.converge_absent(d).await,
        }

        // Make-before-break: older generations go once the new one has run for a moment.
        let Some(t) = self.trackers.get_mut(&d.id) else { return };
        t.retire_at = t.running_since.map(|since| since + HANDOVER).filter(|_| !older.is_empty());
        if t.retire_at.is_some_and(|at| at <= Instant::now()) {
            t.retire_at = None;
            for w in older {
                self.retire(w);
            }
        }
    }

    /// Removes a container of an older generation beside the passes: it may drain for seconds, and
    /// nothing else on the node waits for that.
    fn retire(&mut self, w: ObservedWorkload) {
        if !self.retiring.insert(w.container_id.clone()) {
            return;
        }
        tracing::info!(instance = %w.key.instance_id, generation = w.key.generation, "retiring previous generation");
        let (runtime, network) = (self.runtime.clone(), self.network.clone());
        let (settings, events) = (self.settings.clone(), self.events_tx.clone());
        tokio::spawn(async move {
            while !remove_workload(runtime.as_ref(), network.as_ref(), &settings, &w).await {
                tokio::time::sleep(settings.resync_interval).await;
            }
            let _ = events.send(Event::Retired { container_id: w.container_id }).await;
        });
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
        t.unknown_since = None;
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
        t.unknown_since = None;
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
        let host = d.spec.network == NetworkMode::Host;
        if !host && c.address.is_none() {
            // Created by us but missing its address label: recreate.
            self.remove_all(std::slice::from_ref(c)).await;
            return;
        }
        if let Some(identity) = d.spec.identity
            && let Err(e) = self.identities.ensure(&d.id, identity, c.user.unwrap_or((0, 0))).await
        {
            if let Some(t) = self.trackers.get_mut(&d.id) {
                t.fail(format!("service certificate: {e}"), false);
            }
            return;
        }
        if let Some(address) = c.address
            && let Err(e) = self.cover(d, address).await
        {
            if let Some(t) = self.trackers.get_mut(&d.id) {
                t.fail(format!("firewall rules: {e}"), false);
            }
            return;
        }
        if self.start_workload(d, &c.container_id, c.address).await && crashed {
            self.count_restart(&d.id);
        }
    }

    async fn converge_absent(&mut self, d: &DesiredInstance) {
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
        let key = WorkloadKey::new(d.id.clone(), d.generation);
        let container_id = key.container_id();
        let etc_dir = support::etc_dir(&self.settings.run_dir, &container_id);
        let (network, address) = if d.spec.network == NetworkMode::Host {
            if let Err(e) = support::write_host_etc_files(&etc_dir, &container_id, &self.settings.extra_hosts) {
                t.fail(format!("cannot write instance files: {e}"), false);
                return;
            }
            t.set(InstanceState::Starting, None);
            (WorkloadNetwork::Host, None)
        } else {
            let Some(subnet) = self.applied_network.as_ref().map(|n| n.instance_subnet) else {
                let message = self.no_network();
                if let Some(t) = self.trackers.get_mut(&d.id) {
                    t.set(InstanceState::Pending, Some(message));
                }
                return;
            };
            let address = match self.addresses.allocate(&subnet, &d.id) {
                Ok(address) => address,
                Err(e @ NoAddress::Resting(_)) => {
                    t.set(InstanceState::Pending, Some(e.to_string()));
                    return;
                }
                Err(e) => {
                    t.fail(e.to_string(), false);
                    return;
                }
            };
            t.set(InstanceState::Starting, None);
            t.address = Some(address);
            if let Err(e) = self.network.attach(&container_id, address).await {
                if let Some(t) = self.trackers.get_mut(&d.id) {
                    t.fail(format!("network attach failed: {e}"), false);
                }
                return;
            }
            if let Err(e) = support::write_etc_files(
                &etc_dir,
                &container_id,
                address,
                &self.settings.instance_dns,
                &self.settings.extra_hosts,
            ) {
                self.abandon(&d.id, &container_id, Some(address), format!("cannot write instance files: {e}"), false)
                    .await;
                return;
            }
            if let Err(e) = self.cover(d, address).await {
                self.abandon(&d.id, &container_id, Some(address), format!("firewall rules: {e}"), false).await;
                return;
            }
            let netns_path = self.network.netns_path(&container_id);
            (WorkloadNetwork::Bridge { address, netns_path }, Some(address))
        };
        let mut spec = d.spec.clone();
        let mut mounts = Vec::new();
        let data = d.spec.identity == Some(ServiceIdentity::Data);
        if d.spec.identity.is_some() {
            mounts.push(BindMount {
                source: self.identities.dir(&d.id),
                destination: identity::MOUNT_PATH.to_owned(),
                read_only: true,
            });
            spec.env.extend(self.identity_env(&d.id));
        }
        let request = CreateRequest {
            key,
            spec,
            spec_hash: spec_hash(d),
            network,
            hostname: container_id.clone(),
            etc_dir,
            pids_limit: self.settings.pids_limit,
            kind: WorkloadKind::Container,
            mounts,
            volumes: Vec::new(),
            // A Data API instance takes traffic from strangers: no capabilities, a read-only
            // root, not root (contract "Data API service").
            user: data.then_some((DATA_UID, DATA_UID)),
            locked_down: data,
            volume: None,
            builder: None,
            repeatable: false,
        };
        tracing::info!(instance = %d.id, generation = d.generation, address = ?address, image = %d.spec.image, "creating instance");
        let created = match self.runtime.create(&request).await {
            Ok(created) => created,
            Err(e) => {
                let permanent = e.is_permanent();
                self.abandon(&d.id, &container_id, address, format!("create failed: {e}"), permanent).await;
                return;
            }
        };
        if let Some(identity) = d.spec.identity
            && let Err(e) = self.identities.ensure(&d.id, identity, (created.uid, created.gid)).await
        {
            self.abandon(&d.id, &container_id, address, format!("service certificate: {e}"), false).await;
            return;
        }
        self.start_workload(d, &container_id, address).await;
    }

    /// Environment of workloads with a service identity.
    fn identity_env(&self, instance_id: &str) -> Vec<(String, String)> {
        let s = &self.settings;
        let opt = |v: Option<String>| v.unwrap_or_default();
        vec![
            ("OXARIUM_NODE_ID".to_owned(), s.node_id.clone()),
            ("OXARIUM_INSTANCE_ID".to_owned(), instance_id.to_owned()),
            ("OXARIUM_OVERLAY_ADDRESS".to_owned(), opt(s.overlay_address.map(|a| a.to_string()))),
            ("OXARIUM_ADVERTISE_ADDRESS".to_owned(), opt(s.advertise_address.map(|a| a.to_string()))),
            ("OXARIUM_CONTROL_PLANE_URL".to_owned(), s.control_plane_url.clone()),
            ("OXARIUM_IDENTITY_DIR".to_owned(), identity::MOUNT_PATH.to_owned()),
        ]
    }

    /// Undoes a half-created instance so its address is free again.
    async fn abandon(
        &mut self,
        id: &str,
        container_id: &str,
        address: Option<Ipv4Addr>,
        message: String,
        permanent: bool,
    ) {
        tracing::warn!(instance = id, error = %message, "instance could not be created");
        if let Err(e) = self.runtime.remove(container_id, self.settings.stop_timeout).await {
            tracing::warn!(container = container_id, error = %e, "cleanup of a failed create");
        }
        if address.is_some()
            && let Err(e) = self.network.detach(container_id, address).await
        {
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
    async fn start_workload(&mut self, d: &DesiredInstance, container_id: &str, address: Option<Ipv4Addr>) -> bool {
        if let Some(t) = self.trackers.get_mut(&d.id) {
            t.set(InstanceState::Starting, None);
        }
        let etc_dir = support::etc_dir(&self.settings.run_dir, container_id);
        let prepared = async {
            match address {
                Some(address) => {
                    self.network
                        .attach(container_id, address)
                        .await
                        .map_err(|e| format!("network attach failed: {e}"))?;
                    support::write_etc_files(
                        &etc_dir,
                        container_id,
                        address,
                        &self.settings.instance_dns,
                        &self.settings.extra_hosts,
                    )
                }
                None => support::write_host_etc_files(&etc_dir, container_id, &self.settings.extra_hosts),
            }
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
                // The built-in routers get the routers' weight.
                let router = d.spec.identity.is_some_and(ServiceIdentity::is_router);
                let cgroup = self.runtime.cgroup_dir(container_id);
                crate::cgroup::set_cpu_weight(cgroup.as_deref(), d.spec.resources.cpu_millis, router);
                // And memory they are guaranteed before any tenant (fleet-protocol.md).
                if router {
                    crate::cgroup::set_memory(cgroup.as_deref(), crate::cgroup::ROUTER_MEMORY_LOW_BYTES, None);
                }
                t.last_pid = Some(pid);
                t.started_at = crate::metrics::process_start_time(pid).or_else(|| Some(OffsetDateTime::now_utc()));
                t.set(InstanceState::Running, None);
                t.address = address;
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

    /// Pulls the first listed image the node does not hold, one at a time; in the node's background
    /// turn (#38) and never on a full disk, unless a release waits for it.
    fn prefetch(&mut self, desired: &DesiredState, disk: f64) {
        let full = disk >= self.settings.prefetch_disk_max;
        let Some(next) = self.ahead.next(&desired.prefetch, full, Instant::now()) else { return };
        let permit = match self.app_ctx.budget.try_background(false) {
            Ok(permit) => Some(permit),
            // Somebody looks at a release that does not go on until this one is here.
            Err(_) if next.awaited => None,
            Err(_) => return,
        };
        self.ahead.started();
        let puller = self.app_ctx.puller.clone();
        let events = self.events_tx.clone();
        let image = next.image.clone();
        let auth = next.pull.as_ref().map(|p| PullAuth { registry: p.registry.clone(), token: p.token.clone() });
        tokio::spawn(async move {
            let result = puller.ensure(&image, auth.as_ref()).await;
            drop(permit);
            let _ = events.send(Event::Prefetched { image, result }).await;
        });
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
            let result = runtime.pull(&image, None).await;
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
            let expired = op.deadline.is_some_and(|deadline| deadline < OffsetDateTime::now_utc());
            let outcome: Result<serde_json::Value, String> = match &op.kind {
                OperationKind::Unsupported(kind) => {
                    tracing::warn!(operation = %op.id, kind = %kind, "unsupported operation");
                    Err("unsupported_operation".to_owned())
                }
                OperationKind::Invalid(message) => Err(format!("invalid_operation: {message}")),
                _ if expired => Err("deadline_exceeded".to_owned()),
                OperationKind::Disks(order) => {
                    if self.begin_operation(&op.id) {
                        let (jobs, id, order) = (self.jobs.clone(), op.id.clone(), order.clone());
                        self.when_done(op.id.clone(), async move { jobs.run(&id, &order).await });
                    }
                    continue;
                }
                OperationKind::InstanceRestart { instance_id } if self.apps.contains_key(instance_id) => {
                    match self.dispatch_app(&op.id, instance_id, AppOp::Restart) {
                        Some(result) => result,
                        None => continue,
                    }
                }
                OperationKind::InstanceRestart { instance_id } => {
                    // Recorded as running before anything happens: a crash
                    // in between makes it `failed`, never a second run.
                    if !self.begin_operation(&op.id) {
                        continue;
                    }
                    self.restart_instance(desired, instance_id).await
                }
                OperationKind::InstanceRun { instance_id } => {
                    match self.dispatch_app(&op.id, instance_id, AppOp::Run) {
                        Some(result) => result,
                        None => continue,
                    }
                }
                OperationKind::ImagePrune { keep } => {
                    if !self.begin_operation(&op.id) {
                        continue;
                    }
                    self.prune_images(desired, keep).await
                }
                OperationKind::PostgresBackup { instance_id } => {
                    match self.dispatch_postgres(&op.id, instance_id, PgOp::Backup) {
                        Some(result) => result,
                        None => continue,
                    }
                }
                OperationKind::PostgresSystemMigration { instance_id, name, sql } => {
                    let op_kind = PgOp::SystemMigration { name: name.clone(), sql: sql.clone() };
                    match self.dispatch_postgres(&op.id, instance_id, op_kind) {
                        Some(result) => result,
                        None => continue,
                    }
                }
                OperationKind::PostgresExtensionDrop { instance_id, extension } => {
                    match self.dispatch_postgres(&op.id, instance_id, PgOp::ExtensionDrop(*extension)) {
                        Some(result) => result,
                        None => continue,
                    }
                }
                OperationKind::PostgresAppDatabaseDelete { instance_id, name } => {
                    match self.dispatch_postgres(&op.id, instance_id, PgOp::AppDatabaseDelete(name.clone())) {
                        Some(result) => result,
                        None => continue,
                    }
                }
                OperationKind::VolumeDelete { volume_id } => {
                    let app = |d: &DesiredInstance| app_volumes(d).any(|v| v.id == *volume_id);
                    let attached = desired.postgres.iter().any(|p| p.spec.volume.id == *volume_id)
                        || self.pg.values().any(|e| e.volume_id == *volume_id)
                        || self.pg_observed_volumes.contains(volume_id)
                        || desired.instances.iter().any(app);
                    match self.app_ctx.volume_locks.take(volume_id).filter(|_| !attached) {
                        None => Err("volume_attached".to_owned()),
                        Some(taken) => match self.dispatch_volume_delete(&op.id, volume_id, taken).await {
                            Some(result) => result,
                            None => continue,
                        },
                    }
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

    /// Records an operation as running; `false` if that failed (then it
    /// must not run).
    fn begin_operation(&mut self, id: &str) -> bool {
        if let Err(e) = self.ops.begin(id) {
            tracing::error!(operation = %id, error = %e, "cannot record operation; not running it");
            return false;
        }
        self.publish();
        true
    }

    /// Hands an operation to a postgres task. `None`: dispatched, the
    /// result arrives as an event; `Some`: finished now.
    fn dispatch_postgres(&mut self, op_id: &str, instance_id: &str, op: PgOp) -> Option<OpResult> {
        let Some(entry) = self.pg.get(instance_id).filter(|e| !e.retiring) else {
            return Some(Err("instance_not_found".to_owned()));
        };
        let sender = entry.spawned.ops.clone();
        let Ok(permit) = sender.try_reserve() else {
            return Some(Err("instance_busy".to_owned()));
        };
        if !self.begin_operation(op_id) {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        permit.send((op, tx));
        let events = self.events_tx.clone();
        let id = op_id.to_owned();
        tokio::spawn(async move {
            let result = rx.await.unwrap_or_else(|_| Err("interrupted".to_owned()));
            let _ = events.send(Event::OperationDone { id, result }).await;
        });
        None
    }

    /// Deletes a volume that no spec has, unless a container still does. The pass does not wait for
    /// it: an app can have millions of files.
    async fn dispatch_volume_delete(
        &mut self,
        op_id: &str,
        volume_id: &str,
        taken: OwnedRwLockWriteGuard<()>,
    ) -> Option<OpResult> {
        match self.runtime.list().await {
            Ok(list) if list.iter().any(|w| w.app.volumes.iter().any(|v| v.id == volume_id)) => {
                return Some(Err("volume_attached".to_owned()));
            }
            Ok(_) => {}
            Err(e) => return Some(Err(format!("volume_delete_failed: {e}"))),
        }
        if !self.begin_operation(op_id) {
            return None;
        }
        let (storage, usage, events) = (self.storage.clone(), self.usage.clone(), self.events_tx.clone());
        let (id, volume_id) = (op_id.to_owned(), volume_id.to_owned());
        tokio::spawn(async move {
            let result = storage.remove(&volume_id).await;
            drop(taken);
            usage.refresh();
            let result = match result {
                Ok(()) => {
                    tracing::info!(volume = %volume_id, "volume deleted");
                    Ok(serde_json::json!({}))
                }
                Err(e) => Err(format!("volume_delete_failed: {e}")),
            };
            let _ = events.send(Event::OperationDone { id, result }).await;
        });
        None
    }

    /// Hands an operation to an app task (see [`Self::dispatch_postgres`]).
    fn dispatch_app(&mut self, op_id: &str, instance_id: &str, op: AppOp) -> Option<OpResult> {
        let Some(entry) = self.apps.get(instance_id).filter(|e| !e.retiring) else {
            return Some(Err("instance_not_found".to_owned()));
        };
        let sender = entry.spawned.ops.clone();
        let Ok(permit) = sender.try_reserve() else {
            return Some(Err("instance_busy".to_owned()));
        };
        if !self.begin_operation(op_id) {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        permit.send((op, tx));
        let events = self.events_tx.clone();
        let id = op_id.to_owned();
        tokio::spawn(async move {
            let result = rx.await.unwrap_or_else(|_| Err("interrupted".to_owned()));
            let _ = events.send(Event::OperationDone { id, result }).await;
        });
        None
    }

    /// `image.prune`: removes images whose digest is not in `keep`, except
    /// those an instance of this node uses.
    async fn prune_images(&mut self, desired: &DesiredState, keep: &[String]) -> OpResult {
        let mut in_use: HashSet<String> = desired.instances.iter().map(|d| d.spec.image.as_str().to_owned()).collect();
        in_use.extend(desired.postgres.iter().map(|p| p.spec.image.as_str().to_owned()));
        in_use.extend(desired.sandboxes.iter().map(|s| s.spec.image.as_str().to_owned()));
        match self.runtime.list().await {
            Ok(list) => in_use.extend(list.into_iter().map(|w| w.image)),
            Err(e) => return Err(format!("image_prune_failed: {e}")),
        }
        let keep: HashSet<String> = keep.iter().cloned().collect();
        match self.runtime.prune_images(&keep, &in_use).await {
            Ok(bytes_freed) => {
                tracing::info!(bytes_freed, "images pruned");
                Ok(serde_json::json!({ "bytes_freed": bytes_freed }))
            }
            Err(e) => Err(format!("image_prune_failed: {e}")),
        }
    }

    /// Addresses for desired app instances without a task yet (as for
    /// postgres).
    fn allocate_apps(
        &mut self,
        desired: &DesiredState,
        app_by_instance: &mut HashMap<String, Vec<ObservedWorkload>>,
    ) -> Vec<(String, Ipv4Addr, Vec<ObservedWorkload>)> {
        self.reap_apps();
        self.app_waiting.clear();
        let subnet = self.applied_network.as_ref().map(|n| n.instance_subnet);
        let mut out = Vec::new();
        for d in desired.instances.iter().filter(|d| d.spec.is_app()) {
            if let Some(entry) = self.apps.get(&d.id) {
                if entry.retiring {
                    self.app_waiting.insert(d.id.clone(), "waiting for the previous instance to be removed".to_owned());
                }
                continue;
            }
            let observed = app_by_instance.remove(&d.id).unwrap_or_default();
            let address = match (observed.iter().find_map(|w| w.address), subnet) {
                (Some(a), _) => Ok(a),
                (None, Some(s)) => self.addresses.allocate(&s, &d.id).map_err(|e| e.to_string()),
                (None, None) => Err(self.no_network()),
            };
            let address = match address {
                Ok(a) => a,
                Err(message) => {
                    self.app_waiting.insert(d.id.clone(), message);
                    app_by_instance.insert(d.id.clone(), observed);
                    continue;
                }
            };
            out.push((d.id.clone(), address, observed));
        }
        out
    }

    /// Addresses for the sandboxes that are to start.
    fn allocate_sandboxes(&mut self, desired: &DesiredState) -> Vec<(DesiredSandbox, Ipv4Addr)> {
        let subnet = self.applied_network.as_ref().map(|n| n.instance_subnet);
        let mut new = Vec::new();
        for wanted in self.sandboxes.to_start(desired) {
            let address = match subnet {
                Some(subnet) => self.addresses.allocate(&subnet, &wanted.id).map_err(|e| e.to_string()),
                None => Err(self.no_network()),
            };
            match address {
                Ok(address) => new.push((wanted.clone(), address)),
                Err(why) => self.sandboxes.wait(&wanted.id, why),
            }
        }
        new
    }

    /// The names of every stack, by its id. `new`: instances that have no task yet.
    fn stack_names<'a>(
        &self,
        desired: &'a DesiredState,
        new: &[(String, Ipv4Addr, Vec<ObservedWorkload>)],
    ) -> HashMap<&'a str, Arc<Names>> {
        let members = desired.instances.iter().filter_map(|d| {
            let stack = stack_of(&d.spec)?;
            let (address, ready) = match self.apps.get(&d.id) {
                Some(entry) if entry.retiring => return None,
                Some(entry) => (entry.address, entry.spawned.view.borrow().phase == Phase::Running),
                None => (new.iter().find(|(id, ..)| id == &d.id)?.1, false),
            };
            Some(Member { stack, instance: &d.id, address, ready })
        });
        names(members.collect())
    }

    /// Where two versions of a service run, its names move between two passes: when the new one
    /// is ready.
    fn share_names(&self) {
        let stacks = self.stack_names(&self.desired, &[]);
        for entry in self.apps.values().filter(|_| !stacks.is_empty()) {
            entry.spawned.desired.send_if_modified(|current| {
                let Some(current) = current else { return false };
                let names = names_for(&current.spec, &stacks);
                let moved = names != current.names;
                current.names = names;
                moved
            });
        }
    }

    fn spawn_app(
        &mut self,
        id: String,
        address: Ipv4Addr,
        handoff: Option<AppDesired>,
        rules: Option<AppRules>,
        observed: Vec<ObservedWorkload>,
    ) {
        let retiring = handoff.is_none();
        let spawned = app_instance::spawn(self.app_ctx.clone(), id.clone(), address, handoff, observed);
        if !retiring {
            let handle = crate::app::WakeHandle {
                view: spawned.view.clone(),
                wake: spawned.wake.clone(),
                uses: spawned.uses.clone(),
                volume_locks: self.app_ctx.volume_locks.clone(),
            };
            self.registry.insert(id.clone(), Target::App(handle));
        }
        self.apps.insert(id, AppEntry { spawned, address, rules, retiring });
    }

    /// Hands every app task its spec, starts tasks for new instances and
    /// retires instances (and orphan containers) no longer desired.
    fn converge_apps(
        &mut self,
        desired: &DesiredState,
        new_apps: Vec<(String, Ipv4Addr, Vec<ObservedWorkload>)>,
        app_by_instance: HashMap<String, Vec<ObservedWorkload>>,
        rules_ok: bool,
    ) {
        // Refused without an accepted spec, and not asked to stop: what runs is left alone.
        let rejected: HashSet<&str> = desired.rejected.iter().filter(|r| !r.stopped).map(|r| r.id.as_str()).collect();
        let stacks = self.stack_names(desired, &new_apps);
        for (id, entry) in &mut self.apps {
            match desired.instances.iter().find(|d| &d.id == id && d.spec.is_app()) {
                Some(d) if !entry.retiring => {
                    entry.rules = app_rules(d, entry.address);
                    let names = names_for(&d.spec, &stacks);
                    entry.spawned.desired.send_if_modified(|current| {
                        let same = current.as_ref().is_some_and(|c| {
                            c.generation == d.generation && c.run == d.desired && *c.spec == d.spec && c.names == names
                        });
                        if !same {
                            *current = Some(app_desired(d, names));
                        }
                        !same
                    });
                }
                Some(_) => {}
                // An invalid new spec never touches a running instance: it
                // keeps its last valid spec (the instance reports failed).
                None if rejected.contains(id.as_str()) => {}
                None => {
                    if !entry.retiring {
                        entry.retiring = true;
                        self.registry.remove(id);
                        entry.spawned.desired.send_replace(None);
                    }
                }
            }
        }
        for (id, address, observed) in new_apps {
            let Some(d) = desired.instances.iter().find(|d| d.id == id) else { continue };
            if !rules_ok {
                self.app_waiting.insert(id, "waiting for the firewall rules".to_owned());
                continue;
            }
            let handoff = app_desired(d, names_for(&d.spec, &stacks));
            self.spawn_app(id, address, Some(handoff), app_rules(d, address), observed);
        }
        for (id, observed) in app_by_instance {
            if rejected.contains(id.as_str()) || self.apps.contains_key(&id) || observed.is_empty() {
                continue;
            }
            let address = observed.iter().find_map(|w| w.address).unwrap_or(Ipv4Addr::UNSPECIFIED);
            tracing::info!(instance = %id, "retiring app instance that is no longer desired");
            self.spawn_app(id, address, None, None, observed);
        }
        let addresses = self.apps.iter().filter(|(_, e)| !e.address.is_unspecified());
        self.registry.set_app_addresses(addresses.map(|(id, e)| (id.clone(), e.address)).collect());
    }

    /// Drops app tasks that finished retiring. Returns whether any did.
    fn reap_apps(&mut self) -> bool {
        let gone: Vec<String> = self
            .apps
            .iter()
            .filter(|(_, e)| e.spawned.task.is_finished() || e.spawned.view.borrow().phase == Phase::Gone)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &gone {
            self.registry.remove_app_address(id);
            if let Some(e) = self.apps.remove(id)
                && !e.retiring
            {
                self.registry.remove(id);
            }
        }
        !gone.is_empty()
    }

    /// Addresses for desired `postgres` instances without a task yet: the
    /// address label of an existing container, else a free address.
    fn allocate_postgres(
        &mut self,
        desired: &DesiredState,
        pg_by_instance: &mut HashMap<String, Vec<ObservedWorkload>>,
    ) -> Vec<(String, Ipv4Addr, Vec<ObservedWorkload>)> {
        self.reap_postgres();
        self.pg_waiting.clear();
        let subnet = self.applied_network.as_ref().map(|n| n.instance_subnet);
        let mut out = Vec::new();
        for p in &desired.postgres {
            if self.pg.contains_key(&p.id) {
                continue;
            }
            let observed = pg_by_instance.remove(&p.id).unwrap_or_default();
            let address = match (observed.iter().find_map(|w| w.address), subnet) {
                (Some(a), _) => Ok(a),
                (None, Some(s)) => self.addresses.allocate(&s, &p.id).map_err(|e| e.to_string()),
                (None, None) => Err(self.no_network()),
            };
            let address = match address {
                Ok(a) => a,
                Err(message) => {
                    self.pg_waiting.insert(p.id.clone(), message);
                    pg_by_instance.insert(p.id.clone(), observed);
                    continue;
                }
            };
            out.push((p.id.clone(), address, observed));
        }
        out
    }

    /// Puts the rules of an instance with `egress_to` in place before it starts: on its first
    /// start the address was allocated after this pass applied the rules. Nothing to do for
    /// one without (the default policy).
    async fn cover(&mut self, d: &DesiredInstance, address: Ipv4Addr) -> Result<(), String> {
        let Some(rule) = restricted_rules(d, address) else {
            self.restricted.remove(&address);
            return Ok(());
        };
        self.restricted.insert(address, rule);
        let Some(mut rules) = self.instance_rules.clone() else {
            return Err("waiting for the firewall rules".to_owned());
        };
        rules.restricted = self.restricted.values().cloned().collect();
        self.network.set_rules(&rules).await.map_err(|e| e.0)?;
        self.instance_rules = Some(rules);
        Ok(())
    }

    /// Instance-dependent firewall rules: postgres ingress, host ports,
    /// the wake API, instances with `egress_to`. `false` if they could not be applied.
    async fn apply_rules(
        &mut self,
        desired: &DesiredState,
        new_pg: &[(String, Ipv4Addr, Vec<ObservedWorkload>)],
        left_pg: &HashMap<String, Vec<ObservedWorkload>>,
        new_apps: &[(String, Ipv4Addr, Vec<ObservedWorkload>)],
        observed: &HashMap<String, Vec<ObservedWorkload>>,
        sandboxes: Vec<SandboxRules>,
    ) -> bool {
        let mut rules = InstanceRules {
            sandboxes,
            dns: self.settings.instance_dns.clone(),
            wake_port: self.settings.wake_port,
            advertise_address: match self.settings.advertise_address {
                Some(IpAddr::V4(a)) => Some(a),
                _ => None,
            },
            ..Default::default()
        };
        // A database that is removed keeps its rule until its container is gone, with nobody in
        // `allow_from` from the pass on that begins it: its last WAL still gets into the storage
        // on this node. So does a container that no task supervises yet (`converge_postgres`).
        let kept = kept_postgres(desired);
        for (id, entry) in &self.pg {
            let allow_from = match entry.spawned.desired.borrow().as_ref() {
                Some(d) if !entry.retiring && kept.contains(id.as_str()) => d.spec.ingress_from.clone(),
                _ => Vec::new(),
            };
            rules.postgres.push(PostgresIngress { address: entry.address, allow_from });
        }
        let left = left_pg.iter().filter(|(id, _)| !kept.contains(id.as_str()) && !self.pg.contains_key(*id));
        for address in left.flat_map(|(_, workloads)| workloads).filter_map(|w| w.address) {
            rules.postgres.push(PostgresIngress { address, allow_from: Vec::new() });
        }
        for (id, address, _) in new_pg {
            if let Some(p) = desired.postgres.iter().find(|p| &p.id == id) {
                rules.postgres.push(PostgresIngress { address: *address, allow_from: p.spec.ingress_from.clone() });
            }
        }
        // Specs changed this pass are applied to the tasks after the rules.
        for p in &desired.postgres {
            if let Some(entry) = self.pg.get(&p.id).filter(|e| !e.retiring)
                && let Some(rule) = rules.postgres.iter_mut().find(|r| r.address == entry.address)
            {
                rule.allow_from = p.spec.ingress_from.clone();
            }
        }
        rules.postgres.retain(|r| !r.address.is_unspecified());
        rules.postgres.sort();
        rules.postgres.dedup();
        // Isolated apps: the rules of the spec arriving this pass; an
        // instance being removed keeps its last rules until it is gone.
        for (id, entry) in &self.apps {
            let current = desired.instances.iter().find(|d| &d.id == id && d.spec.is_app()).filter(|_| !entry.retiring);
            let rule = match current {
                Some(d) => app_rules(d, entry.address),
                None => entry.rules.clone(),
            };
            rules.apps.extend(rule);
        }
        for (id, address, _) in new_apps {
            rules.apps.extend(desired.instances.iter().find(|d| &d.id == id).and_then(|d| app_rules(d, *address)));
        }
        rules.apps.sort();
        for d in &desired.instances {
            if d.spec.network == NetworkMode::Host && d.desired == RunState::Running {
                rules.host_ports.extend(d.spec.host_ports.iter().cloned());
            }
        }
        // Plain instances with `egress_to`: the spec of this pass decides; one that is no longer
        // desired keeps its last rules until its container is gone. A new one is added before
        // it starts (`cover`).
        let mut restricted = BTreeMap::new();
        for (id, workloads) in observed {
            let current = desired.instances.iter().find(|d| &d.id == id);
            for address in workloads.iter().filter_map(|w| w.address) {
                let rule = match current {
                    Some(d) => restricted_rules(d, address),
                    None => self.restricted.get(&address).cloned(),
                };
                if let Some(rule) = rule {
                    restricted.insert(address, rule);
                }
            }
        }
        self.restricted = restricted;
        rules.restricted = self.restricted.values().cloned().collect();
        self.instance_rules = Some(rules.clone());
        if self.applied_network.is_none() {
            return false;
        }
        match self.network.set_rules(&rules).await {
            Ok(()) => true,
            Err(e) => {
                if self.network_error.as_deref() != Some(e.0.as_str()) {
                    tracing::error!(error = %e, "cannot apply instance firewall rules");
                }
                self.network_error = Some(e.0);
                false
            }
        }
    }

    fn spawn_postgres(
        &mut self,
        id: String,
        address: Ipv4Addr,
        volume_id: String,
        desired: Option<PgDesired>,
        observed: Vec<ObservedWorkload>,
    ) {
        let retiring = desired.is_none();
        let spawned =
            pg_instance::spawn(self.pg_ctx.clone(), id.clone(), address, volume_id.clone(), desired, observed);
        if !retiring {
            let handle = WakeHandle { view: spawned.view.clone(), wake: spawned.wake.clone() };
            self.registry.insert(id.clone(), Target::Postgres(handle));
        }
        self.pg.insert(id, PgEntry { spawned, address, volume_id, retiring });
    }

    /// Hands every postgres task its spec, starts tasks for new instances
    /// and retires instances (and orphan containers) no longer desired.
    fn converge_postgres(
        &mut self,
        desired: &DesiredState,
        new_pg: Vec<(String, Ipv4Addr, Vec<ObservedWorkload>)>,
        pg_by_instance: HashMap<String, Vec<ObservedWorkload>>,
        rules_ok: bool,
    ) {
        let node_sources: Vec<Ipv4Net> = self
            .applied_network
            .as_ref()
            .and_then(NetworkConfig::bridge_gateway)
            .and_then(|g| Ipv4Net::new(g, 32).ok())
            .into_iter()
            .collect();
        let kept = kept_postgres(desired);
        let to_pg = |p: &crate::validate::DesiredPostgres| PgDesired {
            generation: p.generation,
            run: p.desired,
            spec: p.spec.clone(),
            node_sources: node_sources.clone(),
        };
        for (id, entry) in &mut self.pg {
            match desired.postgres.iter().find(|p| &p.id == id) {
                Some(p) if !entry.retiring => {
                    let next = Some(to_pg(p));
                    entry.spawned.desired.send_if_modified(|current| {
                        if *current == next {
                            false
                        } else {
                            *current = next;
                            true
                        }
                    });
                }
                Some(_) => {}
                // An invalid new spec never touches a running database: it
                // keeps its last valid spec (the instance reports failed).
                None if kept.contains(id.as_str()) => {}
                None => {
                    if !entry.retiring {
                        entry.retiring = true;
                        self.registry.remove(id);
                        entry.spawned.desired.send_replace(None);
                    }
                }
            }
        }
        for (id, address, observed) in new_pg {
            let Some(p) = desired.postgres.iter().find(|p| p.id == id) else { continue };
            if !rules_ok {
                self.pg_waiting.insert(id, "waiting for the firewall rules".to_owned());
                continue;
            }
            let d = to_pg(p);
            let volume = p.spec.volume.id.clone();
            self.spawn_postgres(id, address, volume, Some(d), observed);
        }
        for (id, observed) in pg_by_instance {
            if kept.contains(id.as_str()) || self.pg.contains_key(&id) || observed.is_empty() {
                continue;
            }
            let address = observed.iter().find_map(|w| w.address).unwrap_or(Ipv4Addr::UNSPECIFIED);
            let volume = observed.iter().find_map(|w| w.volume.clone()).unwrap_or_default();
            tracing::info!(instance = %id, "retiring postgres instance that is no longer desired");
            self.spawn_postgres(id, address, volume, None, observed);
        }
    }

    /// Drops tasks that finished retiring. Returns whether any did.
    fn reap_postgres(&mut self) -> bool {
        let gone: Vec<String> = self
            .pg
            .iter()
            .filter(|(_, e)| {
                e.spawned.task.is_finished() || e.spawned.view.borrow().phase == crate::postgres::Phase::Gone
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &gone {
            if let Some(e) = self.pg.remove(id)
                && !e.retiring
            {
                self.registry.remove(id);
            }
        }
        !gone.is_empty()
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
        let address = self.trackers.get(instance_id).and_then(|t| t.address);
        if address.is_none() && d.spec.network != NetworkMode::Host {
            return Err("instance_not_running".to_owned());
        }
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
            let Some((health, port)) = d.spec.health.as_ref().and_then(|h| Some((h, h.port?))) else { continue };
            let Some(t) = self.trackers.get_mut(&d.id) else { continue };
            if t.state != InstanceState::Running || t.generation != d.generation {
                continue;
            }
            let host = d.spec.network == NetworkMode::Host;
            let Some(address) = t.address.or(host.then_some(Ipv4Addr::LOCALHOST)) else { continue };
            let interval = Duration::from_secs(u64::from(health.interval_s));
            let next_at = *t.health.next_at.get_or_insert(now + interval);
            if t.health.in_flight || next_at > now {
                continue;
            }
            t.health.in_flight = true;
            let events = self.events_tx.clone();
            let (instance_id, generation, epoch) = (d.id.clone(), d.generation, t.health.epoch);
            let path = health.http_path.clone();
            let timeout = Duration::from_secs(u64::from(health.timeout_s.max(1)));
            tokio::spawn(async move {
                let result = match &path {
                    Some(path) => support::http_check(address, port, path, timeout).await,
                    None => support::tcp_check(address, port, timeout).await,
                };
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
            let address = self.trackers.get(&id).and_then(|t| t.address);
            if address.is_none() && d.spec.network != NetworkMode::Host {
                continue;
            }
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
            for e in self.pg.values() {
                if let Some(cid) = e.spawned.view.borrow().container_id.clone() {
                    support::cap_log(&self.settings.log_dir, &cid, self.settings.max_log_bytes);
                }
            }
            for e in self.apps.values() {
                if let Some(cid) = e.spawned.view.borrow().container_id.clone() {
                    support::cap_log(&self.settings.log_dir, &cid, self.settings.max_log_bytes);
                }
            }
        }
        self.last_postgres_image = keep_postgres_image(
            self.last_postgres_image.take(),
            desired.postgres.iter().map(|p| p.spec.image.as_str()),
        );
        let disk = crate::metrics::disk(&self.settings.disk_path).used;
        self.prefetch(desired, disk);
        let pulls_idle = !self.pulls.values().any(|p| p.in_flight) && !self.ahead.in_flight();
        // Images that are only there in case that somebody wants them again go first when the disk fills up, and at once.
        let fills = disk >= self.settings.prefetch_disk_max;
        let is_due = |(at, filled): (Instant, bool)| now.duration_since(at) >= IMAGE_GC_INTERVAL || (fills && !filled);
        if pulls_idle && self.last_gc.is_none_or(is_due) {
            self.last_gc = Some((now, fills));
            let mut keep: HashSet<String> =
                desired.instances.iter().map(|d| d.spec.image.as_str().to_owned()).collect();
            keep.extend(desired.postgres.iter().map(|p| p.spec.image.as_str().to_owned()));
            keep.extend(desired.sandboxes.iter().map(|s| s.spec.image.as_str().to_owned()));
            keep.extend(self.last_postgres_image.clone());
            keep.extend(prefetch_keep(&desired.prefetch, disk >= self.settings.full_disk));
            if !fills {
                keep.extend(self.sandboxes.kept_images().await);
            }
            if let Ok(list) = self.runtime.list().await {
                keep.extend(list.into_iter().map(|w| w.image));
            } else {
                return;
            }
            // What GC removes is pulled again when there is room.
            self.ahead.collected(&keep);
            if let Err(e) = self.runtime.gc_images(&keep).await {
                tracing::warn!(error = %e, "image garbage collection failed");
            }
        }
    }

    fn publish(&self) {
        let desired = &self.desired;
        let mut instances = Vec::with_capacity(desired.instances.len() + desired.rejected.len());
        for d in &desired.instances {
            if d.spec.is_app() {
                let report = match self.apps.get(&d.id).filter(|e| !e.retiring) {
                    Some(e) => {
                        let v = e.spawned.view.borrow();
                        InstanceReport {
                            id: d.id.clone(),
                            generation: v.generation,
                            state: v.state,
                            message: v.message.clone(),
                            restarts: v.restarts,
                            started_at: v.started_at,
                            healthy: v.healthy,
                            address: v.address.map(|a| a.to_string()),
                            postgres: None,
                            app: Some(v.report.clone()),
                            build: v.build.clone(),
                            sandbox: None,
                        }
                    }
                    None => InstanceReport {
                        id: d.id.clone(),
                        generation: d.generation,
                        state: InstanceState::Pending,
                        message: self.app_waiting.get(&d.id).cloned(),
                        restarts: 0,
                        started_at: None,
                        healthy: None,
                        address: None,
                        postgres: None,
                        app: Some(Default::default()),
                        build: None,
                        sandbox: None,
                    },
                };
                instances.push(report);
            } else if let Some(t) = self.trackers.get(&d.id) {
                instances.push(t.report(&d.id));
            } else {
                instances.push(Tracker::new(d.generation, 0).report(&d.id));
            }
        }
        for p in &desired.postgres {
            let report = match self.pg.get(&p.id).filter(|e| !e.retiring) {
                Some(e) => {
                    let v = e.spawned.view.borrow();
                    InstanceReport {
                        id: p.id.clone(),
                        generation: v.generation,
                        state: v.phase.report_state(),
                        message: v.message.clone(),
                        restarts: v.restarts,
                        started_at: v.started_at,
                        healthy: None,
                        address: v.address.map(|a| a.to_string()),
                        postgres: Some(v.report.clone()),
                        app: None,
                        build: None,
                        sandbox: None,
                    }
                }
                None => InstanceReport {
                    id: p.id.clone(),
                    generation: p.generation,
                    state: InstanceState::Pending,
                    message: self.pg_waiting.get(&p.id).cloned(),
                    restarts: 0,
                    started_at: None,
                    healthy: None,
                    address: None,
                    postgres: Some(Default::default()),
                    app: None,
                    build: None,
                    sandbox: None,
                },
            };
            instances.push(report);
        }
        instances.extend(self.sandboxes.reports(desired));
        for r in desired.rejected.iter().filter(|r| !r.sandbox) {
            let mut report = Tracker::new(r.generation, 0).report(&r.id);
            report.state = InstanceState::Failed;
            report.message = Some(r.message.clone());
            instances.push(report);
        }
        // Going on with the last accepted spec: the refusal is what the control plane hears.
        for r in desired.carried.iter().filter(|r| !r.sandbox) {
            if let Some(report) = instances.iter_mut().find(|i| i.id == r.id) {
                report.generation = r.generation;
                report.state = InstanceState::Failed;
                report.message = Some(r.message.clone());
            }
        }
        let listed: Vec<String> = desired.operations.iter().map(|o| o.id.clone()).collect();
        let mut attached: HashMap<&str, &str> =
            self.pg.iter().filter(|(_, e)| !e.retiring).map(|(id, e)| (e.volume_id.as_str(), id.as_str())).collect();
        // Of the instances that have an app's volume the one that writes to it, if there is one.
        for read_only in [false, true] {
            for d in &desired.instances {
                for v in app_volumes(d).filter(|v| v.read_only == read_only) {
                    attached.entry(&v.id).or_insert(&d.id);
                }
            }
        }
        let (usage, of_apps) = (self.usage.rx.borrow().clone(), self.usage.apps.borrow().clone());
        let mut volumes: Vec<VolumeReport> = usage
            .volumes
            .values()
            .chain(of_apps.iter())
            .map(|v| VolumeReport {
                id: v.id.clone(),
                driver: self.storage.name().to_owned(),
                bytes_used: v.used_bytes,
                quota_bytes: v.quota_bytes,
                instance_id: attached.get(v.id.as_str()).map(|s| (*s).to_owned()),
            })
            .collect();
        // The databases first: their quotas need it.
        volumes.sort_by(|a, b| (a.quota_bytes.is_none(), &a.id).cmp(&(b.quota_bytes.is_none(), &b.id)));
        volumes.truncate(MAX_REPORTED_VOLUMES);
        let status = NodeStatus {
            observed_generation: self.observed_generation,
            instances,
            operations: self.ops.reports(&listed),
            network_error: self.network_error.clone(),
            runtime_error: self.runtime_error.clone(),
            volumes,
            prefetch: self.ahead.report(&desired.prefetch),
            disks: self.jobs.points(),
        };
        // Usage numbers of apps are stored for the next periodic report;
        // only a real change announces itself.
        self.status_tx.send_if_modified(|current| {
            let notable = current.notable_change(&status);
            if *current != status {
                *current = status;
            }
            notable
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

/// Whether the container is gone.
async fn remove_workload<R: RuntimeDriver, N: NetworkDriver>(
    runtime: &R,
    network: &N,
    settings: &Settings,
    w: &ObservedWorkload,
) -> bool {
    // Nothing in a sandbox has anything to put in order.
    let patience = if w.kind == WorkloadKind::Sandbox { Duration::ZERO } else { settings.stop_timeout };
    if let Err(e) = runtime.remove(&w.container_id, patience).await {
        tracing::warn!(container = %w.container_id, error = %e, "cannot remove container; will retry");
        return false;
    }
    if w.address.is_some()
        && let Err(e) = network.detach(&w.container_id, w.address).await
    {
        tracing::warn!(container = %w.container_id, error = %e, "cannot detach container network");
    }
    support::remove_etc_files(&support::etc_dir(&settings.run_dir, &w.container_id));
    tracing::info!(container = %w.container_id, "container removed");
    true
}

/// Fencing: stops and removes every owned container and the node network.
/// Used when the control plane revoked the node.
pub async fn fence<R: RuntimeDriver, N: NetworkDriver>(
    runtime: &R,
    network: &N,
    settings: &Settings,
) -> Result<(), String> {
    disks::end_all(runtime, &settings.run_dir).await;
    let workloads = runtime.list().await.map_err(|e| format!("cannot list containers: {e}"))?;
    join_all(workloads.iter().map(|w| remove_workload(runtime, network, settings, w))).await;
    let left = runtime.list().await.map(|l| l.len()).unwrap_or(usize::MAX);
    if let Err(e) = network.teardown().await {
        tracing::warn!(error = %e, "network teardown incomplete");
    }
    if left == 0 { Ok(()) } else { Err(format!("{left} containers could not be removed")) }
}

/// Prefetched images image GC keeps: all of them, and on a full disk
/// only `postgres` ones (a restore needs them; apps can pull again) and what a release waits for.
fn prefetch_keep(list: &[crate::validate::Prefetch], is_full: bool) -> Vec<String> {
    let kept = |p: &&crate::validate::Prefetch| p.postgres || p.awaited || !is_full;
    list.iter().filter(kept).map(|p| p.image.as_str().to_owned()).collect()
}

/// The Postgres image a node keeps through image GC: the one it runs now, or
/// the last one it ran. Only database nodes run Postgres, and their next
/// restore, move or verification needs that image: the recovery drill
/// (order 05) lost 206 s of a 217 s restore pulling it again after GC had
/// removed it from the node that had just run a verification copy.
fn keep_postgres_image<'a>(last: Option<String>, running: impl Iterator<Item = &'a str>) -> Option<String> {
    running.max().map(str::to_owned).or(last)
}

#[cfg(test)]
mod tests {
    use super::keep_postgres_image;

    #[test]
    fn the_last_postgres_image_outlives_its_instances() {
        let ran = keep_postgres_image(None, ["registry/postgres:18.7-1@sha256:a"].into_iter());
        assert_eq!(ran.as_deref(), Some("registry/postgres:18.7-1@sha256:a"));
        // The verification copy is gone: the image is still kept.
        let kept = keep_postgres_image(ran, std::iter::empty());
        assert_eq!(kept.as_deref(), Some("registry/postgres:18.7-1@sha256:a"));
        // A newer image replaces it; the old one may be collected.
        let upgraded = keep_postgres_image(kept, ["registry/postgres:18.8-1@sha256:b"].into_iter());
        assert_eq!(upgraded.as_deref(), Some("registry/postgres:18.8-1@sha256:b"));
        assert_eq!(keep_postgres_image(None, std::iter::empty()), None, "app nodes keep nothing extra");
    }

    #[test]
    fn prefetched_images_are_kept_by_disk_use() {
        use crate::validate::Prefetch;
        let entry = |image: &str, postgres, awaited| match image.parse() {
            Ok(image) => Prefetch { image, postgres, awaited, pull: None },
            Err(_) => panic!("image reference"),
        };
        let mut list = [
            entry("registry:5000/oxarium/postgres:18.7-1", true, false),
            entry("registry:5000/acme/web:1", false, false),
        ];
        assert_eq!(super::prefetch_keep(&list, false).len(), 2);
        let full = super::prefetch_keep(&list, true);
        assert_eq!(full, ["registry:5000/oxarium/postgres:18.7-1"], "on a full disk: only Postgres");
        list[1].awaited = true;
        assert_eq!(super::prefetch_keep(&list, true).len(), 2, "and what a release waits for");
    }
}
