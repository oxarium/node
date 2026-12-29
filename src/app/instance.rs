//! The supervisor task of one app instance.
//!
//! One task per instance owns its container: it is the only writer, so
//! every decision (start, restart, sleep, wake, run) is made in one place
//! and in order. The task is level-triggered like the reconciler: every
//! turn of its loop compares what is desired with where the instance is and
//! takes the next step.
//!
//! * **Services** (`restart: always`): pulled, created, started; `starting`
//!   until the health check passes once (or the port accepts), then
//!   `running` with periodic health checks. An exit is a failure: restart
//!   with backoff, `failed` (`crash_loop`) after 5 failures in 10 minutes
//!   ([`super::crash`]). With `sleep_after_s`, the task is stopped when
//!   nothing was connected for that long ([`super::idle`]) and started
//!   again by a wake request.
//! * **One-offs** (`restart: never`): run once per generation; the instance
//!   reports `stopped` with the exit code and is never started again for
//!   that generation, also not after an agent restart.
//! * **Cron instances** (`schedule`): no container between runs; one run
//!   per due minute ([`super::cron`]), recorded before it starts so that a
//!   minute is never run twice; a due minute during a run is recorded as
//!   `skipped_overlap`.
//!
//! What needs a new container (image, argv, environment, resources, ports,
//! sandbox) is compared through [`super::spec::run_hash`]; everything else
//! converges in place. The persisted state (`<state>/apps/<id>.json`, mode
//! 0600) holds no part of the spec.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{
    Notify, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch,
};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::alarm::{Alarm, Alarms};
use super::build::{self, ArtifactSink, BuildFailure, BuildPhase, BuildReport, BuildSpec};
use super::crash::{CrashTracker, STABLE_RUN, THRESHOLD};
use super::crawl::{self, Crawl, Finds};
use super::cron::minute_of;
use super::idle::IdleTracker;
use super::pressure::{Pressure, Running, is_told};
use super::probe::{self, Target};
use super::spec::{AppSpec, CronSpec, Restart, run_hash, run_hash_matches, tcp_ports};
use super::stack::Names;
use super::volumes::{VolumeLocks, other_writer};
use super::{AppDesired, AppOp, AppView, OpResult, Phase, Uses, files};
use crate::backoff::Backoff;
use crate::cgroup::{
    MemoryLook, ROOM_FOR_FILES, StartBoost, hold_at, memory_look, memory_max, oom_kills, own_ooms, room, set_room,
    tell_at,
};
use crate::network::{Flows, NetworkDriver, conntrack};
use crate::protocol::ApiError;
use crate::protocol::types::{AppReport, InstanceState, LastExit, RunReport, RunState as RunOutcome};
use crate::reconciler::support;
use crate::runtime::{
    BindMount, BuilderProfile, CreateRequest, ObservedWorkload, PullAuth, Puller, RuntimeDriver, RuntimeError,
    TaskStatus, VolumeMount, WorkloadKey, WorkloadKind, WorkloadNetwork,
};
use crate::secret::redact;
use crate::state::StateDir;
use crate::storage::{AnyStorage, StorageDriver};
use crate::validate::{DEFAULT_START_TIMEOUT_S, HealthCheck, RunState, Sandbox};

/// The CPU limit of a starting task is lifted for this long at most.
const START_BOOST: Duration = Duration::from_secs(15);
/// ... and for this long after it became ready (its first requests).
const START_SETTLE: Duration = Duration::from_secs(2);
/// One readiness attempt's TCP handshake.
const READY_CONNECT_TIMEOUT: Duration = Duration::from_millis(150);
/// To ask one that never got ready which ports are open in it.
const ASKED_INSIDE: Duration = Duration::from_secs(2);
/// A health command starts a process every time. The first one comes this long after the start.
const COMMAND_FIRST: Duration = Duration::from_secs(1);
/// Once it was well a command is not asked again before this has passed, however often a file
/// wants it: a small server with many apps has other things to do.
const COMMAND_GAP: Duration = Duration::from_secs(30);
const PULL_BACKOFF_MIN: Duration = Duration::from_secs(2);
const PULL_BACKOFF_MAX: Duration = Duration::from_secs(300);
/// How often a task's state is read when no exit event arrived.
const INSPECT_STARTING: Duration = Duration::from_secs(1);
const INSPECT_RUN: Duration = Duration::from_secs(5);
const BUILD_POLL: Duration = Duration::from_secs(2);
const BUILD_DISK_CHECK: Duration = Duration::from_secs(5);
const BUILD_QUEUE_RETRY: Duration = Duration::from_secs(2);
/// How long the agent waits before it brings a build's archive again to a control plane that could not take it.
const ARTIFACTS_BACKOFF: Backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
/// How long a build that has failed says so only once the control plane has its archive.
const FAILURE_HELD: Duration = Duration::from_secs(60);
const INSPECT_RUNNING: Duration = Duration::from_secs(60);
const DEFAULT_STOP_GRACE: Duration = Duration::from_secs(10);
/// How often a container looks again whether the one that writes to its volume has ended.
const VOLUME_RETRY: Duration = Duration::from_secs(1);
const VOLUME_WAIT: &str = "waiting for its other version to end: both write to the same volume";
const RESTS: &str = "ended for a backup of its volumes, starts again after it";
/// The exit code of a task that was ended by SIGKILL.
const KILLED: u32 = 128 + 9;
/// A shared connection count may be this old.
const SAMPLE_MAX_AGE: Duration = Duration::from_secs(5);
/// Runs kept for the report until the control plane accepted them.
pub const RUNS_KEPT: usize = 20;

/// Wall-clock time; tests pin it to tokio's (pausable) clock.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    base: Option<(OffsetDateTime, Instant)>,
}

impl Clock {
    pub fn system() -> Self {
        Self { base: None }
    }

    /// A clock that reads `at` now and advances with tokio's time.
    pub fn starting_at(at: OffsetDateTime) -> Self {
        Self { base: Some((at, Instant::now())) }
    }

    pub fn now(&self) -> OffsetDateTime {
        match self.base {
            Some((at, since)) => at + since.elapsed(),
            None => OffsetDateTime::now_utc(),
        }
    }
}

/// Shared by every app instance task of the node.
pub struct AppContext<R, N> {
    pub runtime: Arc<R>,
    pub network: Arc<N>,
    pub puller: Arc<Puller<R>>,
    pub state: StateDir,
    pub run_dir: PathBuf,
    pub instance_dns: Vec<Ipv4Addr>,
    /// Extra `/etc/hosts` entries (dev only).
    pub extra_hosts: Vec<(String, Ipv4Addr)>,
    pub pids_limit: u32,
    /// Bumped whenever a task on the node exits.
    pub exits: watch::Receiver<u64>,
    /// Notified whenever a view changes (the reconciler republishes).
    pub changed: Arc<Notify>,
    pub pressure: Pressure,
    pub clock: Clock,
    /// How often connections are counted ([`super::idle::SAMPLE_INTERVAL`]; tests
    /// shorten it).
    pub sample_interval: Duration,
    /// `system` lines of the instance's log (started, slept, woke, exits).
    pub logs: crate::logs::LogSink,
    /// Workspaces of `build` instances (`<build_dir>/<instance id>`).
    pub build_dir: PathBuf,
    /// One permit per `build` instance that runs.
    pub build_slots: Arc<Semaphore>,
    /// Takes what a build leaves behind, when the build has no address for it.
    pub artifacts: Arc<dyn ArtifactSink>,
    /// The node's background-work budget: a running build marks it busy
    /// so base backups wait (#38).
    pub budget: crate::budget::Budget,
    pub storage: Arc<AnyStorage>,
    pub volume_locks: Arc<VolumeLocks>,
    pub alarms: Alarms,
}

/// The reconciler's side of a running instance task.
pub struct Spawned {
    pub view: watch::Receiver<AppView>,
    pub desired: watch::Sender<Option<AppDesired>>,
    pub ops: mpsc::Sender<(AppOp, oneshot::Sender<OpResult>)>,
    pub wake: Arc<Notify>,
    pub uses: Uses,
    /// Runs the control plane accepted in a report.
    pub acks: mpsc::UnboundedSender<Vec<RunReport>>,
    pub task: JoinHandle<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Service,
    OneOff,
    Cron,
}

impl Kind {
    fn of(app: &AppSpec) -> Self {
        if app.cron.is_some() {
            Self::Cron
        } else if app.restart == Restart::Never {
            Self::OneOff
        } else {
            Self::Service
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Persisted {
    generation: u64,
    restarts: u32,
    sleeping: bool,
    /// Generation whose one-off was started / has ended.
    oneoff_started: Option<u64>,
    oneoff_done: Option<u64>,
    last_exit: Option<LastExit>,
    exit_code: Option<u32>,
    /// What the container of a service ran that has come to its end ([`Restart::OnFailure`]).
    ended: Option<String>,
    /// The agent itself has told such a service to end: that is not its end.
    told: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    last_active_at: Option<OffsetDateTime>,
    /// Failure times (unix seconds) of the crash-loop window.
    failures: Vec<i64>,
    /// Memory the instance used when it was last sampled (what a wake is
    /// expected to need).
    memory_bytes: u64,
    /// The largest memory limit that its task has been given ([`Actor::memory_limit`]).
    memory_limit: Option<u64>,
    /// The last minute a cron run was started (or skipped) for.
    #[serde(with = "time::serde::rfc3339::option")]
    last_fired: Option<OffsetDateTime>,
    runs: Vec<RunReport>,
    /// How the build of this generation ended.
    build: Option<BuildReport>,
    /// Generation of the build whose archive the control plane has.
    artifacts_sent: Option<u64>,
}

#[derive(Clone, Debug)]
struct Current {
    id: String,
    hash: String,
    generation: u64,
    /// The uid and gid it runs as.
    user: (u32, u32),
    /// Those that it writes to.
    volumes: Arc<[String]>,
}

struct Actor<R, N> {
    id: String,
    ctx: Arc<AppContext<R, N>>,
    address: Ipv4Addr,
    desired_rx: watch::Receiver<Option<AppDesired>>,
    desired: Option<AppDesired>,
    ops: mpsc::Receiver<(AppOp, oneshot::Sender<OpResult>)>,
    acks: mpsc::UnboundedReceiver<Vec<RunReport>>,
    wake: Arc<Notify>,
    uses: Uses,
    /// Asked to sleep now by the memory-pressure rule.
    sleep_now: Arc<Notify>,
    /// Told to end by it. Every task has its own, so that none ends for the one before it.
    end_now: Arc<Notify>,
    told_to_end: bool,
    view_tx: watch::Sender<AppView>,
    exits: watch::Receiver<u64>,
    resting: watch::Receiver<BTreeSet<String>>,
    kind: Option<Kind>,
    container: Option<Current>,
    /// How long the current container has to end by itself, also when the instance goes.
    stop_grace: Duration,
    stale: Vec<ObservedWorkload>,
    phase: Phase,
    message: Option<String>,
    /// Of the task that runs. `None`: none does.
    started_at: Option<OffsetDateTime>,
    healthy: Option<bool>,
    persisted: Persisted,
    /// Failed in a way that cannot change until the generation does.
    permanent: bool,
    retry_at: Option<Instant>,
    crash: CrashTracker,
    /// Crash loop: reported `failed` until the task ran stably.
    crash_latched: Option<String>,
    /// The next start is a restart after a failure.
    restart_pending: bool,
    /// What went wrong the last time: its message while it is started once more.
    failed_with: Option<String>,
    /// The task was started by a wake and is not ready yet. It is reported
    /// as `sleeping` until it is: to the control plane and the routers
    /// `sleeping` means "call the wake API, then send the request", which
    /// is true until the first health check passes, while a `starting`
    /// instance is no upstream at all (requests that arrive right after the
    /// one that woke it would be refused).
    waking: bool,
    setup_backoff: Backoff,
    pull_backoff: Backoff,
    idle: IdleTracker,
    next_sample: Instant,
    next_health: Option<Instant>,
    health_failures: u32,
    /// When the first of them began (a health command: when it was over).
    failing_since: Instant,
    /// The health command, while it runs, and for how long it could not ([`VolumeLocks::ask`]).
    checks: JoinSet<(Duration, Result<(), String>)>,
    /// What the last one said, until the step that it brings.
    answer: Option<Result<(), String>>,
    /// Why it was not ready yet, when it was looked at the last time.
    unwell: Option<String>,
    running_since: Option<Instant>,
    stable: bool,
    task_started: Instant,
    start_deadline: Instant,
    next_probe: Instant,
    last_inspect: Instant,
    check_task: bool,
    wake_requested: bool,
    sleep_requested: bool,
    files_dirty: bool,
    boost: Option<StartBoost>,
    oom_baseline: Ooms,
    connections: u32,
    memory_bytes: u64,
    cpu_millis: u32,
    last_cpu: Option<(Instant, u64)>,
    count_warned: bool,
    /// Image a cron instance is armed with.
    armed_image: Option<String>,
    run_deadline: Option<Instant>,
    /// Held while this instance's build runs.
    build_permit: Option<OwnedSemaphorePermit>,
    /// Held while a build runs: base backups on the node wait (#38).
    build_busy: Option<crate::budget::Busy>,
    /// A limit of the agent ended the build.
    build_verdict: Option<(BuildFailure, String)>,
    /// The builder's last `status.json`.
    build_status: Option<BuildReport>,
    /// The secret values in the spec that the build was given. The spec changes while it runs: what opened the
    /// repository is left out, and the password for the registry is a new one each time.
    build_hidden: Option<build::Hidden>,
    next_build_poll: Instant,
    /// When what the build leaves behind is brought to the control plane, if that has not worked yet.
    next_artifacts: Instant,
    artifacts_backoff: Backoff,
    /// The end of [`FAILURE_HELD`], from the first try on.
    failure_held_until: Option<Instant>,
    next_disk_check: Instant,
    /// The network namespace was set up for the start that follows (see
    /// [`Self::start`]).
    netns_fresh: bool,
    /// Whether it is out of memory ([`crawl`]): the looks at it, and when the
    /// next one is due (only while the task is near its memory limit).
    crawl: Crawl,
    next_memory_look: Option<Instant>,
    /// Set while the task is not near its limit: who is told, and until when.
    held_back: Arc<Notify>,
    alarm: Option<Alarm>,
    /// The agent ended the task for memory: its exit is then an OOM.
    ended_for: Option<Limit>,
}

fn persisted_path(state: &StateDir, id: &str) -> PathBuf {
    state.root().join("apps").join(format!("{id}.json"))
}

fn secs(n: u32) -> Duration {
    Duration::from_secs(u64::from(n))
}

/// From one health check of a ready instance to the next.
fn health_gap(health: &HealthCheck) -> Duration {
    let interval = secs(health.interval_s);
    if health.command.is_some() { interval.max(COMMAND_GAP) } else { interval }
}

/// Runs a health command in a container, once.
async fn health_command<R: RuntimeDriver>(
    runtime: Arc<R>,
    container_id: String,
    command: Vec<String>,
    timeout: Duration,
) -> Result<(), String> {
    loop {
        match runtime.health_check(&container_id, &command, timeout).await {
            // containerd is away: that says nothing about the app.
            Err(RuntimeError::Unavailable(_)) => tokio::time::sleep(COMMAND_FIRST).await,
            answer => return answer.map_err(|e| e.to_string()),
        }
    }
}

/// The volumes that a container writes to.
fn written(w: &ObservedWorkload) -> Arc<[String]> {
    w.app.volumes.iter().filter(|v| !v.read_only).map(|v| v.id.clone()).collect()
}

/// The grace of a container whose spec is not known any more.
fn stop_grace(w: &ObservedWorkload) -> Duration {
    w.app.stop_grace_s.map_or(DEFAULT_STOP_GRACE, secs)
}

/// Starts the task of one instance. `desired: None` retires whatever
/// containers `observed` lists (an instance that is no longer desired).
pub fn spawn<R: RuntimeDriver, N: NetworkDriver>(
    ctx: Arc<AppContext<R, N>>,
    id: String,
    address: Ipv4Addr,
    desired: Option<AppDesired>,
    observed: Vec<ObservedWorkload>,
) -> Spawned {
    let (desired_tx, desired_rx) = watch::channel(desired.clone());
    let (ops_tx, ops_rx) = mpsc::channel(16);
    let (acks_tx, acks_rx) = mpsc::unbounded_channel();
    let (wake, uses) = (Arc::new(Notify::new()), Uses::default());
    let view = AppView {
        generation: desired.as_ref().map_or(0, |d| d.generation),
        address: Some(address),
        ..Default::default()
    };
    let (view_tx, view_rx) = watch::channel(view);
    let persisted: Persisted = match ctx.state.read_json_opt(&persisted_path(&ctx.state, &id)) {
        Ok(p) => p.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(instance = %id, error = %e, "ignoring unreadable app state");
            Persisted::default()
        }
    };
    let now = Instant::now();
    let crash = CrashTracker::restore(persisted.failures.clone(), ctx.clock.now().unix_timestamp());
    let actor = Actor {
        id,
        exits: ctx.exits.clone(),
        resting: ctx.volume_locks.resting(),
        ctx,
        address,
        desired_rx,
        desired,
        ops: ops_rx,
        acks: acks_rx,
        wake: wake.clone(),
        uses: uses.clone(),
        sleep_now: Arc::new(Notify::new()),
        end_now: Arc::default(),
        told_to_end: false,
        view_tx,
        kind: None,
        container: None,
        stop_grace: DEFAULT_STOP_GRACE,
        stale: Vec::new(),
        phase: Phase::Pending,
        message: None,
        started_at: None,
        healthy: None,
        persisted,
        permanent: false,
        retry_at: None,
        crash,
        crash_latched: None,
        restart_pending: false,
        failed_with: None,
        waking: false,
        setup_backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(60)),
        pull_backoff: Backoff::new(PULL_BACKOFF_MIN, PULL_BACKOFF_MAX),
        idle: IdleTracker::new(now),
        next_sample: now,
        next_health: None,
        health_failures: 0,
        failing_since: now,
        checks: JoinSet::new(),
        answer: None,
        unwell: None,
        running_since: None,
        stable: false,
        task_started: now,
        start_deadline: now,
        next_probe: now,
        last_inspect: now,
        check_task: false,
        wake_requested: false,
        sleep_requested: false,
        files_dirty: true,
        boost: None,
        oom_baseline: Ooms::default(),
        connections: 0,
        memory_bytes: 0,
        cpu_millis: 0,
        last_cpu: None,
        count_warned: false,
        armed_image: None,
        run_deadline: None,
        build_permit: None,
        build_busy: None,
        build_verdict: None,
        build_status: None,
        build_hidden: None,
        next_build_poll: now,
        next_artifacts: now,
        artifacts_backoff: ARTIFACTS_BACKOFF,
        failure_held_until: None,
        next_disk_check: now,
        netns_fresh: false,
        crawl: Crawl::default(),
        next_memory_look: None,
        held_back: Arc::new(Notify::new()),
        alarm: None,
        ended_for: None,
    };
    let task = tokio::spawn(actor.run(observed));
    Spawned { view: view_rx, desired: desired_tx, ops: ops_tx, wake, uses, acks: acks_tx, task }
}

/// A failure's message, and that the task could not be ended if so.
fn and_ended(what: String, ended: Result<(), String>) -> String {
    match ended {
        Ok(()) => what,
        Err(e) => format!("{what}; {e}"),
    }
}

const ALL_TOGETHER: &str = "all apps and databases together had used up the server's memory";
/// The same in the agent's own log.
const NO_MORE: &str = "all containers together have no more";

/// Which limit left a task no memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    Own,
    /// That of all containers together, or the server had no more.
    Common,
}

/// What the kernel has counted for a task's cgroup.
#[derive(Clone, Copy, Debug, Default)]
struct Ooms {
    /// How often its own limit left it no memory.
    own: u64,
    /// Its processes that ended for memory, whoever was at a limit.
    kills: u64,
}

impl Ooms {
    fn of(cgroup: Option<&Path>) -> Self {
        let count = |read: fn(&Path) -> Option<u64>| cgroup.and_then(read).unwrap_or(0);
        Self { own: count(own_ooms), kills: count(oom_kills) }
    }

    fn since(self, before: Self) -> Option<Limit> {
        (self.kills > before.kills).then_some(if self.own > before.own { Limit::Own } else { Limit::Common })
    }
}

/// What this build leaves behind says more than its failure does: there is a compose file in it.
fn leaves_compose(b: &BuildSpec, status: &BuildReport) -> bool {
    b.has_compose || status.offers_compose()
}

/// "exited with code 1", "out of memory (exit code 137)", ...
fn describe_exit(last: Option<LastExit>, code: Option<u32>) -> String {
    match (last, code) {
        (Some(LastExit::Oom), Some(code)) => format!("out of memory (exit code {code})"),
        (Some(LastExit::Oom), None) => "out of memory".to_owned(),
        (Some(LastExit::Signal), Some(code)) if code > 128 => format!("killed by signal {}", code - 128),
        (_, Some(code)) => format!("exited with code {code}"),
        (_, None) => "its task disappeared".to_owned(),
    }
}

impl<R: RuntimeDriver, N: NetworkDriver> Actor<R, N> {
    async fn run(mut self, observed: Vec<ObservedWorkload>) {
        self.adopt(observed);
        self.publish();
        loop {
            self.step().await;
            self.publish();
            if self.phase == Phase::Gone {
                self.ctx.pressure.remove(&self.id);
                return;
            }
            let deadline = self.next_deadline();
            tokio::select! {
                changed = self.desired_rx.changed() => {
                    if changed.is_err() {
                        // The reconciler is gone (agent shutdown): leave
                        // everything as it is.
                        return;
                    }
                    self.desired = self.desired_rx.borrow_and_update().clone();
                    self.files_dirty = true;
                }
                Some((op, reply)) = self.ops.recv() => {
                    let result = self.run_op(op).await;
                    let _ = reply.send(result);
                }
                Some(acked) = self.acks.recv() => self.acknowledge(&acked).await,
                () = self.wake.notified() => {
                    if self.phase == Phase::Running {
                        // A router is about to connect: not idle. (Also the
                        // stored permit of wakes that came in while it started.)
                        self.idle.touch(Instant::now());
                        self.ctx.pressure.set_idle(&self.id, None, &self.sleep_now);
                    } else {
                        self.wake_requested = true;
                    }
                }
                () = self.sleep_now.notified() => self.sleep_requested = true,
                () = self.held_back.notified() => {
                    self.alarm = None;
                    self.next_memory_look = Some(Instant::now());
                }
                () = self.end_now.notified() => self.told_to_end = true,
                Some(answer) = self.checks.join_next() => {
                    let (waited, answer) = answer.unwrap_or_else(|e| (Duration::ZERO, Err(e.to_string())));
                    self.start_deadline += waited;
                    self.answer = Some(answer);
                }
                Ok(()) = self.exits.changed() => self.check_task = true,
                Ok(()) = self.resting.changed() => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    fn next_deadline(&self) -> Instant {
        let now = Instant::now();
        let mut at = now + Duration::from_secs(3600);
        if let Some(r) = self.retry_at {
            at = at.min(r);
        }
        if let Some(look) = self.next_memory_look
            && matches!(self.phase, Phase::Starting | Phase::Running)
        {
            at = at.min(look);
        }
        match self.phase {
            Phase::Starting => {
                at = at.min(self.start_deadline).min(self.last_inspect + INSPECT_STARTING);
                if self.checks.is_empty() {
                    at = at.min(self.next_probe);
                }
            }
            Phase::Running if self.kind == Some(Kind::Service) => {
                at = at.min(self.next_sample).min(self.last_inspect + INSPECT_RUNNING);
                if let Some(h) = self.next_health
                    && self.checks.is_empty()
                {
                    at = at.min(h);
                }
                if !self.stable
                    && let Some(since) = self.running_since
                {
                    at = at.min(since + STABLE_RUN);
                }
            }
            Phase::Running => {
                at = at.min(self.last_inspect + INSPECT_RUN);
                if let Some(deadline) = self.run_deadline {
                    at = at.min(deadline);
                }
                if self.is_build() {
                    at = at.min(self.next_build_poll).min(self.next_disk_check);
                }
            }
            Phase::Stopping | Phase::Retiring => at = at.min(now + Duration::from_secs(1)),
            _ => {}
        }
        if matches!(self.phase, Phase::Armed | Phase::Running)
            && let Some(cron) = self.cron()
        {
            let wall = self.ctx.clock.now();
            // Re-read the clock at least once a minute (it may be stepped).
            let wait = cron
                .schedule
                .next_after(wall)
                .and_then(|next| Duration::try_from(next - wall).ok())
                .map_or(Duration::from_secs(60), |d| d.min(Duration::from_secs(60)));
            at = at.min(now + wait);
        }
        if !self.stale.is_empty() {
            at = at.min(now + Duration::from_secs(5));
        }
        at.max(now + Duration::from_millis(5))
    }

    fn cron(&self) -> Option<CronSpec> {
        let d = self.desired.as_ref()?;
        if d.run != RunState::Running {
            return None;
        }
        d.spec.app.as_ref()?.cron.clone()
    }

    /// The health check of the spec if it is a command.
    fn health_command(&self) -> Option<&HealthCheck> {
        self.desired.as_ref()?.spec.health.as_ref().filter(|h| h.command.is_some())
    }

    fn build_spec(&self) -> Option<&Arc<BuildSpec>> {
        self.desired.as_ref()?.spec.app.as_ref()?.build.as_ref()
    }

    fn is_build(&self) -> bool {
        self.build_spec().is_some()
    }

    fn waiting(&self) -> bool {
        self.retry_at.is_some_and(|at| at > Instant::now())
    }

    fn set(&mut self, phase: Phase, message: Option<String>) {
        if phase != Phase::Starting {
            self.waking = false;
        }
        self.phase = phase;
        self.message = message;
    }

    /// Persists the instance state on the blocking pool (the write fsyncs;
    /// a slow disk must not stall the agent's only thread).
    async fn save(&mut self) {
        let path = persisted_path(&self.ctx.state, &self.id);
        let state = self.ctx.state.clone();
        let persisted = self.persisted.clone();
        let written = tokio::task::spawn_blocking(move || {
            if let Some(parent) = path.parent() {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
            }
            state.write_json(&path, &persisted)
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        if let Err(e) = written {
            tracing::warn!(instance = %self.id, error = %e, "cannot persist app state");
        }
    }

    fn publish(&mut self) {
        let is_cron = self.kind == Some(Kind::Cron);
        let report = AppReport {
            connections: self.connections,
            last_active_at: self.persisted.last_active_at,
            last_exit: self.persisted.last_exit,
            exit_code: self.persisted.exit_code,
            memory_bytes: self.memory_bytes,
            cpu_millis: self.cpu_millis,
            runs: is_cron.then(|| self.persisted.runs.clone()),
        };
        // A crash loop stays `failed` while the instance is being started
        // again, until it ran stably.
        let latched = self
            .crash_latched
            .as_ref()
            .filter(|_| matches!(self.phase, Phase::Starting | Phase::Running | Phase::Dozing | Phase::Restarting));
        let (state, message) = match latched {
            Some(message) => (InstanceState::Failed, Some(message.clone())),
            None if self.waking && self.phase == Phase::Starting => (InstanceState::Sleeping, None),
            None => (self.phase.report_state(), self.message.clone()),
        };
        let running = matches!(self.phase, Phase::Running | Phase::Dozing) && !is_cron;
        let port = self.desired.as_ref().and_then(|d| Target::of(&d.spec).port());
        let view = AppView {
            generation: self.desired.as_ref().map_or(self.persisted.generation, |d| d.generation),
            phase: self.phase,
            state,
            message,
            restarts: self.persisted.restarts,
            started_at: if running { self.started_at } else { None },
            healthy: if running { self.healthy } else { None },
            address: Some(self.address),
            container_id: self.container.as_ref().map(|c| c.id.clone()),
            volumes: self.container.as_ref().map(|c| c.volumes.clone()).unwrap_or_default(),
            port,
            report,
            build: self
                .is_build()
                .then(|| self.persisted.build.clone().or_else(|| self.build_status.clone()).unwrap_or_default()),
        };
        // Usage numbers alone are stored for the next report, not announced.
        let notable = self.view_tx.send_if_modified(|current| {
            let notable = current.notable_change(&view);
            *current = view;
            notable
        });
        if notable {
            self.ctx.changed.notify_one();
        }
    }

    /// Takes over containers left by a previous agent process.
    fn adopt(&mut self, mut observed: Vec<ObservedWorkload>) {
        observed.sort_by_key(|w| std::cmp::Reverse(w.key.generation));
        let mut iter = observed.into_iter();
        let Some(current) = iter.next() else { return };
        self.stale = iter.collect();
        if self.desired.is_none() {
            self.stale.push(current);
            return;
        }
        self.stop_grace = stop_grace(&current);
        self.container = Some(Current {
            id: current.container_id.clone(),
            hash: current.spec_hash.clone(),
            generation: current.key.generation,
            user: current.user.unwrap_or_default(),
            volumes: written(&current),
        });
        let now = Instant::now();
        match current.task.as_ref().map(|t| (t.status, t.pid)) {
            Some((TaskStatus::Running | TaskStatus::Paused, pid)) => {
                tracing::info!(instance = %self.id, container = %current.container_id, "adopted running app instance");
                self.started_at = crate::metrics::process_start_time(pid).or_else(|| Some(self.ctx.clock.now()));
                self.oom_baseline = Ooms::default();
                self.persisted.sleeping = false;
                self.set(Phase::Running, None);
                self.may_be_told_to_end();
                self.running_since = Some(now);
                self.idle = IdleTracker::new(now);
                self.next_sample = now + Duration::from_secs(1);
                self.next_memory_look = Some(now);
                self.last_inspect = now;
                // It may have been on its way still. Its command knows, and is asked at once.
                if let Some(health) = self.health_command() {
                    let age = self.started_at.and_then(|at| Duration::try_from(self.ctx.clock.now() - at).ok());
                    let age = age.unwrap_or_default();
                    self.start_deadline = now + secs(health.start_timeout_s).saturating_sub(age);
                    self.task_started = now.checked_sub(age).unwrap_or(now);
                    self.next_health = Some(now);
                }
            }
            Some((TaskStatus::Stopped { .. }, _)) => {
                // Exited while no agent was watching: handled as an exit.
                self.set(Phase::Running, None);
                self.check_task = true;
                self.last_inspect = now - INSPECT_RUNNING;
            }
            _ if self.persisted.sleeping => self.set(Phase::Sleeping, None),
            _ => self.set(Phase::Pending, None),
        }
        // What a build has said is reported from the start: to the control plane, one that says nothing has not got
        // its source yet.
        self.build_status = self.build_spec().and_then(|b| Some(self.reportable(b, self.read_build(b)?)));
    }

    async fn step(&mut self) {
        if !self.stale.is_empty() {
            self.remove_stale().await;
        }
        let Some(d) = self.desired.clone() else {
            self.retire().await;
            return;
        };
        let Some(app) = d.spec.app.clone() else {
            // The reconciler only hands app specs to this task.
            self.set(Phase::Failed, Some("invalid_spec: not an app instance".to_owned()));
            return;
        };
        self.stop_grace = secs(app.stop_grace_s);
        let kind = Kind::of(&app);
        if self.persisted.generation != d.generation {
            self.new_generation(&d).await;
        }
        // Service, one-off and cron instances treat a container differently:
        // a change of kind starts from nothing.
        let kind_changed = self.kind.is_some_and(|k| k != kind);
        self.kind = Some(kind);
        if let Some(c) = self.container.clone()
            && (kind_changed || !self.is_current(&c, &d, &app))
        {
            tracing::info!(instance = %self.id, from = c.generation, to = d.generation, "replacing the container for the new generation");
            self.set(Phase::Stopping, Some("replacing the container for the new generation".to_owned()));
            self.publish();
            if let Err(e) = self.remove_current(secs(app.stop_grace_s)).await {
                tracing::warn!(instance = %self.id, error = %e, "cannot remove the previous container; retrying");
                self.retry_at = Some(Instant::now() + Duration::from_secs(5));
                return;
            }
            self.clear_running();
            self.persisted.sleeping = false;
            self.retry_at = None;
            self.set(Phase::Pending, None);
        }
        if d.run == RunState::Stopped {
            self.converge_stopped(&app).await;
            self.check_task = false;
            return;
        }
        if self.permanent {
            self.check_task = false;
            return;
        }
        if !self.ctx.runtime.sandbox_available(d.spec.sandbox) {
            // Never downgraded to another sandbox.
            tracing::warn!(instance = %self.id, sandbox = d.spec.sandbox.as_str(), "sandbox runtime is not installed");
            if self.container.is_some() {
                let _ = self.remove_current(secs(app.stop_grace_s)).await;
            }
            self.fail_permanent("sandbox_unavailable".to_owned());
            return;
        }
        if self.files_dirty
            && let Some(c) = self.container.clone()
        {
            // `hosts` and a larger memory limit converge in place, also while the instance runs.
            if self.started_at.is_some() {
                let cgroup = self.ctx.runtime.cgroup_dir(&c.id);
                let written = self.persisted.memory_limit;
                if written.is_none() {
                    // An agent has started it that did not write this down. The kernel knows.
                    self.persisted.memory_limit = cgroup.as_deref().and_then(memory_max);
                }
                let limit = self.memory_limit(&d);
                hold_at(cgroup.as_deref(), limit);
                self.next_memory_look = Some(Instant::now());
                self.persisted.memory_limit = Some(limit);
                if written != Some(limit) {
                    self.save().await;
                }
            }
            match self.write_files(&app, &c.id) {
                Ok(changed) => {
                    self.files_dirty = false;
                    if changed {
                        tracing::info!(instance = %self.id, "hosts file updated in place");
                    }
                }
                Err(e) => tracing::warn!(instance = %self.id, error = %e, "cannot update the hosts file"),
            }
        }
        // Before the exit check: the end that they may cause is taken up in this
        // step (`check_task` does not outlive the step).
        if std::mem::take(&mut self.told_to_end) {
            self.end_out_of_memory(Limit::Common, NO_MORE).await;
        }
        self.mind_memory(&d, kind).await;
        match kind {
            Kind::Service => self.step_service(&d, &app).await,
            Kind::OneOff => self.step_oneoff(&d, &app).await,
            Kind::Cron => self.step_cron(&d, &app).await,
        }
        self.check_task = false;
    }

    async fn new_generation(&mut self, d: &AppDesired) {
        if self.persisted.generation != 0 {
            tracing::info!(instance = %self.id, from = self.persisted.generation, to = d.generation, "app generation changed");
        }
        self.persisted.generation = d.generation;
        self.persisted.restarts = 0;
        self.persisted.build = None;
        self.build_status = None;
        self.build_verdict = None;
        self.persisted.failures.clear();
        self.crash.reset();
        self.crash_latched = None;
        self.restart_pending = false;
        self.setup_backoff.reset();
        self.pull_backoff.reset();
        self.permanent = false;
        self.files_dirty = true;
        // It may have another health check.
        self.checks = JoinSet::new();
        self.answer = None;
        if self.phase == Phase::Failed || self.phase == Phase::Restarting {
            // A new spec may fix what failed.
            self.retry_at = None;
            self.set(Phase::Pending, None);
        }
        self.save().await;
    }

    /// Whether the container runs what the desired generation asks for.
    fn is_current(&self, c: &Current, d: &AppDesired, app: &AppSpec) -> bool {
        match Kind::of(app) {
            // A run ends on the spec it started with; the next run uses
            // the new one.
            Kind::Cron => true,
            // A new generation of a one-off runs again, in a new container.
            Kind::OneOff => c.generation == d.generation,
            Kind::Service => c.generation == d.generation || run_hash_matches(&c.hash, &d.spec),
        }
    }

    fn fail_permanent(&mut self, message: String) {
        tracing::warn!(instance = %self.id, error = %message, "app instance failed");
        self.permanent = true;
        self.retry_at = None;
        self.clear_running();
        self.set(Phase::Failed, Some(message));
    }

    /// A failure of the agent's own steps (pull, create, start): retried
    /// with backoff, not counted as a crash of the instance.
    fn fail_setup(&mut self, message: String) {
        let delay = self.setup_backoff.next_delay();
        tracing::warn!(instance = %self.id, error = %message, retry_s = delay.as_secs(), "app instance step failed");
        self.retry_at = Some(Instant::now() + delay);
        self.clear_running();
        self.set(Phase::Failed, Some(message));
    }

    fn clear_running(&mut self) {
        self.started_at = None;
        self.healthy = None;
        self.connections = 0;
        self.memory_bytes = 0;
        self.cpu_millis = 0;
        self.last_cpu = None;
        self.running_since = None;
        self.next_health = None;
        self.health_failures = 0;
        self.boost = None;
        self.build_permit = None;
        self.build_busy = None;
        self.run_deadline = None;
        self.next_memory_look = None;
        self.alarm = None;
        self.crawl.reset();
        self.told_to_end = false;
        self.end_now = Arc::default();
        self.ctx.pressure.remove(&self.id);
    }

    /// The names in the hosts file: the stack's, but its own always lead to itself, and those of
    /// the spec go before all.
    fn names(&self, app: &AppSpec) -> Names {
        // As they are now: a start may have begun, with the pull of its image, before they were.
        let mut names = self.desired_rx.borrow().as_ref().map(|d| Names::clone(&d.names)).unwrap_or_default();
        let own = app.container.stack.iter().flat_map(|stack| &stack.names);
        names.extend(own.map(|name| (name.clone(), self.address)));
        names.extend(app.hosts.clone());
        names
    }

    fn write_files(&self, app: &AppSpec, container_id: &str) -> std::io::Result<bool> {
        files::write_etc_files(
            &support::etc_dir(&self.ctx.run_dir, container_id),
            app.container.hostname.as_deref().unwrap_or(container_id),
            self.address,
            &self.ctx.instance_dns,
            &self.ctx.extra_hosts,
            &self.names(app),
        )
    }

    async fn prepare(&mut self, app: &AppSpec, container_id: &str) -> Result<(), String> {
        self.ctx.network.attach(container_id, self.address).await.map_err(|e| format!("network attach failed: {e}"))?;
        self.write_files(app, container_id).map_err(|e| format!("cannot write instance files: {e}"))?;
        self.files_dirty = false;
        Ok(())
    }

    /// Ensures the image is present. `false` on failure (retried later).
    async fn ensure_image(&mut self, d: &AppDesired, app: &AppSpec) -> bool {
        match self.ctx.runtime.image_ready(&d.spec.image).await {
            Ok(true) => return true,
            Ok(false) => {}
            Err(e) => {
                self.fail_setup(format!("image: {e}"));
                return false;
            }
        }
        self.set(Phase::Pulling, None);
        self.publish();
        let auth = app.image_pull.as_ref().map(|p| PullAuth { registry: p.registry.clone(), token: p.token.clone() });
        match self.ctx.puller.ensure(&d.spec.image, auth.as_ref()).await {
            Ok(()) => {
                self.pull_backoff.reset();
                true
            }
            Err(e) => {
                let secrets: Vec<&str> = auth.iter().map(|a| a.token.expose()).collect();
                let message = format!("image_pull_failed: {}", redact(&e.to_string(), &secrets));
                let delay = self.pull_backoff.next_delay();
                tracing::warn!(instance = %self.id, error = %message, retry_s = delay.as_secs(), "image pull failed");
                self.retry_at = Some(Instant::now() + delay);
                self.set(Phase::Failed, Some(message));
                false
            }
        }
    }

    /// Pulls the image and creates the container. `false` on failure.
    async fn create(&mut self, d: &AppDesired, app: &AppSpec) -> bool {
        if !self.ensure_image(d, app).await {
            return false;
        }
        let key = WorkloadKey::new(self.id.clone(), d.generation);
        let container_id = key.container_id();
        if let Err(e) = self.prepare(app, &container_id).await {
            self.fail_setup(e);
            return false;
        }
        self.netns_fresh = true;
        let hash = run_hash(&d.spec);
        let (mut mounts, mut user, mut builder, mut pids_limit) = (Vec::new(), None, None, self.ctx.pids_limit);
        if let Some(b) = &app.build {
            let spec_dir = build::spec_dir(&self.ctx.run_dir, &container_id);
            let workspace = build::workspace_dir(&self.ctx.build_dir, &self.id);
            if let Err(e) = build::prepare_dirs(&spec_dir, &workspace, b) {
                self.fail_setup(format!("cannot prepare the build directories: {e}"));
                return false;
            }
            self.build_hidden = Some(b.hidden.clone());
            mounts.push(BindMount { source: spec_dir, destination: build::SPEC_MOUNT.to_owned(), read_only: false });
            // The root of its sandbox.
            user = Some((0, 0));
            builder = Some(BuilderProfile { cpu_weight: b.cpu_weight, workspace, workspace_bytes: b.disk_bytes });
            pids_limit = b.pids;
        }
        let written = app.container.volumes.iter().filter(|v| !v.read_only).map(|v| v.id.clone()).collect();
        let (mut volumes, mut holds) = (Vec::new(), Vec::new());
        for volume in &app.container.volumes {
            let prepared = match self.ctx.volume_locks.hold(&volume.id) {
                Some(hold) => {
                    holds.push(hold);
                    self.ctx.storage.prepare_app(&volume.id).await.map_err(|e| e.0)
                }
                None => Err("it is being deleted".to_owned()),
            };
            match prepared {
                Ok(directory) => volumes.push(VolumeMount { directory, volume: volume.clone() }),
                Err(e) => {
                    self.fail_setup(format!("volume at {}: {e}", volume.path));
                    return false;
                }
            }
        }
        let request = CreateRequest {
            key,
            spec: (*d.spec).clone(),
            spec_hash: hash.clone(),
            network: WorkloadNetwork::Bridge {
                address: self.address,
                netns_path: self.ctx.network.netns_path(&container_id),
            },
            hostname: app.container.hostname.clone().unwrap_or_else(|| container_id.clone()),
            etc_dir: support::etc_dir(&self.ctx.run_dir, &container_id),
            pids_limit,
            kind: WorkloadKind::App,
            mounts,
            volumes,
            user,
            locked_down: false,
            volume: None,
            repeatable: builder.is_some(),
            builder,
        };
        tracing::info!(instance = %self.id, generation = d.generation, address = %self.address, image = %d.spec.image, "creating app instance");
        match self.ctx.runtime.create(&request).await {
            Ok(created) => {
                let user = (created.uid, created.gid);
                self.container =
                    Some(Current { id: container_id, hash, generation: d.generation, user, volumes: written });
                true
            }
            Err(e) => {
                let message = format!("create failed: {e}");
                let permanent = e.is_permanent();
                if let Err(e) = self.remove_container(&container_id, &[], Duration::from_secs(1)).await {
                    tracing::warn!(container = %container_id, error = %e, "cleanup of a failed create");
                }
                if permanent {
                    self.fail_permanent(message)
                } else {
                    self.fail_setup(message)
                }
                false
            }
        }
    }

    /// What its task may keep. A limit that has become smaller is for the next task, and this one goes on with what it has:
    /// an app without a limit of its own may have what its server has for apps, and when that is less one day, nobody ends
    /// for it.
    fn memory_limit(&self, d: &AppDesired) -> u64 {
        d.spec.resources.memory_limit().max(self.persisted.memory_limit.unwrap_or(0))
    }

    /// What a wake of this instance is expected to need.
    fn memory_need(&self, d: &AppDesired) -> u64 {
        match self.persisted.memory_bytes {
            // With a limit of its own, `memory_bytes` is what it takes in normal use.
            0 if d.spec.resources.memory_max_bytes.is_some() => d.spec.resources.memory_bytes,
            0 => d.spec.resources.memory_bytes / 2,
            observed => observed.min(d.spec.resources.memory_limit()),
        }
    }

    /// Starts the task of the current container. `true` when it runs. Every
    /// start asks for room first: a first start, a new version and a restart
    /// need it as much as a wake (fleet-protocol.md "Fit on a `system` node").
    async fn start(&mut self, d: &AppDesired, app: &AppSpec, wake: bool) -> bool {
        let Some(c) = self.container.clone() else { return false };
        let _turn = if app.container.writes() {
            // Held until the task runs, and is there for the next one to see.
            let Some(turn) = self.volume_turn(app, &c.id).await else { return false };
            Some(turn)
        } else {
            None
        };
        self.ctx.pressure.make_room(&self.id, self.memory_need(d)).await;
        let _moving = self.moving().await;
        // A task of this container that is still there (a stop that did not
        // end it) is ended and deleted first, and only then is its network
        // touched: never under a living sandbox. One that cannot be ended
        // keeps its network; the start is tried again later.
        if let Err(e) = self.end_previous(&c.id).await {
            self.fail_setup(format!("the previous task cannot be ended: {e}"));
            return false;
        }
        // A gVisor sandbox takes the addresses and routes out of its network
        // namespace when it starts (its own network stack serves them). A
        // later sandbox of the same container would find the interface
        // bare, so every start but the first gets a new namespace.
        let fresh = std::mem::take(&mut self.netns_fresh);
        if d.spec.sandbox == Sandbox::Gvisor
            && !fresh
            && let Err(e) = self.ctx.network.detach(&c.id, Some(self.address)).await
        {
            self.fail_setup(format!("cannot reset the network namespace: {e}"));
            return false;
        }
        if let Err(e) = self.prepare(app, &c.id).await {
            self.fail_setup(e);
            return false;
        }
        let dir = support::etc_dir(&self.ctx.run_dir, &c.id);
        if let Err(e) = files::write_contents(&dir, &app.container, c.user) {
            self.fail_setup(format!("cannot write the files of the spec: {e}"));
            return false;
        }
        let began = Instant::now();
        match self.ctx.runtime.start(&c.id).await {
            Ok(pid) => {
                let cgroup = self.ctx.runtime.cgroup_dir(&c.id);
                self.oom_baseline = Ooms::of(cgroup.as_deref());
                // It may have changed since the container was made, and since the task before this one began.
                let limit = d.spec.resources.memory_limit();
                hold_at(cgroup.as_deref(), limit);
                let another_limit = self.persisted.memory_limit.replace(limit) != Some(limit);
                self.next_memory_look = Some(Instant::now());
                self.may_be_told_to_end();
                match &app.build {
                    // A build keeps its CPU limit from the first moment.
                    Some(b) => {
                        self.begin_build(b, cgroup.as_deref(), began);
                    }
                    None => {
                        crate::cgroup::set_cpu_weight(
                            cgroup.as_deref(),
                            d.spec.resources.cpu_millis,
                            d.spec.identity.is_some(),
                        );
                        self.boost = Some(StartBoost::begin(cgroup, START_BOOST));
                    }
                }
                self.started_at = crate::metrics::process_start_time(pid).or_else(|| Some(self.ctx.clock.now()));
                let restarted = std::mem::take(&mut self.restart_pending);
                if restarted {
                    self.persisted.restarts = self.persisted.restarts.saturating_add(1);
                }
                let told = std::mem::take(&mut self.persisted.told);
                let ended = self.persisted.ended.take().is_some();
                self.setup_backoff.reset();
                self.task_started = began;
                self.last_inspect = Instant::now();
                self.check_task = false;
                let start_timeout = d.spec.health.as_ref().map_or(DEFAULT_START_TIMEOUT_S, |h| h.start_timeout_s);
                self.start_deadline = began + secs(start_timeout);
                let command = d.spec.health.as_ref().is_some_and(|h| h.command.is_some());
                self.next_probe = Instant::now() + if command { COMMAND_FIRST } else { Duration::ZERO };
                // What the task before this one was asked ended with it.
                self.checks = JoinSet::new();
                (self.answer, self.unwell) = (None, None);
                self.healthy = None;
                self.waking = wake;
                let failed_with = self.failed_with.take().filter(|_| restarted);
                self.set(Phase::Starting, failed_with);
                tracing::info!(instance = %self.id, container = %c.id, pid, wake, "app instance started");
                self.ctx.logs.system(&self.id, if wake { "woke" } else { "started" });
                if restarted || told || ended || another_limit {
                    self.save().await;
                }
                true
            }
            Err(RuntimeError::NotFound(_)) => {
                // Removed behind the agent's back: created again next time.
                self.container = None;
                self.persisted.sleeping = false;
                self.fail_setup("start failed: the container is gone".to_owned());
                false
            }
            Err(e) if e.is_permanent() => {
                self.fail_permanent(format!("start failed: {e}"));
                false
            }
            Err(e) => {
                self.fail_setup(format!("start failed: {e}"));
                false
            }
        }
    }

    /// The turn to start a container that writes to volumes. `None`: it cannot start yet, another
    /// version of its service is still at work in one of them.
    async fn volume_turn(&mut self, app: &AppSpec, container_id: &str) -> Option<OwnedMutexGuard<()>> {
        let service = app.service.as_ref().map(|s| s.id.as_str());
        let turn = self.ctx.volume_locks.turn(service.unwrap_or_default()).await;
        let list = match self.ctx.runtime.list().await {
            Ok(list) => list,
            Err(e) => {
                self.fail_setup(format!("start failed: {e}"));
                return None;
            }
        };
        if let Some(w) = other_writer(&list, container_id, service, &app.container) {
            tracing::debug!(instance = %self.id, container = %w.container_id, "waiting for its volume");
            self.clear_running();
            self.retry_at = Some(Instant::now() + VOLUME_RETRY);
            self.set(Phase::Pending, Some(VOLUME_WAIT.to_owned()));
            return None;
        }
        Some(turn)
    }

    /// Held while the container starts or ends, and not while it waits for another one: neither happens
    /// while its volumes are read as they are at one moment.
    async fn moving(&self) -> Vec<OwnedRwLockReadGuard<()>> {
        match &self.container {
            Some(c) => self.ctx.volume_locks.moving(&c.volumes).await,
            None => Vec::new(),
        }
    }

    /// Whether the service is to end for a while ([`super::volumes::Rest`]).
    fn rests(&self) -> bool {
        let resting = self.resting.borrow();
        !resting.is_empty() && self.container.iter().any(|c| c.volumes.iter().any(|id| resting.contains(id)))
    }

    /// Ends and deletes a task of the container that is still there.
    async fn end_previous(&self, container_id: &str) -> Result<(), RuntimeError> {
        match self.ctx.runtime.inspect(container_id).await? {
            Some(w) if w.task.is_some() => self.ctx.runtime.stop(container_id, Duration::ZERO).await,
            _ => Ok(()),
        }
    }

    /// Whether the task should be looked at now (an exit event arrived, or
    /// nothing was heard for `interval`).
    fn inspect_due(&self, interval: Duration) -> bool {
        self.check_task || self.last_inspect.elapsed() >= interval
    }

    /// `Some` when the task of the current container is not running any
    /// more, with its exit code if it is known.
    async fn task_exit(&mut self) -> Option<Option<u32>> {
        let id = self.container.as_ref()?.id.clone();
        self.last_inspect = Instant::now();
        let code = match self.ctx.runtime.inspect(&id).await {
            Ok(Some(w)) => match w.task.map(|t| t.status) {
                Some(TaskStatus::Stopped { exit_code }) => Some(exit_code),
                Some(_) => return None,
                None => None,
            },
            Ok(None) => {
                self.container = None;
                None
            }
            Err(e) => {
                tracing::debug!(instance = %self.id, error = %e, "cannot inspect the task");
                return None;
            }
        };
        // While containerd was asked.
        if is_told(&self.end_now).await && self.ended_for.is_none() {
            tracing::warn!(instance = %self.id, "app instance is out of memory: {NO_MORE}; it has ended");
            self.ended_for = Some(Limit::Common);
        }
        // A sandbox that was killed says 128.
        Some(code.map(|code| if self.ended_for.is_some() { KILLED } else { code }))
    }

    /// Classifies an exit, records it and frees the task. The kernel's OOM
    /// counter of the cgroup is read before the task (and with it the
    /// cgroup) is deleted.
    async fn record_exit(&mut self, code: Option<u32>) -> Option<LastExit> {
        // Ended by the agent for it, or killed by the kernel.
        let mut short = self.ended_for.take();
        if let Some(c) = &self.container {
            let dir = self.ctx.runtime.cgroup_dir(&c.id);
            short = short.or(Ooms::of(dir.as_deref()).since(self.oom_baseline));
            if let Err(e) = self.ctx.runtime.delete_task(&c.id).await {
                tracing::debug!(instance = %self.id, error = %e, "cannot delete the exited task");
            }
        }
        let last = match code {
            _ if short.is_some() => Some(LastExit::Oom),
            Some(0) => None,
            Some(code) if code > 128 => Some(LastExit::Signal),
            Some(_) => Some(LastExit::Error),
            None => Some(LastExit::Signal),
        };
        self.persisted.last_exit = last;
        self.persisted.exit_code = code;
        self.boost = None;
        let what = describe_exit(last, code);
        let line = match short {
            None => what,
            Some(Limit::Own) => format!("oom_killed: {what}"),
            // A higher limit of its own would not help it.
            Some(Limit::Common) => {
                if self.is_build() {
                    self.build_verdict = Some((BuildFailure::BuildOutOfMemory, ALL_TOGETHER.to_owned()));
                }
                format!("oom_killed: {what}: {ALL_TOGETHER}")
            }
        };
        self.ctx.logs.system(&self.id, line);
        last
    }

    // ------------------------------------------------------------------
    // Services

    async fn step_service(&mut self, d: &AppDesired, app: &AppSpec) {
        if self.rests() {
            if matches!(self.phase, Phase::Running | Phase::Starting) {
                tracing::info!(instance = %self.id, "ending app instance for a backup of its volumes");
                if self.stop_task(app).await.is_ok() {
                    self.clear_running();
                    self.retry_at = None;
                    self.set(Phase::Pending, Some(RESTS.to_owned()));
                }
            }
            return;
        }
        if self.has_ended(d, app) {
            if self.phase != Phase::Stopped {
                self.set(Phase::Stopped, None);
            }
            return;
        }
        match self.phase {
            Phase::Running => self.supervise(d, app).await,
            Phase::Starting => self.await_ready(d, app).await,
            Phase::Sleeping => {
                if self.container.is_none() {
                    self.persisted.sleeping = false;
                    self.set(Phase::Pending, None);
                } else if self.wake_requested {
                    self.wake_requested = false;
                    self.start(d, app, true).await;
                }
            }
            Phase::Dozing | Phase::Stopping | Phase::Retiring | Phase::Gone | Phase::Armed => {
                self.set(Phase::Pending, None);
            }
            Phase::Pending | Phase::Pulling | Phase::Restarting | Phase::Failed | Phase::Stopped => {
                if self.waiting() {
                    return;
                }
                self.retry_at = None;
                if self.container.is_some() || self.create(d, app).await {
                    self.start(d, app, false).await;
                }
            }
        }
    }

    /// `starting`: polls readiness tightly until the health check passes
    /// once (or the port accepts), the task exits or the start times out.
    async fn await_ready(&mut self, d: &AppDesired, app: &AppSpec) {
        if self.inspect_due(INSPECT_STARTING)
            && let Some(code) = self.task_exit().await
        {
            self.service_exited(app, code).await;
            return;
        }
        let now = Instant::now();
        if now >= self.start_deadline {
            let timeout = self.start_deadline.saturating_duration_since(self.task_started).as_secs();
            let why = match self.unwell.take() {
                Some(e) if self.health_command().is_some() => format!(": {e}"),
                Some(e) => {
                    let inside = async {
                        let id = &self.container.as_ref()?.id;
                        self.ctx.runtime.read_inside(id, &probe::TABLES, ASKED_INSIDE).await.ok()
                    };
                    format!(": {}", probe::met(&Target::of(&d.spec), self.address, &e, inside).await)
                }
                None => String::new(),
            };
            let ended = self.stop_task(app).await;
            self.failure(and_ended(format!("start_timeout: not ready within {timeout}s{why}"), ended)).await;
            return;
        }
        if self.answer.is_none() && (now < self.next_probe || !self.checks.is_empty()) {
            return;
        }
        let timeout = d.spec.health.as_ref().map_or(Duration::from_secs(2), |h| secs(h.timeout_s.max(1)));
        match self.ask(d, READY_CONNECT_TIMEOUT, timeout).await {
            None => {}
            Some(Ok(())) => self.ready(d).await,
            Some(Err(e)) => {
                self.next_probe = Instant::now() + self.probe_pause();
                self.unwell = Some(e);
            }
        }
    }

    /// From one look at a starting instance to the next.
    fn probe_pause(&self) -> Duration {
        let elapsed = self.task_started.elapsed();
        if let Some(health) = self.health_command() {
            // As long as it has been on its way, and no longer than the file says.
            return elapsed.max(COMMAND_FIRST).min(secs(health.interval_s));
        }
        // Tight at first (a wake is waiting), relaxed for slow starts.
        if elapsed < Duration::from_secs(3) {
            Duration::from_millis(10)
        } else if elapsed < Duration::from_secs(15) {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(250)
        }
    }

    /// Asks the instance whether it is well. `None`: its health command runs now. That may take
    /// long, so it does not hold up this task, and its answer brings the next step.
    async fn ask(&mut self, d: &AppDesired, connect: Duration, timeout: Duration) -> Option<Result<(), String>> {
        let answer = self.answer.take();
        let volumes = self.container.as_ref().map(|c| c.volumes.clone()).unwrap_or_default();
        let Some(command) = d.spec.health.as_ref().and_then(|h| h.command.clone()) else {
            let target = Target::of(&d.spec);
            let target = if self.phase == Phase::Running { target.while_it_runs() } else { target };
            let check = || probe::check(&target, self.address, connect, timeout);
            let (waited, answer) = self.ctx.volume_locks.ask(&volumes, check).await;
            self.start_deadline += waited;
            return Some(answer);
        };
        if answer.is_none()
            && let Some(c) = &self.container
        {
            let (ctx, id) = (self.ctx.clone(), c.id.clone());
            self.checks.spawn(async move {
                let check = || health_command(ctx.runtime.clone(), id.clone(), command.clone(), timeout);
                ctx.volume_locks.ask(&volumes, check).await
            });
        }
        answer
    }

    async fn ready(&mut self, d: &AppDesired) {
        let now = Instant::now();
        if let Some(boost) = &mut self.boost {
            boost.settle(START_SETTLE);
        }
        self.set(Phase::Running, None);
        self.healthy = d.spec.health.as_ref().map(|_| true);
        self.health_failures = 0;
        self.next_health = d.spec.health.as_ref().map(|h| now + health_gap(h));
        self.running_since = Some(now);
        self.stable = false;
        self.idle.touch(now);
        // The first look comes early, so that the first reports carry
        // usage numbers; then every `sample_interval`.
        self.next_sample = now + self.ctx.sample_interval.min(Duration::from_secs(1));
        self.wake_requested = false;
        self.persisted.last_active_at = Some(self.ctx.clock.now());
        tracing::info!(instance = %self.id, ready_ms = self.task_started.elapsed().as_millis() as u64, "app instance ready");
        // Announced before the state is written: a wake is waiting for it.
        self.publish();
        if self.persisted.sleeping {
            self.persisted.sleeping = false;
            self.save().await;
        }
    }

    /// `running`: exit detection, health checks, the idle rule.
    async fn supervise(&mut self, d: &AppDesired, app: &AppSpec) {
        if self.inspect_due(INSPECT_RUNNING)
            && let Some(code) = self.task_exit().await
        {
            self.service_exited(app, code).await;
            return;
        }
        let now = Instant::now();
        if !self.stable && self.running_since.is_some_and(|since| now.duration_since(since) >= STABLE_RUN) {
            self.stable = true;
            self.crash.stable();
            if self.crash_latched.take().is_some() {
                tracing::info!(instance = %self.id, "app instance ran stably: no longer a crash loop");
            }
        }
        match &d.spec.health {
            Some(health) => {
                let due = *self.next_health.get_or_insert(now + health_gap(health));
                if self.answer.is_some() || (due <= now && self.checks.is_empty()) {
                    let timeout = secs(health.timeout_s.max(1));
                    let result = self.ask(d, timeout, timeout).await;
                    if result.is_some() {
                        self.next_health = Some(Instant::now() + health_gap(health));
                    }
                    match result {
                        None => {}
                        Some(Ok(())) => {
                            self.health_failures = 0;
                            self.healthy = Some(true);
                        }
                        // The agent before this one left it while it was starting.
                        Some(Err(e))
                            if health.command.is_some() && self.healthy.is_none() && now < self.start_deadline =>
                        {
                            self.unwell = Some(e);
                            self.next_probe = Instant::now() + self.probe_pause();
                            self.set(Phase::Starting, None);
                            return;
                        }
                        Some(Err(e)) => {
                            if self.health_failures == 0 {
                                self.failing_since = now;
                            }
                            self.health_failures += 1;
                            tracing::info!(instance = %self.id, failures = self.health_failures, error = %e, "health check failed");
                            if self.health_failures >= health.failure_threshold.max(1) {
                                tracing::warn!(instance = %self.id, reason = %e, "restarting app instance after failed health checks");
                                match self.stop_unwell(app).await {
                                    Ok(false) => {
                                        tracing::info!(instance = %self.id, "not restarted: the server stood still for want of memory, so these health checks do not count");
                                        self.health_failures = 0;
                                    }
                                    ended => {
                                        self.failure(and_ended(format!("unhealthy: {e}"), ended.map(|_| ()))).await
                                    }
                                }
                                return;
                            }
                        }
                    }
                }
            }
            None => {
                self.next_health = None;
                self.healthy = None;
            }
        }
        if self.next_sample <= Instant::now() {
            self.sample(d, app, SAMPLE_MAX_AGE).await;
            self.next_sample = Instant::now() + self.ctx.sample_interval;
        }
        let sleep_after = self.sleep_after(d, app);
        let requested = std::mem::take(&mut self.sleep_requested);
        if sleep_after.is_some() && (requested || self.idle.should_sleep(sleep_after, Instant::now())) {
            let _moving = self.moving().await;
            // Decided on a fresh count, never on a shared older one.
            self.sample(d, app, Duration::ZERO).await;
            let idle = self.idle.idle_since().is_some();
            if idle && (requested || self.idle.should_sleep(sleep_after, Instant::now())) {
                self.go_to_sleep(app, requested).await;
            }
        }
    }

    /// `sleep_after_s`, for instances something can wake: one without a
    /// TCP port has no router in front of it and never sleeps.
    fn sleep_after(&self, d: &AppDesired, app: &AppSpec) -> Option<Duration> {
        app.sleep_after_s.filter(|_| !tcp_ports(&d.spec).is_empty()).map(secs)
    }

    /// Counts the connections and reads the usage numbers.
    async fn sample(&mut self, d: &AppDesired, app: &AppSpec, max_age: Duration) {
        let ports = tcp_ports(&d.spec);
        let flows = if ports.is_empty() {
            Some(Flows::default())
        } else {
            match self.ctx.network.connections(max_age).await {
                Ok(all) => Some(conntrack::count_for(&all, self.address, &ports)),
                Err(e) => {
                    if !std::mem::replace(&mut self.count_warned, true) {
                        tracing::warn!(instance = %self.id, error = %e, "cannot count connections; the instance will not sleep");
                    }
                    None
                }
            }
        };
        let now = Instant::now();
        let visitors = flows.map(|flows| flows.open + flows.ended);
        self.idle.observe(visitors, now);
        let in_use = self.uses.any();
        if in_use {
            self.idle.touch(now);
        }
        self.connections = flows.map_or(0, |flows| flows.open);
        if in_use || visitors != Some(0) {
            self.persisted.last_active_at = Some(self.ctx.clock.now());
        }
        if let Some(c) = &self.container
            && let Some(usage) = self.ctx.runtime.cgroup_dir(&c.id).as_deref().and_then(crate::metrics::cgroup_usage)
        {
            // What it has of files above its limit is nobody's number.
            let limit = self.memory_limit(d);
            self.memory_bytes = usage.memory_bytes.min(limit);
            self.persisted.memory_bytes = self.memory_bytes;
            if crawl::near(usage.memory_bytes, limit) {
                self.next_memory_look.get_or_insert(now);
            }
            if let Some((at, before)) = self.last_cpu {
                let wall = now.duration_since(at).as_micros().max(1) as u64;
                let used = usage.cpu_usage_usec.saturating_sub(before);
                self.cpu_millis = u32::try_from(used.saturating_mul(1000) / wall).unwrap_or(u32::MAX);
            }
            self.last_cpu = Some((now, usage.cpu_usage_usec));
        }
        // Idle and able to sleep: a candidate when memory runs short.
        let candidate = self.sleep_after(d, app).and_then(|_| self.idle.idle_since());
        self.ctx.pressure.set_idle(&self.id, candidate, &self.sleep_now);
    }

    async fn go_to_sleep(&mut self, app: &AppSpec, for_memory: bool) {
        let Some(c) = self.container.clone() else { return };
        self.set(Phase::Dozing, None);
        self.publish();
        // Who comes from here on finds it dozing, and waits for it. Who came just before stays.
        if self.uses.any() {
            self.set(Phase::Running, None);
            self.idle.touch(Instant::now());
            return;
        }
        tracing::info!(instance = %self.id, for_memory, "putting idle app instance to sleep");
        self.ctx.pressure.set_idle(&self.id, None, &self.sleep_now);
        self.about_to_end(app).await;
        let began = Instant::now();
        match self.ctx.runtime.stop(&c.id, secs(app.stop_grace_s)).await {
            Ok(()) => {
                self.clear_running();
                self.persisted.sleeping = true;
                // Written before it is announced: an agent restart must
                // not take a sleeping instance for one to start.
                self.save().await;
                self.set(Phase::Sleeping, None);
                let stop_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
                tracing::info!(instance = %self.id, stop_ms, "app instance is asleep");
                self.ctx.logs.system(&self.id, "slept");
            }
            Err(e) => {
                tracing::warn!(instance = %self.id, error = %e, "cannot stop the idle instance; it stays awake");
                self.set(Phase::Running, None);
                self.check_task = true;
                self.idle.touch(Instant::now());
            }
        }
    }

    /// Stops the task (SIGTERM, SIGKILL after `stop_grace_s`). An error says
    /// that the task could not be ended; the next start tries again
    /// ([`Self::start`]).
    async fn stop_task(&mut self, app: &AppSpec) -> Result<(), String> {
        self.about_to_end(app).await;
        let Some(c) = &self.container else { return Ok(()) };
        let _moving = self.moving().await;
        self.ctx.runtime.stop(&c.id, secs(app.stop_grace_s)).await.map_err(|e| self.not_ended(&e))
    }

    /// [`Self::stop_task`] for an app whose health checks have failed. `false`: it was left alone and goes on
    /// ([`RuntimeDriver::stop_unwell`]).
    async fn stop_unwell(&mut self, app: &AppSpec) -> Result<bool, String> {
        self.about_to_end(app).await;
        let Some(c) = &self.container else { return Ok(true) };
        let moving = self.moving().await;
        let ended = self.ctx.runtime.stop_unwell(&c.id, secs(app.stop_grace_s), self.failing_since).await;
        drop(moving);
        if ended == Ok(false) && std::mem::take(&mut self.persisted.told) {
            self.save().await;
        }
        ended.map_err(|e| self.not_ended(&e))
    }

    fn not_ended(&self, e: &RuntimeError) -> String {
        tracing::warn!(instance = %self.id, error = %e, "cannot stop the task");
        format!("the task could not be ended: {e}")
    }

    /// Before the agent ends a task of a service that may come to an end. It is written down: whoever finds the task
    /// ended, a later agent too, must not take that for its end.
    async fn about_to_end(&mut self, app: &AppSpec) {
        if app.restart == Restart::OnFailure && !self.persisted.told {
            self.persisted.told = true;
            self.save().await;
        }
    }

    /// Whether it has come to its end, and is still to run what it ran then.
    fn has_ended(&self, d: &AppDesired, app: &AppSpec) -> bool {
        let ended = self.persisted.ended.as_deref();
        app.restart == Restart::OnFailure && ended.is_some_and(|hash| run_hash_matches(hash, &d.spec))
    }

    /// It runs: it can be the one that has to go when all containers
    /// together have no more memory ([`super::pressure`]).
    fn may_be_told_to_end(&self) {
        let Some(c) = &self.container else { return };
        if let (Some(cgroup), Some(d)) = (self.ctx.runtime.cgroup_dir(&c.id), &self.desired) {
            let counted = (!self.is_build()).then_some(d.spec.resources.memory_bytes);
            let has_disk = d.spec.app.as_ref().is_some_and(|app| app.container.writes());
            let (runtime, container) = (self.ctx.runtime.clone(), c.id.clone());
            let kill = Box::new(move || {
                runtime.kill_first(&container);
            });
            let one = Running { cgroup, counted, has_disk, end_now: self.end_now.clone(), kill };
            self.ctx.pressure.set_running(&self.id, one);
        }
    }

    /// Looks at the memory of the task when that is due, and ends one that is
    /// out of memory without the kernel's word ([`crawl`]).
    async fn mind_memory(&mut self, d: &AppDesired, kind: Kind) {
        let now = Instant::now();
        if self.next_memory_look.is_none_or(|at| at > now) {
            return;
        }
        self.next_memory_look = None;
        let Some(dir) = self.container.as_ref().and_then(|c| self.ctx.runtime.cgroup_dir(&c.id)) else { return };
        let limit = self.memory_limit(d);
        let is_near = |look: &Option<MemoryLook>| look.as_ref().is_some_and(|look| crawl::near(look.current, limit));
        let mut look = memory_look(&dir);
        if !is_near(&look) && self.alarm.is_none() {
            // Back to the usual samples, unless the kernel tells before the next one. What it took just now it does not tell.
            self.alarm = self.ctx.alarms.set(&dir.join("memory.events"), &self.held_back);
            look = memory_look(&dir);
        }
        self.next_memory_look = if is_near(&look) {
            hold_at(Some(&dir), limit);
            Some(now + crawl::CHECK_EVERY)
        } else {
            // Room is there for as long as it is used. Without an alarm nobody would give it back in time.
            if look.is_some() && self.alarm.is_some() {
                tell_at(&dir, limit);
            } else if look.is_some() {
                set_room(&dir, limit, ROOM_FOR_FILES);
            }
            // A service has samples, and those ask for the next one.
            (kind != Kind::Service).then_some(now + self.ctx.sample_interval)
        };
        match self.crawl.observe(now, look, limit) {
            Some(Finds::NeedsRoom) => self.give_room(&dir, limit),
            Some(Finds::Above) => self.end_out_of_memory(Limit::Own, "it keeps more than its limit").await,
            // One that runs once may take its time, and a build has limits of its own.
            Some(Finds::Crawls) if kind == Kind::OneOff => {}
            Some(Finds::Crawls) => {
                let why = "at its limit for 10 s, and waiting for memory at least half of that";
                self.end_out_of_memory(Limit::Own, why).await;
            }
            None => {}
        }
    }

    /// It reads the files that it uses again and again: more room for them, when the server has it.
    fn give_room(&mut self, dir: &Path, limit: u64) {
        let has = room(dir, limit);
        let Some(more) = crawl::more_room(has, self.ctx.pressure.available()) else { return };
        tracing::info!(instance = %self.id, mib = more >> 20, "app instance needs more room for its files above its limit");
        set_room(dir, limit, more);
        self.crawl.has_more_room(more - has);
    }

    /// Every process is ended at once, and the exit then recorded as an OOM and
    /// handled by the usual rules.
    async fn end_out_of_memory(&mut self, limit: Limit, why: &str) {
        if !matches!(self.phase, Phase::Starting | Phase::Running) {
            return;
        }
        let Some(c) = self.container.clone() else { return };
        tracing::warn!(instance = %self.id, "app instance is out of memory: {why}; ending it");
        self.crawl.reset();
        match self.ctx.runtime.end_now(&c.id).await {
            Ok(()) => {
                self.ended_for = Some(limit);
                self.next_memory_look = None;
                self.check_task = true;
            }
            Err(e) => {
                tracing::warn!(instance = %self.id, error = %e, "cannot end the instance that is out of memory");
                self.next_memory_look = Some(Instant::now() + crawl::CHECK_EVERY);
            }
        }
    }

    async fn service_exited(&mut self, app: &AppSpec, code: Option<u32>) {
        let last = self.record_exit(code).await;
        if last == Some(LastExit::Oom) {
            tracing::warn!(instance = %self.id, "app instance ended for memory");
        }
        if last.is_none()
            && app.restart == Restart::OnFailure
            && !self.persisted.told
            && let Some(c) = &self.container
        {
            tracing::info!(instance = %self.id, "app instance has come to its end");
            self.persisted.ended = Some(c.hash.clone());
            self.persisted.failures.clear();
            self.crash.reset();
            self.crash_latched = None;
            self.clear_running();
            self.set(Phase::Stopped, None);
            self.save().await;
            return;
        }
        self.failure(describe_exit(last, code)).await;
    }

    /// Records a failure of the instance and schedules the restart.
    async fn failure(&mut self, what: String) {
        let now = self.ctx.clock.now().unix_timestamp();
        let delay = self.crash.failure(now);
        self.persisted.failures = self.crash.failures().to_vec();
        self.clear_running();
        self.retry_at = Some(Instant::now() + delay);
        self.restart_pending = true;
        let wait = delay.as_secs().max(1);
        if self.crash.looping(now) {
            let message = format!(
                "crash_loop: {what} ({} failures in 10 minutes, threshold {THRESHOLD}); restarting in {wait}s",
                self.crash.recent(now)
            );
            tracing::warn!(instance = %self.id, error = %message, "app instance is in a crash loop");
            self.crash_latched = Some(message.clone());
            self.set(Phase::Failed, Some(message));
        } else {
            tracing::warn!(instance = %self.id, error = %what, restart_s = wait, "app instance failed; restarting with backoff");
            self.set(Phase::Restarting, Some(format!("{what}; restarting in {wait}s")));
            self.failed_with = Some(what);
        }
        self.save().await;
    }

    // ------------------------------------------------------------------
    // One-offs

    async fn step_oneoff(&mut self, d: &AppDesired, app: &AppSpec) {
        if self.persisted.oneoff_done == Some(d.generation) {
            if !matches!(self.phase, Phase::Stopped | Phase::Failed) {
                self.set(Phase::Stopped, None);
            }
            return;
        }
        if self.phase == Phase::Running {
            if let Some(b) = &app.build {
                self.watch_build(b).await;
            }
            if self.inspect_due(INSPECT_RUN)
                && let Some(code) = self.task_exit().await
            {
                if let Some(b) = &app.build {
                    let status = self.read_build(b).unwrap_or_default();
                    let failed = !status.is_done() && (code != Some(0) || status.failure.is_some());
                    if (!failed || leaves_compose(b, &status)) && !self.artifacts_are_there(b, failed).await {
                        // The control plane does not have all of it: looked at again in a moment.
                        return;
                    }
                }
                let last = self.record_exit(code).await;
                tracing::info!(instance = %self.id, exit_code = ?code, "one-off instance ended");
                self.persisted.oneoff_done = Some(d.generation);
                let mut message = (code != Some(0)).then(|| describe_exit(last, code));
                if let Some(b) = &app.build {
                    message = self.finish_build(d, b, last, code);
                }
                self.clear_running();
                self.set(Phase::Stopped, message);
                self.save().await;
            }
            return;
        }
        if self.waiting() {
            return;
        }
        self.retry_at = None;
        if self.persisted.oneoff_started == Some(d.generation) {
            // Started before and no longer running (the node or the agent
            // restarted in between): never run twice.
            tracing::warn!(instance = %self.id, "one-off instance was interrupted; it is not started again");
            self.persisted.oneoff_done = Some(d.generation);
            self.persisted.last_exit = Some(LastExit::Signal);
            self.persisted.exit_code = None;
            if app.build.is_some() {
                let verdict =
                    (BuildFailure::BuildFailed, "interrupted: the build did not end under this agent".to_owned());
                self.persisted.build = Some(build::conclude(self.build_status.take(), Some(verdict), None, ""));
            }
            self.clear_running();
            self.set(Phase::Failed, Some("interrupted: the run did not end under this agent".to_owned()));
            self.save().await;
            return;
        }
        // Builds beyond the node's limit wait for a running one to end.
        let permit = match &app.build {
            Some(_) => match self.ctx.build_slots.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.set(Phase::Pending, Some("queued: waiting for a running build to finish".to_owned()));
                    self.retry_at = Some(Instant::now() + BUILD_QUEUE_RETRY);
                    return;
                }
            },
            None => None,
        };
        if self.container.is_none() && !self.create(d, app).await {
            return;
        }
        // Recorded before the start: a crash in between never runs it twice.
        self.persisted.oneoff_started = Some(d.generation);
        self.save().await;
        if self.start(d, app, false).await {
            self.build_busy = permit.as_ref().map(|_| self.ctx.budget.busy());
            self.build_permit = permit;
            self.set(Phase::Running, None);
        } else {
            self.persisted.oneoff_started = None;
            // A build begins with a workspace that nobody has used.
            if app.build.is_some()
                && let Err(e) = self.remove_current(Duration::ZERO).await
            {
                tracing::warn!(instance = %self.id, error = %e, "cannot remove the container of a build that did not start");
            }
            self.save().await;
        }
    }

    // ------------------------------------------------------------------
    // Builds

    /// The limits that start with the task: wall time, I/O weight.
    fn begin_build(&mut self, b: &BuildSpec, cgroup: Option<&Path>, began: Instant) {
        self.run_deadline = Some(began + secs(b.timeout_s));
        self.next_build_poll = began + BUILD_POLL;
        self.next_disk_check = began + BUILD_DISK_CHECK;
        self.next_artifacts = began;
        self.artifacts_backoff.reset();
        self.failure_held_until = None;
        self.build_status = None;
        self.build_verdict = None;
        // The I/O controller is not delegated everywhere; memory, processes
        // and CPU are limited by the container's spec.
        if let Some(dir) = cgroup
            && let Err(e) = std::fs::write(dir.join("io.weight"), format!("default {}", b.io_weight.clamp(1, 10_000)))
        {
            tracing::warn!(instance = %self.id, error = %e, "cannot set the I/O weight of the build");
        }
    }

    /// While a build runs: its wall time, its workspace size, its status.
    async fn watch_build(&mut self, b: &BuildSpec) {
        let Some(c) = self.container.clone() else { return };
        let now = Instant::now();
        if self.build_permit.is_none() {
            // Adopted after an agent restart.
            self.build_permit = self.ctx.build_slots.clone().try_acquire_owned().ok();
        }
        if self.build_busy.is_none() {
            self.build_busy = Some(self.ctx.budget.busy());
        }
        let deadline = match self.run_deadline {
            Some(deadline) => deadline,
            None => {
                // Adopted: the wall time began with the task.
                let ran =
                    self.started_at.and_then(|s| Duration::try_from(self.ctx.clock.now() - s).ok()).unwrap_or_default();
                let deadline = now + secs(b.timeout_s).saturating_sub(ran);
                self.run_deadline = Some(deadline);
                deadline
            }
        };
        if self.build_verdict.is_none() {
            if now >= deadline {
                let detail = format!("the build did not finish within {} s", b.timeout_s);
                self.end_build(&c.id, BuildFailure::BuildTimeout, detail).await;
            } else if now >= self.next_disk_check {
                self.next_disk_check = now + BUILD_DISK_CHECK;
                let workspace = build::workspace_dir(&self.ctx.build_dir, &self.id);
                let used = tokio::task::spawn_blocking(move || crate::storage::tree::usage(&workspace))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map_or(0, |used| used.bytes);
                // The sandbox itself refuses what does not fit. What it has given up may be on the disk for a moment.
                if used > b.disk_bytes + b.disk_bytes / 8 {
                    let detail = format!("no space left: the workspace holds more than {} bytes", b.disk_bytes);
                    self.end_build(&c.id, BuildFailure::BuildFailed, detail).await;
                }
            }
        }
        if now >= self.next_build_poll {
            self.next_build_poll = now + BUILD_POLL;
            if let Some(status) = self.read_build(b) {
                let failed = status.failure.is_some() && leaves_compose(b, &status);
                if status.is_done() || failed {
                    self.artifacts_are_there(b, failed).await;
                }
                self.build_status = Some(self.reportable(b, status));
            }
        }
    }

    /// What the builder says now.
    fn read_build(&self, b: &BuildSpec) -> Option<BuildReport> {
        let container = self.container.as_ref()?;
        // Under an agent that has not started the build they are those of the spec as it is now. If what opened the
        // repository is not among them any more, then nobody in the build knows it either.
        let hidden = self.build_hidden.as_ref().unwrap_or(&b.hidden);
        build::read_status(&build::spec_dir(&self.ctx.run_dir, &container.id), hidden)
    }

    /// Whether this agent still has to bring what the build leaves behind.
    fn owes_artifacts(&self) -> bool {
        let sent = self.persisted.artifacts_sent == Some(self.persisted.generation);
        self.build_spec().is_some_and(|b| b.brings_artifacts) && !sent
    }

    /// A build is `done` once the control plane has all of it: it takes the images then. One that has failed and has a
    /// compose file says so once that file is there, or without it.
    fn reportable(&self, b: &BuildSpec, mut status: BuildReport) -> BuildReport {
        if !self.owes_artifacts() {
            return status;
        }
        if status.is_done() {
            status.phase = Some(BuildPhase::Pushing);
        } else if status.failure.is_some() && leaves_compose(b, &status) {
            if self.failure_held_until.is_some_and(|until| until <= Instant::now()) {
                status.leave_out_compose();
            } else {
                (status.failure, status.failure_detail, status.choice) = (None, None, None);
            }
        }
        status
    }

    /// Brings what a build has left behind to the control plane. `false`: that has not worked yet. A refusal ends a
    /// build that has gone well. For one that has failed, why it did matters more: it goes without its archive.
    async fn artifacts_are_there(&mut self, b: &BuildSpec, failed: bool) -> bool {
        let goes_on = failed || self.build_verdict.is_none();
        let Some(c) = self.container.clone().filter(|_| self.owes_artifacts() && goes_on) else {
            return true;
        };
        let now = Instant::now();
        if failed {
            let until = *self.failure_held_until.get_or_insert(now + FAILURE_HELD);
            if until <= now {
                return true;
            }
            // This is not the time that the build itself has.
            self.run_deadline = self.run_deadline.max(Some(until + FAILURE_HELD));
        }
        if self.next_artifacts > now {
            return false;
        }
        let refused = match build::read_artifacts(&build::spec_dir(&self.ctx.run_dir, &c.id)) {
            Ok(archive) => match self.ctx.artifacts.put(&b.deployment_id, archive).await {
                Ok(()) => {
                    self.persisted.artifacts_sent = Some(self.persisted.generation);
                    self.save().await;
                    // It may have ended while it waited for this.
                    self.check_task = true;
                    return true;
                }
                Err(e @ ApiError::Http { .. }) if !e.may_change() && !e.needs_renewal() => {
                    format!("the control plane did not take what the build left behind: {e}")
                }
                Err(e) => {
                    let wait = self.artifacts_backoff.next_delay().max(e.retry_after().unwrap_or_default());
                    tracing::warn!(instance = %self.id, error = %e, retry_s = wait.as_secs(), "cannot bring what the build left behind");
                    self.next_artifacts = Instant::now() + wait;
                    return false;
                }
            },
            Err(e) => format!("what the build left behind cannot be read: {e}"),
        };
        if failed {
            tracing::info!(instance = %self.id, reason = %refused, "the build's failure goes without its archive");
            self.failure_held_until = Some(now);
        } else {
            self.end_build(&c.id, BuildFailure::BuildFailed, refused).await;
        }
        true
    }

    /// Ends a build that broke a limit: every process of it is killed.
    async fn end_build(&mut self, container_id: &str, failure: BuildFailure, detail: String) {
        tracing::warn!(instance = %self.id, reason = ?failure, detail = %detail, "ending the build");
        self.ctx.logs.system(&self.id, detail.clone());
        self.build_verdict = Some((failure, detail));
        // Every process of it, without asking the runtime's sandbox.
        if let Err(e) = self.ctx.runtime.end_now(container_id).await {
            tracing::warn!(instance = %self.id, error = %e, "cannot kill the build; stopping it");
            if let Err(e) = self.ctx.runtime.stop(container_id, Duration::from_secs(1)).await {
                tracing::warn!(instance = %self.id, error = %e, "cannot stop the build");
            }
        }
        self.check_task = true;
    }

    /// Records how the build ended. Returns the instance message.
    fn finish_build(
        &mut self,
        d: &AppDesired,
        b: &BuildSpec,
        last: Option<LastExit>,
        code: Option<u32>,
    ) -> Option<String> {
        let mut status = self.read_build(b).or_else(|| self.build_status.take());
        if let Some(status) = status.as_mut().filter(|_| self.owes_artifacts()) {
            status.leave_out_compose();
        }
        let report = match status {
            // The control plane has all of it. What came after that is the export of the layer cache, which may fail.
            Some(status) if status.is_done() && !self.owes_artifacts() => status,
            status => {
                let too_large = || {
                    let limit = d.spec.resources.memory_bytes;
                    (BuildFailure::BuildOutOfMemory, format!("the build needed more than its {limit} bytes of memory"))
                };
                let verdict = self.build_verdict.take().or_else(|| (last == Some(LastExit::Oom)).then(too_large));
                build::conclude(status, verdict, code, &describe_exit(last, code))
            }
        };
        let message = report.failure.map(|f| {
            let name = serde_json::to_value(f).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
            match &report.failure_detail {
                Some(detail) => format!("{name}: {detail}"),
                None => name,
            }
        });
        tracing::info!(instance = %self.id, failure = ?report.failure, exit_code = ?code, "build ended");
        self.persisted.build = Some(report);
        self.build_status = None;
        message
    }

    // ------------------------------------------------------------------
    // Cron

    fn push_run(&mut self, run: RunReport) {
        self.persisted.runs.push(run);
        while self.persisted.runs.len() > RUNS_KEPT {
            // The oldest finished run goes first; the running one stays.
            let oldest = self.persisted.runs.iter().position(|r| r.state != RunOutcome::Running).unwrap_or(0);
            self.persisted.runs.remove(oldest);
        }
    }

    fn finish_run(&mut self, state: RunOutcome, exit_code: Option<u32>) {
        let now = self.ctx.clock.now();
        if let Some(run) = self.persisted.runs.iter_mut().rev().find(|r| r.state == RunOutcome::Running) {
            run.state = state;
            run.exit_code = exit_code;
            run.finished_at = Some(now);
        }
        self.run_deadline = None;
    }

    /// Runs the control plane has seen (finished ones) leave the report.
    async fn acknowledge(&mut self, acked: &[RunReport]) {
        let before = self.persisted.runs.len();
        self.persisted.runs.retain(|r| r.state == RunOutcome::Running || !acked.contains(r));
        if self.persisted.runs.len() != before {
            self.save().await;
        }
    }

    async fn step_cron(&mut self, d: &AppDesired, app: &AppSpec) {
        let Some(cron) = app.cron.clone() else { return };
        if self.phase == Phase::Running {
            if self.run_deadline.is_none() {
                // Adopted mid-run: the timeout counts from the run's start.
                let now = self.ctx.clock.now();
                let started = self
                    .persisted
                    .runs
                    .iter()
                    .rev()
                    .find(|r| r.state == RunOutcome::Running)
                    .and_then(|r| r.started_at);
                if started.is_none() {
                    self.push_run(RunReport {
                        scheduled_for: minute_of(self.started_at.unwrap_or(now)),
                        started_at: self.started_at.or(Some(now)),
                        finished_at: None,
                        state: RunOutcome::Running,
                        exit_code: None,
                    });
                }
                let elapsed = Duration::try_from(now - started.or(self.started_at).unwrap_or(now)).unwrap_or_default();
                self.run_deadline = Some(Instant::now() + secs(cron.timeout_s).saturating_sub(elapsed));
            }
            if self.inspect_due(INSPECT_RUN)
                && let Some(code) = self.task_exit().await
            {
                let last = self.record_exit(code).await;
                let state = if code == Some(0) { RunOutcome::Succeeded } else { RunOutcome::Failed };
                tracing::info!(instance = %self.id, exit_code = ?code, "cron run ended");
                self.finish_run(state, code);
                self.clear_running();
                self.set(Phase::Armed, (code != Some(0)).then(|| format!("last run: {}", describe_exit(last, code))));
                self.save().await;
            } else if self.run_deadline.is_some_and(|at| at <= Instant::now()) {
                tracing::warn!(instance = %self.id, timeout_s = cron.timeout_s, "cron run timed out; stopping it");
                let ended = self.stop_task(app).await;
                self.persisted.last_exit = Some(LastExit::Signal);
                self.persisted.exit_code = None;
                self.finish_run(RunOutcome::Timeout, None);
                self.clear_running();
                self.set(Phase::Armed, Some(and_ended(format!("last run: timeout after {}s", cron.timeout_s), ended)));
                self.save().await;
            }
        } else {
            // Not running: a run record left open by a previous process.
            if self.persisted.runs.iter().any(|r| r.state == RunOutcome::Running) {
                self.finish_run(RunOutcome::Failed, None);
                self.save().await;
            }
            // Armed once the image is here, so that a run starts at its minute.
            if self.armed_image.as_deref() != Some(d.spec.image.as_str()) {
                if self.waiting() {
                    return;
                }
                self.retry_at = None;
                if !self.ensure_image(d, app).await {
                    return;
                }
                self.armed_image = Some(d.spec.image.as_str().to_owned());
            }
            if self.phase != Phase::Armed {
                self.set(Phase::Armed, None);
            }
        }
        let minute = minute_of(self.ctx.clock.now());
        if self.persisted.last_fired.is_none() {
            // A schedule starts with the first minute after the instance
            // arrived, like a cron entry added mid-minute.
            self.persisted.last_fired = Some(minute);
            self.save().await;
        }
        if cron.schedule.matches(minute) && self.persisted.last_fired.is_none_or(|fired| fired < minute) {
            // Recorded (durably) before anything starts: never two runs
            // for one minute.
            self.persisted.last_fired = Some(minute);
            if self.phase == Phase::Running {
                tracing::info!(instance = %self.id, "cron run skipped: the previous run is still in progress");
                self.push_run(RunReport {
                    scheduled_for: minute,
                    started_at: None,
                    finished_at: None,
                    state: RunOutcome::SkippedOverlap,
                    exit_code: None,
                });
                self.save().await;
            } else {
                self.save().await;
                // A run that cannot start is recorded as failed.
                let _ = self.start_run(d, app, &cron, minute).await;
            }
        }
    }

    /// Starts a run in a fresh container. `Err` when it could not start.
    async fn start_run(
        &mut self,
        d: &AppDesired,
        app: &AppSpec,
        cron: &CronSpec,
        scheduled_for: OffsetDateTime,
    ) -> Result<(), String> {
        // The container (and log) of the previous run is kept until now.
        if self.container.is_some()
            && let Err(e) = self.remove_current(secs(app.stop_grace_s)).await
        {
            self.set(Phase::Armed, Some(format!("run failed to start: {e}")));
            return Err(e);
        }
        tracing::info!(instance = %self.id, scheduled_for = %scheduled_for, "starting cron run");
        let started = self.create(d, app).await && self.start(d, app, false).await;
        let now = self.ctx.clock.now();
        if started {
            self.push_run(RunReport {
                scheduled_for,
                started_at: Some(now),
                finished_at: None,
                state: RunOutcome::Running,
                exit_code: None,
            });
            self.run_deadline = Some(Instant::now() + secs(cron.timeout_s));
            self.set(Phase::Running, None);
            self.save().await;
            Ok(())
        } else {
            // Not retried: the next due minute is the next attempt.
            let reason = self.message.clone().unwrap_or_default();
            self.push_run(RunReport {
                scheduled_for,
                started_at: None,
                finished_at: Some(now),
                state: RunOutcome::Failed,
                exit_code: None,
            });
            if !self.permanent {
                self.retry_at = None;
                self.armed_image = None;
                self.set(Phase::Armed, Some(format!("run failed to start: {reason}")));
            }
            self.save().await;
            Err(reason)
        }
    }

    // ------------------------------------------------------------------
    // Operations

    async fn run_op(&mut self, op: AppOp) -> OpResult {
        let Some(d) = self.desired.clone() else { return Err("instance_not_found".to_owned()) };
        let Some(app) = d.spec.app.clone() else { return Err("instance_not_found".to_owned()) };
        match op {
            AppOp::Restart => {
                if Kind::of(&app) != Kind::Service
                    || d.run != RunState::Running
                    || !matches!(self.phase, Phase::Running | Phase::Starting)
                {
                    return Err("instance_not_running".to_owned());
                }
                let Some(c) = self.container.clone() else { return Err("instance_not_running".to_owned()) };
                tracing::info!(instance = %self.id, "restarting app instance (operation)");
                self.about_to_end(&app).await;
                let moving = self.moving().await;
                let stopped = self.ctx.runtime.stop(&c.id, secs(app.stop_grace_s)).await;
                drop(moving);
                stopped.map_err(|e| format!("restart_failed: {e}"))?;
                self.clear_running();
                self.crash.reset();
                self.crash_latched = None;
                self.persisted.failures.clear();
                self.persisted.restarts = self.persisted.restarts.saturating_add(1);
                self.restart_pending = false;
                let started = self.start(&d, &app, false).await;
                self.save().await;
                if started {
                    let started_at =
                        self.started_at.and_then(|s| s.format(&time::format_description::well_known::Rfc3339).ok());
                    Ok(serde_json::json!({ "started_at": started_at }))
                } else {
                    Err(format!("restart_failed: {}", self.message.clone().unwrap_or_default()))
                }
            }
            AppOp::Run => {
                let Some(cron) = app.cron.clone() else { return Err("not_a_cron_instance".to_owned()) };
                if d.run != RunState::Running {
                    return Err("instance_not_running".to_owned());
                }
                match self.phase {
                    Phase::Running => Ok(serde_json::json!({ "started": false })),
                    Phase::Armed => {
                        let now = self.ctx.clock.now();
                        let at = now.replace_nanosecond(0).unwrap_or(now);
                        match self.start_run(&d, &app, &cron, at).await {
                            Ok(()) => Ok(serde_json::json!({ "started": true })),
                            Err(e) => Err(format!("run_failed: {e}")),
                        }
                    }
                    _ => Err("instance_not_ready".to_owned()),
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Stopping and removal

    /// Desired `stopped`: the task is stopped, the container kept.
    async fn converge_stopped(&mut self, app: &AppSpec) {
        if self.phase == Phase::Stopped {
            return;
        }
        if self.waiting() && self.phase == Phase::Stopping {
            return;
        }
        if let Some(c) = self.container.clone()
            && self.phase != Phase::Sleeping
        {
            self.set(Phase::Stopping, None);
            self.publish();
            tracing::info!(instance = %self.id, "stopping app instance (desired state: stopped)");
            self.about_to_end(app).await;
            let _moving = self.moving().await;
            if let Err(e) = self.ctx.runtime.stop(&c.id, secs(app.stop_grace_s)).await {
                tracing::warn!(instance = %self.id, error = %e, "cannot stop the instance; retrying");
                self.retry_at = Some(Instant::now() + Duration::from_secs(5));
                return;
            }
        }
        if self.persisted.runs.iter().any(|r| r.state == RunOutcome::Running) {
            self.finish_run(RunOutcome::Failed, None);
        }
        self.clear_running();
        self.retry_at = None;
        self.crash_latched = None;
        self.restart_pending = false;
        self.wake_requested = false;
        self.persisted.sleeping = false;
        self.set(Phase::Stopped, None);
        self.save().await;
    }

    /// `volumes`: those that it writes to.
    async fn remove_container(&self, container_id: &str, volumes: &[String], grace: Duration) -> Result<(), String> {
        let moving = self.ctx.volume_locks.moving(volumes).await;
        self.ctx.runtime.remove(container_id, grace).await.map_err(|e| format!("remove failed: {e}"))?;
        drop(moving);
        if let Err(e) = self.ctx.network.detach(container_id, Some(self.address)).await {
            tracing::warn!(container = container_id, error = %e, "cannot detach the app network");
        }
        support::remove_etc_files(&support::etc_dir(&self.ctx.run_dir, container_id));
        let spec_dir = build::spec_dir(&self.ctx.run_dir, container_id);
        if std::fs::symlink_metadata(&spec_dir).is_ok()
            && let Err(e) = std::fs::remove_dir_all(&spec_dir)
        {
            tracing::warn!(container = container_id, error = %e, "cannot remove the build spec directory");
        }
        Ok(())
    }

    async fn remove_current(&mut self, grace: Duration) -> Result<(), String> {
        if let Some(c) = self.container.clone() {
            self.remove_container(&c.id, &c.volumes, grace).await?;
            self.container = None;
            self.files_dirty = true;
        }
        Ok(())
    }

    async fn remove_stale(&mut self) {
        let stale = std::mem::take(&mut self.stale);
        for w in stale {
            tracing::info!(instance = %self.id, container = %w.container_id, "removing previous app container");
            if let Err(e) = self.remove_container(&w.container_id, &written(&w), stop_grace(&w)).await {
                tracing::warn!(container = %w.container_id, error = %e, "cannot remove previous container; retrying");
                self.stale.push(w);
            }
        }
    }

    async fn retire(&mut self) {
        if self.waiting() && self.phase == Phase::Retiring {
            return;
        }
        if self.phase != Phase::Retiring {
            tracing::info!(instance = %self.id, "removing app instance");
            self.set(Phase::Retiring, None);
            self.publish();
        }
        self.ctx.pressure.remove(&self.id);
        self.boost = None;
        let stale = self.stale.iter().map(|w| (w.container_id.clone(), written(w), stop_grace(w)));
        let current = self.container.iter().map(|c| (c.id.clone(), c.volumes.clone(), self.stop_grace));
        for (id, volumes, grace) in stale.chain(current).collect::<Vec<_>>() {
            if let Err(e) = self.remove_container(&id, &volumes, grace).await {
                tracing::warn!(container = %id, error = %e, "cannot remove app container; retrying");
                self.retry_at = Some(Instant::now() + Duration::from_secs(5));
                return;
            }
        }
        self.stale.clear();
        self.container = None;
        // The workspace of a build goes with the instance.
        let workspace = build::workspace_dir(&self.ctx.build_dir, &self.id);
        if std::fs::symlink_metadata(&workspace).is_ok() {
            let removed = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(&workspace))
                .await
                .unwrap_or_else(|e| Err(std::io::Error::other(e)));
            if let Err(e) = removed {
                tracing::warn!(instance = %self.id, error = %e, "cannot remove the build workspace; retrying");
                self.retry_at = Some(Instant::now() + Duration::from_secs(5));
                return;
            }
        }
        let _ = std::fs::remove_file(persisted_path(&self.ctx.state, &self.id));
        self.set(Phase::Gone, None);
    }
}
