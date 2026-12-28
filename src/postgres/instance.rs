//! The supervisor task of one `postgres` instance.
//!
//! A level-triggered loop like the reconciler's, but for one instance and
//! with state the runtime cannot show (sleeping, convergence hash, backup
//! schedule), persisted in `<state>/postgres/<id>.json` (no secrets):
//!
//! * **create**: volume, image, network, files, container, start, wait for
//!   the socket, bootstrap/converge SQL, `running`;
//! * **converge** on spec changes without a restart (verifiers, timeouts,
//!   extensions, project roles, `ingress_from`, backup settings); settings,
//!   resources and image recreate the container (same volume and address);
//! * **sleep** after `sleep_after_s` without client backends: WAL switch,
//!   archive flush, smart → fast shutdown, task deleted (the container,
//!   its network namespace and address stay); **wake** starts the task again;
//! * **stop** (desired `stopped`): tenants locked out, WAL switched and
//!   archived, clean shutdown, `last_archived_wal` reported;
//! * **retire** (no longer desired): clean shutdown, container and network
//!   removed, the volume kept;
//! * base backups on a jittered schedule, the backup catalogue, the `dir`
//!   quota and the instance's operations.
//!
//! An agent restart adopts what runs: nothing is restarted.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::files::{self, Layout};
use super::spec::{BackupMode, InitSpec, PostgresSpec};
use super::wire::{PgConn, PgError};
use super::{OpResult, PgDesired, PgOp, PgView, Phase, apps, changes, data_api, messages, sql, verify, walg};
use crate::backoff::Backoff;
use crate::cgroup::{StartBoost, oom_kills};
use crate::network::NetworkDriver;
use crate::protocol::types::{
    BackupReport, CRASH_LOOP_EXITS, DataApiReport, DumpReport, ExitRecord, OOM_ACTIVITY_MAX, OomActivity, OomReport,
    PostgresReport, RETENTION_ERROR_MAX, VERIFY_ERROR_MAX, VerificationReport,
};
use crate::reconciler::support;
use crate::runtime::{
    BindMount, CreateRequest, ObservedWorkload, Puller, RuntimeDriver, TaskStatus, WorkloadKey, WorkloadKind,
    WorkloadNetwork,
};
use crate::state::StateDir;
use crate::storage::{AnyStorage, StorageDriver, VolumeUsage};
use crate::validate::{ContainerSpec, NetworkMode, RunState, Sandbox};

const TICK: Duration = Duration::from_secs(15);
/// How often the Data API's recorded error is read again while it is on.
const DATA_API_CHECK: Duration = Duration::from_secs(60);

/// A failed change of the Data API is tried again after 15 s, then once a minute (fleet-protocol.md
/// "Failure"): the console says so beside the reason.
fn data_api_backoff() -> Backoff {
    Backoff::new(Duration::from_secs(15), Duration::from_secs(60))
}
/// How often the apps' databases are looked at without a reason: an app may have changed what the
/// agent keeps, and their sizes go into the report.
const APPS_CHECK: Duration = Duration::from_secs(60);
const SMART_STOP: Duration = Duration::from_secs(10);
const FAST_STOP: Duration = Duration::from_secs(60);
const READY_TIMEOUT: Duration = Duration::from_secs(600);
/// Longest time a starting instance runs without its CPU limit.
const START_BOOST: Duration = Duration::from_secs(15);
/// How long the limit stays lifted once the instance accepts connections.
const START_SETTLE: Duration = Duration::from_secs(2);
/// CPU of a restore's WAL replay (a restore into a new database, in place,
/// or a move; not a verification, which is background work): its limit is
/// lifted to this until recovery has finished. Replay starts WAL-G once per
/// segment (Go start, TLS, decryption); at the free tier's 250 millicores a
/// restore into a new free database took 7x as long as the same WAL in place
/// on a paid one (PITR drill, order 25). Capped, not unlimited: a replay can
/// take minutes on a node shared with other databases.
const RESTORE_BOOST_MILLIS: u64 = 2000;
/// How long a start trusts `postmaster.pid` before it polls the socket.
const PID_FILE_GRACE: Duration = Duration::from_secs(10);
const RESTORE_TIMEOUT: Duration = Duration::from_secs(12 * 3600);
const ARCHIVE_WAIT_SLEEP: Duration = Duration::from_secs(60);
const CATALOGUE_INTERVAL: time::Duration = time::Duration::hours(1);
const SQL_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PIDS_LIMIT: u32 = 1024;
/// How often a database waiting for an initialisation slot retries.
const INIT_SLOT_POLL: Duration = Duration::from_millis(500);
/// When a restore verification that could not take the node's background
/// turn tries again.
const VERIFY_RETRY: Duration = Duration::from_secs(60);

/// Shared by every instance task of the node.
pub struct PgContext<R, N> {
    pub runtime: Arc<R>,
    pub network: Arc<N>,
    pub storage: Arc<AnyStorage>,
    pub puller: Arc<Puller<R>>,
    pub state: StateDir,
    pub run_dir: PathBuf,
    pub instance_dns: Vec<Ipv4Addr>,
    /// Extra `/etc/hosts` entries (dev only).
    pub extra_hosts: Vec<(String, Ipv4Addr)>,
    pub usage: watch::Receiver<Arc<VolumeUsage>>,
    /// Bumped whenever a task on the node exits.
    pub exits: watch::Receiver<u64>,
    /// Notified whenever a view changes (the reconciler republishes).
    pub changed: Arc<Notify>,
    /// The node's background-work budget (#38): base backups take their
    /// turn from it; restores mark it busy.
    pub budget: crate::budget::Budget,
    /// `backup-push` rate limits.
    pub backup_limits: walg::RateLimits,
    /// How often a paid (PITR) database ships the WAL it is writing
    /// ([`walg::wal_tail_push`]); `None` turns it off.
    pub wal_tail: Option<Duration>,
    /// See [`crate::config::Config::unknown_for`].
    pub unknown_for: Duration,
    /// Puts a backup download's dump to its presigned URL.
    pub uploader: Arc<crate::logs::upload::Uploader>,
    /// New clusters initialising at once on this node (`initdb` and the
    /// first bootstrap are I/O heavy; wakes and restarts are not limited).
    pub init_slots: Arc<Semaphore>,
    /// The memory-pressure rule shared with app instances: an idle
    /// database that may sleep is a candidate when a wake finds memory
    /// short.
    pub pressure: crate::app::pressure::Pressure,
}

/// The reconciler's side of a running instance task.
pub struct Spawned {
    pub view: watch::Receiver<PgView>,
    pub desired: watch::Sender<Option<PgDesired>>,
    pub ops: mpsc::Sender<(PgOp, oneshot::Sender<OpResult>)>,
    pub wake: Arc<Notify>,
    pub task: JoinHandle<()>,
}

/// `resources`, `image` and the volume: what needs a new container
/// (recorded as the container's spec-hash label).
///
/// `settings` are not part of it: they live in `postgresql.conf`, which is
/// reloaded. A setting that only takes effect at server start waits for the
/// next start (a wake, an image or resource change) and is reported as
/// `pending_restart` meanwhile; a settings change never restarts a database
/// by itself.
pub fn restart_hash(spec: &PostgresSpec) -> String {
    let mut h = Sha256::new();
    h.update(b"pg-v2\0");
    h.update(spec.image.as_str().as_bytes());
    h.update(format!("\0{}\0{}\0{}\0", spec.resources.cpu_millis, spec.resources.memory_bytes, spec.volume.id));
    // Only when sent: the specs of today keep their hash, and an agent upgrade restarts nothing.
    if let Some(max) = spec.resources.cpu_max_millis {
        h.update(format!("cpu_max={max}\0"));
    }
    data_encoding::HEXLOWER.encode(&h.finalize()[..16])
}

/// A database's memory: `memory.low` is what it is guaranteed (`memory_bytes`, what its
/// settings follow), `memory.max` its limit (`memory_max_bytes`, else the same). Not part of
/// [`restart_hash`]: both are written to the running task.
fn set_memory(cgroup: Option<&std::path::Path>, spec: &PostgresSpec) {
    crate::cgroup::set_memory(cgroup, spec.resources.memory_bytes, Some(spec.resources.memory_limit()));
}

/// The label of containers created by agents before `pg-v2` (it covered
/// `settings` too). An adopted container with this label for the current
/// spec is current: upgrading the agent restarts nothing.
fn restart_hash_v1(spec: &PostgresSpec) -> String {
    let mut h = Sha256::new();
    h.update(b"pg-v1\0");
    h.update(spec.image.as_str().as_bytes());
    h.update(format!("\0{}\0{}\0{}\0", spec.resources.cpu_millis, spec.resources.memory_bytes, spec.volume.id));
    for (k, v) in &spec.settings {
        h.update(format!("{k}={v}\0"));
    }
    data_encoding::HEXLOWER.encode(&h.finalize()[..16])
}

/// The restart hash an adopted container stands for under the current spec.
fn adopted_hash(label: &str, spec: &PostgresSpec) -> String {
    if label == restart_hash_v1(spec) { restart_hash(spec) } else { label.to_owned() }
}

/// Deterministic per-instance jitter in `[0, max)`.
/// Pressure stall totals ("some", microseconds) for memory and I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stalls {
    memory_us: u64,
    io_us: u64,
}

/// Stall time between two readings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StallDelta {
    memory_ms: u64,
    io_ms: u64,
}

impl Stalls {
    /// The node's cgroup (`/sys/fs/cgroup/*.pressure`), else the host's
    /// (`/proc/pressure/*`); `None` without PSI.
    fn now() -> Option<Self> {
        let read = |name: &str| {
            [format!("/sys/fs/cgroup/{name}.pressure"), format!("/proc/pressure/{name}")]
                .iter()
                .find_map(|path| std::fs::read_to_string(path).ok().and_then(|text| some_total(&text)))
        };
        Some(Self { memory_us: read("memory")?, io_us: read("io")? })
    }
}

/// Stall time between two readings.
fn stalled(before: Option<Stalls>, after: Option<Stalls>) -> Option<StallDelta> {
    let (before, after) = (before?, after?);
    Some(StallDelta {
        memory_ms: after.memory_us.saturating_sub(before.memory_us) / 1000,
        io_ms: after.io_us.saturating_sub(before.io_us) / 1000,
    })
}

/// `total=` of the `some` line of a PSI file.
fn some_total(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("some "))?;
    line.split_whitespace().find_map(|f| f.strip_prefix("total="))?.parse().ok()
}

fn jitter(id: &str, salt: &str, max: Duration) -> Duration {
    let digest = Sha256::digest(format!("{id}\0{salt}").as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let max_ms = max.as_millis().max(1) as u64;
    Duration::from_millis(u64::from_be_bytes(bytes) % max_ms)
}

/// Memory a base backup needs next to the node's reserve: WAL-G's heap is
/// capped near 48 MiB on the free tier, plus its stack and buffers.
const BACKUP_MEMORY: u64 = 96 * 1024 * 1024;
/// When a deferred scheduled backup is tried again.
const BACKUP_DEFER_RETRY: time::Duration = time::Duration::minutes(10);
const BACKUP_DEFERRED: &str = "deferred: the node is busy";
/// Up to this much is added to a sleeping database's deferred retry.
const BACKUP_DEFER_SPREAD: Duration = Duration::from_secs(5 * 60);

/// A stop is followed by a restore somewhere else (move, tier change, drain).
/// A sleeping database that archives but never had a base backup (its first
/// one deferred, then it slept) has nothing to restore from: it is woken
/// once so the running path takes one.
fn wake_before_stop(archives: bool, has_backup: bool, tried: bool) -> bool {
    archives && !has_backup && !tried
}

/// What a sleeping database whose scheduled base backup is due does.
#[derive(Debug, PartialEq, Eq)]
enum AsleepBackup {
    /// Wake it: the node has the background turn for it.
    Wake,
    /// No new WAL since the last backup: nothing to back up.
    Skip,
    /// The node would defer the backup: stay asleep, try later.
    Defer(crate::budget::Defer),
}

/// `needed`: new WAL since the last backup; `turn`: whether the node's
/// background turn is free under a scheduled job's rules.
fn asleep_backup(needed: bool, turn: Result<(), crate::budget::Defer>) -> AsleepBackup {
    match (needed, turn) {
        (false, _) => AsleepBackup::Skip,
        (true, Ok(())) => AsleepBackup::Wake,
        (true, Err(why)) => AsleepBackup::Defer(why),
    }
}

/// Whether the node is too short of memory (`MemAvailable`) to start a
/// scheduled base backup. Unknown counts as enough.
fn backup_memory_short(available: Option<u64>) -> bool {
    available.is_some_and(|a| a < BACKUP_MEMORY + crate::app::pressure::DEFAULT_RESERVE_BYTES)
}

/// The tenant warning (#45): on from 75 % of the quota, off under 70 %, so
/// a volume near the line does not flap.
fn disk_high(used: u64, quota: u64, was: bool) -> bool {
    let percent = u128::from(used) * 100 / u128::from(quota.max(1));
    if was { percent >= 70 } else { percent >= 75 }
}

/// The window of [`recent_exits`].
const CRASH_WINDOW: time::Duration = time::Duration::minutes(10);
/// Exits kept in the persisted state.
const EXITS_KEPT: usize = 10;

/// Records an unexpected exit; keeps the last [`EXITS_KEPT`].
fn record_exit(exits: &mut Vec<ExitRecord>, reason: &str, at: OffsetDateTime) {
    exits.push(ExitRecord { at, reason: reason.to_owned() });
    let extra = exits.len().saturating_sub(EXITS_KEPT);
    exits.drain(..extra);
}

/// The exits of the last 10 minutes, oldest first.
fn recent_exits(exits: &[ExitRecord], now: OffsetDateTime) -> Vec<ExitRecord> {
    exits.iter().filter(|e| e.at > now - CRASH_WINDOW).cloned().collect()
}

/// Reports how deleting backups past the retention went (#33): a success
/// clears the failures, a failure counts one more with its time and the
/// start of its (redacted) error.
fn record_retention(report: &mut PostgresReport, retention: Result<(), String>, now: OffsetDateTime) {
    match retention {
        Ok(()) => {
            report.retention_failures = 0;
            report.retention_failed_at = None;
            report.retention_error = None;
        }
        Err(e) => {
            report.retention_failures = report.retention_failures.saturating_add(1);
            report.retention_failed_at = Some(now);
            report.retention_error = Some(e.trim().chars().take(RETENTION_ERROR_MAX).collect());
        }
    }
}

/// Rows of [`sql::ACTIVITY`]: query id, duration in ms, role name.
pub(super) fn parse_activity(rows: Vec<super::wire::Row>) -> Vec<OomActivity> {
    rows.into_iter()
        .filter_map(|row| {
            let mut cells = row.into_iter();
            let queryid = cells.next().flatten().and_then(|v| v.parse::<i64>().ok());
            let duration_ms = cells.next().flatten().and_then(|v| v.parse::<i64>().ok())?.max(0);
            let mut usename = cells.next().flatten().unwrap_or_default();
            // Role names are at most 63 bytes; never more in the report.
            while usename.len() > 63 {
                usename.pop();
            }
            Some(OomActivity { queryid, duration_ms, usename })
        })
        .take(OOM_ACTIVITY_MAX)
        .collect()
}

/// Cuts `s` to at most `max` bytes on a character boundary.
pub(super) fn truncate(s: &mut String, max: usize) {
    while s.len() > max {
        s.pop();
    }
}

fn backup_interval(spec: &PostgresSpec) -> Option<(time::Duration, Duration)> {
    let b = spec.archives()?;
    let interval = Duration::from_secs(u64::from(b.base_backup_interval_h) * 3600);
    let spread = (interval / 10).min(Duration::from_secs(3600));
    Some((time::Duration::try_from(interval).unwrap_or(time::Duration::DAY), spread))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Persisted {
    generation: u64,
    restarts: u32,
    sleeping: bool,
    stopped: bool,
    sql_hash: Option<String>,
    /// What [`Actor::converge_data_api`] last applied (a hash of the `data_api` field).
    data_api_hash: Option<String>,
    /// The spec's `apps` that [`Actor::converge_apps`] last went through (a hash).
    apps_hash: Option<String>,
    /// The extensions it made, by app.
    app_extensions: BTreeMap<String, String>,
    /// Whether the report's `over_quota` is in the database. Not so at first: a restored one is as
    /// read-only as its source was.
    quota_told: bool,
    restore_done: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    last_backup_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    next_backup_at: Option<OffsetDateTime>,
    xid_at_backup: Option<String>,
    xid_at_sleep: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    catalogue_at: Option<OffsetDateTime>,
    /// Where the fields above and the report's backups are ([`files::backup_place`]): empty without
    /// backup storage, `None` in the state of an agent that did not keep it.
    backup_place: Option<String>,
    /// Since when, if that changed: the server's archive statistics from before are of another place.
    #[serde(with = "time::serde::rfc3339::option")]
    backup_place_since: Option<OffsetDateTime>,
    report: PostgresReport,
    /// Unexpected exits of the server, the last [`EXITS_KEPT`] (#39).
    exits: Vec<ExitRecord>,
}

impl Persisted {
    /// Backups go to `place` from now on: nothing recorded of `before` holds there. Returns whether
    /// that is another place; its first base backup is then still to be planned.
    fn backups_go_to(&mut self, place: String, before: &str, now: OffsetDateTime) -> bool {
        let moved = place != before;
        if moved {
            self.last_backup_at = None;
            self.next_backup_at = None;
            self.xid_at_backup = None;
            self.catalogue_at = None;
            self.backup_place_since = now.replace_nanosecond(0).ok();
            let r = &mut self.report;
            r.backups.clear();
            r.last_archived_wal = None;
            r.last_archived_wal_at = None;
            (r.archive_failing, r.backup_no_room) = (false, false);
            r.backup_unchanged_at = None;
            (r.wal_tail_at, r.wal_tail_commit_at, r.wal_tail_commit_xid) = (None, None, None);
            (r.retention_failures, r.retention_failed_at, r.retention_error) = (0, None, None);
        }
        self.backup_place = Some(place);
        moved
    }

    /// The last segment archived and the time of the last failure, from a [`sql::STATS`] row.
    fn archiver(&self, row: &[Option<String>]) -> (Option<(String, OffsetDateTime)>, Option<OffsetDateTime>) {
        let col = |i: usize| row.get(i).cloned().flatten();
        let at = |i: usize| {
            col(i)
                .and_then(|v| v.parse().ok())
                .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
                .filter(|at| self.backup_place_since.is_none_or(|since| *at >= since))
        };
        (col(2).zip(at(3)), at(4))
    }
}

#[derive(Clone, Debug)]
struct Current {
    id: String,
    hash: String,
}

struct Actor<R, N> {
    id: String,
    ctx: Arc<PgContext<R, N>>,
    address: Ipv4Addr,
    volume_id: String,
    desired_rx: watch::Receiver<Option<PgDesired>>,
    desired: Option<PgDesired>,
    ops: mpsc::Receiver<(PgOp, oneshot::Sender<OpResult>)>,
    wake: Arc<Notify>,
    view_tx: watch::Sender<PgView>,
    exits: watch::Receiver<u64>,
    usage: watch::Receiver<Arc<VolumeUsage>>,
    layout: Option<Layout>,
    /// Quota the volume was last prepared with (re-applied when it changes).
    prepared_quota: Option<u64>,
    container: Option<Current>,
    stale: Vec<ObservedWorkload>,
    phase: Phase,
    message: Option<String>,
    started_at: Option<OffsetDateTime>,
    persisted: Persisted,
    retry_at: Option<Instant>,
    backoff: Backoff,
    /// A failed convergence of the Data API, tried again then.
    data_api_retry: Option<Instant>,
    data_api_backoff: Backoff,
    data_api_checked_at: Instant,
    /// The next look at the apps' databases, sooner after a failure.
    apps_at: Instant,
    apps_backoff: Backoff,
    next_tick: Instant,
    idle_since: Option<Instant>,
    /// Asked to sleep now by the memory-pressure rule.
    sleep_now: Arc<Notify>,
    wake_requested: bool,
    /// This agent found an unfinished copy running ([`Actor::unfinished_copy`]).
    copy_left: bool,
    /// Woken for maintenance: sleep again as soon as nobody is connected.
    sleep_soon: bool,
    files_dirty: bool,
    check_task: bool,
    /// Since then nobody knows whether the task runs, and the server has not answered either.
    unknown_since: Option<Instant>,
    /// Held while a new cluster initialises.
    init_permit: Option<OwnedSemaphorePermit>,
    /// The node's background turn, held by a restore verification from its
    /// restore to the end of its checks (#38).
    verify_permit: Option<OwnedSemaphorePermit>,
    /// A base backup running next to the supervisor loop.
    backup_job: Option<BackupJob>,
    /// A first base backup was started for this stop (tried once per stop).
    stop_backup_tried: bool,
    /// The CPU limit of the running task is lifted while it starts.
    boost: Option<StartBoost>,
    /// `oom_kill` of the running task's cgroup already counted.
    oom_seen: u64,
    /// The last tick's activity snapshot (reported with the next kill).
    activity: Vec<OomActivity>,
    /// The previous CPU sample: when, and the cgroup's `usage_usec`.
    last_cpu: Option<(Instant, u64)>,
    /// The next look at the WAL being written (paid databases).
    wal_tail_at: Instant,
    /// The push of the WAL being written, running next to the loop.
    wal_tail_job: Option<JoinHandle<Result<String, String>>>,
    /// What the last push started with (not shipped again).
    wal_tail_sent: Option<walg::WalPosition>,
    /// The flushed WAL position the running push copies up to.
    wal_tail_inflight: Option<u64>,
    /// Stored WAL and the mark waiting for it (the restore window's end).
    wal_tail: WalTail,
    /// The last push failed (logged once until one succeeds).
    wal_tail_failing: bool,
}

/// One [`sql::WAL_TAIL_MARK`] reading: the server clock, the newest commit
/// then, and the WAL insert position after both.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TailMark {
    at: OffsetDateTime,
    commit_at: OffsetDateTime,
    /// The newest commit's transaction id: a restore to it stops right
    /// after that commit (`recovery_target_xid`).
    commit_xid: Option<u32>,
    need: u64,
}

impl TailMark {
    /// `None` without a commit since the server started (or a malformed row).
    fn parse(row: &[Option<String>]) -> Option<Self> {
        let micros = |i: usize| -> Option<OffsetDateTime> {
            let v: i128 = row.get(i)?.as_deref()?.parse().ok()?;
            OffsetDateTime::from_unix_timestamp_nanos(v.checked_mul(1000)?).ok()
        };
        let need = walg::parse_lsn(row.get(2)?.as_deref()?)?;
        let commit_xid = row.get(3).and_then(|v| v.as_deref()).and_then(|v| v.parse().ok());
        Some(Self { at: micros(0)?, commit_at: micros(1)?, commit_xid, need })
    }
}

/// The WAL known to be in storage and the one mark waiting for it. A mark
/// stays until stored WAL covers it: under steady writes the newest mark is
/// never covered by the push already done, so a mark replaced at every look
/// would never be reported.
#[derive(Debug, Default)]
struct WalTail {
    stored: Option<u64>,
    mark: Option<TailMark>,
}

impl WalTail {
    fn stored_up_to(&mut self, position: Option<u64>) {
        self.stored = self.stored.max(position);
    }

    fn wants_mark(&self) -> bool {
        self.mark.is_none()
    }

    fn offer(&mut self, mark: TailMark) {
        if self.mark.is_none() {
            self.mark = Some(mark);
        }
    }

    /// The pending mark once stored WAL covers it.
    fn take_covered(&mut self) -> Option<TailMark> {
        let need = self.mark.as_ref()?.need;
        walg::wal_covers(self.stored?, need).then(|| self.mark.take()).flatten()
    }
}

/// Starts the task of one instance. `desired: None` retires whatever
/// containers `observed` lists (an instance that is no longer desired).
pub fn spawn<R: RuntimeDriver, N: NetworkDriver>(
    ctx: Arc<PgContext<R, N>>,
    id: String,
    address: Ipv4Addr,
    volume_id: String,
    desired: Option<PgDesired>,
    observed: Vec<ObservedWorkload>,
) -> Spawned {
    let (desired_tx, desired_rx) = watch::channel(desired.clone());
    let (ops_tx, ops_rx) = mpsc::channel(16);
    let wake = Arc::new(Notify::new());
    let view = PgView {
        generation: desired.as_ref().map_or(0, |d| d.generation),
        address: Some(address),
        volume_id: volume_id.clone(),
        ..Default::default()
    };
    let (view_tx, view_rx) = watch::channel(view);
    let path = persisted_path(&ctx.state, &id);
    let persisted: Persisted = match ctx.state.read_json_opt(&path) {
        Ok(p) => p.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(instance = %id, error = %e, "ignoring unreadable postgres state");
            Persisted::default()
        }
    };
    let actor = Actor {
        id,
        exits: ctx.exits.clone(),
        usage: ctx.usage.clone(),
        ctx,
        address,
        volume_id,
        desired_rx,
        desired,
        ops: ops_rx,
        wake: wake.clone(),
        view_tx,
        layout: None,
        prepared_quota: None,
        container: None,
        stale: Vec::new(),
        phase: Phase::Pending,
        message: None,
        started_at: None,
        persisted,
        retry_at: None,
        backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(300)),
        data_api_retry: None,
        data_api_backoff: data_api_backoff(),
        data_api_checked_at: Instant::now(),
        apps_at: Instant::now(),
        apps_backoff: data_api_backoff(),
        next_tick: Instant::now() + TICK,
        idle_since: None,
        sleep_now: Arc::new(Notify::new()),
        wake_requested: false,
        copy_left: false,
        sleep_soon: false,
        files_dirty: true,
        check_task: false,
        unknown_since: None,
        init_permit: None,
        verify_permit: None,
        last_cpu: None,
        backup_job: None,
        stop_backup_tried: false,
        boost: None,
        oom_seen: 0,
        activity: Vec::new(),
        wal_tail_at: Instant::now(),
        wal_tail_job: None,
        wal_tail_sent: None,
        wal_tail_inflight: None,
        wal_tail: WalTail::default(),
        wal_tail_failing: false,
    };
    let task = tokio::spawn(actor.run(observed));
    Spawned { view: view_rx, desired: desired_tx, ops: ops_tx, wake, task }
}

/// `wal-g backup-push` and retention, run as their own task: a base backup
/// can take hours, and the database keeps converging meanwhile.
struct BackupJob {
    task: JoinHandle<Result<Pushed, String>>,
    began: Instant,
    /// [`Persisted::backup_place`] when it started.
    place: Option<String>,
    /// `postgres.backup` operations answered when this backup ends.
    waiters: Vec<oneshot::Sender<OpResult>>,
}

/// A base backup that was pushed, and how its retention went.
struct Pushed {
    out: String,
    retention: Result<(), String>,
}

/// Resolves when the running backup ends; never without one.
async fn backup_finished(job: &mut Option<BackupJob>) -> Result<Pushed, String> {
    match job {
        Some(j) => (&mut j.task).await.unwrap_or_else(|e| Err(format!("backup task ended: {e}"))),
        None => std::future::pending().await,
    }
}

/// What a WAL-G failure begins with when the storage had no room.
const NO_ROOM: &str = "the backup storage has no room: ";
/// The full backups the agent keeps when the server's own disk has no room for one more.
const FULLS_WITHOUT_ROOM: u32 = 2;
/// When a scheduled backup that found no room is tried again: every try writes until it is refused.
const NO_ROOM_RETRY: time::Duration = time::Duration::hours(6);

/// A WAL-G command that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WalgFailure {
    /// Begins with [`NO_ROOM`] when that was it; carries the redacted end of the output.
    said: String,
    /// The base backup that found no room: its parts so far are still in the storage.
    left: Option<String>,
}

impl WalgFailure {
    fn no_room(&self) -> bool {
        self.said.starts_with(NO_ROOM)
    }
}

/// Runs a WAL-G command in the instance's container.
async fn exec_walg<R: RuntimeDriver>(
    runtime: &R,
    container_id: &str,
    request: crate::runtime::ExecRequest,
    secrets: &[String],
) -> Result<String, WalgFailure> {
    let failed = |said: String| WalgFailure { said, left: None };
    let out = runtime.exec(container_id, request).await.map_err(|e| failed(e.to_string()))?;
    let text = format!("{}\n{}", out.stdout, out.stderr);
    if out.exit_code == 0 {
        return Ok(text);
    }
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let said = format!("wal-g exited with {}: {}", out.exit_code, walg::redact_tail(&text, &secrets, 400));
    if walg::refused_for_room(&text) {
        return Err(WalgFailure { said: format!("{NO_ROOM}{said}"), left: walg::started_backup(&text) });
    }
    Err(failed(said))
}

/// What [`push_making_room`] has WAL-G do.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Push,
    /// Deletes what a base backup that was refused has stored.
    Remove(String),
    /// Deletes the full backups past the number to keep, and the WAL only they need.
    Retain,
}

/// A base backup; when the storage has no room for it, what it stored goes (retention would leave
/// it: it looks only at what is older than the backups it keeps), fewer full backups are kept, and
/// it is tried once more. Never a third time.
async fn push_making_room<F>(walg: impl Fn(Step) -> F) -> Result<String, WalgFailure>
where
    F: Future<Output = Result<String, WalgFailure>>,
{
    // An error here is no reason to stop: nothing to remove is one, too (the first part refused).
    let removed = |result: Result<String, WalgFailure>| {
        if let Err(e) = result {
            tracing::warn!(error = %e.said, "the parts of a refused base backup were not removed");
        }
    };
    let refused = match walg(Step::Push).await {
        Err(refused) if refused.no_room() => refused,
        pushed => return pushed,
    };
    tracing::warn!(error = %refused.said, "no room for a base backup: older ones go, then once more");
    if let Some(name) = refused.left {
        removed(walg(Step::Remove(name)).await);
    }
    walg(Step::Retain).await?;
    let again = walg(Step::Push).await;
    if let Err(WalgFailure { left: Some(name), .. }) = &again {
        removed(walg(Step::Remove(name.clone())).await);
    }
    again
}

/// Makes `main` read-only (`over`) or writable, unless it is so already; `before` is what the
/// instance reported until now. Returns whether anything changed.
///
/// A session keeps the default it began with, and a router keeps sessions for as long as somebody
/// uses them. So the tenant's end both ways: otherwise a busy app could not write after the
/// database could.
pub(super) async fn tell_quota(c: &mut PgConn, over: bool, before: bool) -> Result<bool, PgError> {
    let is = c.query_one(sql::QUOTA_STATE, SQL_TIMEOUT).await?.as_deref() == Some("true");
    if is != over {
        c.query(if over { sql::QUOTA_ON } else { sql::QUOTA_OFF }, SQL_TIMEOUT).await?;
    }
    let changed = is != over || before != over;
    if changed {
        c.query(sql::TERMINATE_TENANTS, SQL_TIMEOUT).await?;
    }
    Ok(changed)
}

fn owned_secrets(spec: &PostgresSpec) -> Vec<String> {
    spec.secrets().into_iter().map(str::to_owned).collect()
}

fn persisted_path(state: &StateDir, id: &str) -> PathBuf {
    state.root().join("postgres").join(format!("{id}.json"))
}

impl<R: RuntimeDriver, N: NetworkDriver> Actor<R, N> {
    async fn run(mut self, observed: Vec<ObservedWorkload>) {
        self.adopt(observed);
        self.publish();
        loop {
            self.step().await;
            self.publish();
            if self.phase != Phase::Running {
                self.ctx.pressure.remove(&self.id);
            }
            if self.phase == Phase::Gone {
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
                    let next = self.desired_rx.borrow_and_update().clone();
                    self.update_desired(next);
                }
                Some((op, reply)) = self.ops.recv() => {
                    self.run_op(op, reply).await;
                }
                result = backup_finished(&mut self.backup_job) => {
                    self.finish_backup(result).await;
                }
                () = self.sleep_now.notified() => {
                    if self.phase == Phase::Running {
                        // Memory is short and this database is the one idle
                        // longest: it sleeps at the next look (if still idle).
                        self.sleep_soon = true;
                        self.next_tick = Instant::now();
                    }
                }
                () = self.wake.notified() => {
                    if self.phase == Phase::Running {
                        // A router is about to connect: not idle. (Also the
                        // stored permit of wakes that came in while it started.)
                        self.idle_since = Some(Instant::now());
                        self.ctx.pressure.set_idle(&self.id, None, &self.sleep_now);
                    } else {
                        self.wake_requested = true;
                    }
                }
                Ok(()) = self.exits.changed() => {
                    if matches!(self.phase, Phase::Running) {
                        self.check_task = true;
                    }
                }
                Ok(()) = self.usage.changed() => {
                    if self.phase == Phase::Running {
                        self.check_quota().await;
                    }
                }
                () = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    fn spec(&self) -> Option<Arc<PostgresSpec>> {
        self.desired.as_ref().map(|d| d.spec.clone())
    }

    fn next_deadline(&self) -> Instant {
        let mut at = Instant::now() + Duration::from_secs(3600);
        if let Some(r) = self.retry_at {
            at = at.min(r);
        }
        if self.phase == Phase::Running {
            at = at.min(self.next_tick);
        }
        if self.phase == Phase::Sleeping
            && let Some(due) = self.backup_due_at()
        {
            at = at.min(due);
        }
        if matches!(self.phase, Phase::Stopping | Phase::Retiring) || self.check_task {
            at = at.min(Instant::now() + Duration::from_secs(1));
        }
        if self.desired.as_ref().is_some_and(|d| self.wal_tail_every(d).is_some()) {
            at = at.min(self.wal_tail_at);
        }
        at.max(Instant::now() + Duration::from_millis(5))
    }

    fn update_desired(&mut self, next: Option<PgDesired>) {
        if let (Some(old), Some(new)) = (&self.desired, &next)
            && old.generation != new.generation
        {
            tracing::info!(instance = %self.id, from = old.generation, to = new.generation, "postgres spec changed");
            if self.phase == Phase::Failed {
                // A new spec may fix what failed.
                self.retry_at = None;
                self.backoff.reset();
            }
        }
        self.desired = next;
        self.files_dirty = true;
    }

    /// Persists the instance state. The write (with its fsyncs) runs on the
    /// blocking pool: a slow disk must not stall the agent's only thread,
    /// which serves every other database and the wake API.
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
            tracing::warn!(instance = %self.id, error = %e, "cannot persist postgres state");
        }
    }

    fn set(&mut self, phase: Phase, message: Option<String>) {
        self.phase = phase;
        self.message = message;
    }

    fn publish(&mut self) {
        let mut report = self.persisted.report.clone();
        // Usage of a running server only: a sleeping one writes nothing.
        if self.phase != Phase::Running {
            report.cpu_millis = None;
            report.memory_bytes = None;
        }
        if let Some(spec) = self.spec()
            && let Some(b) = &spec.backup
        {
            report.backups.truncate(b.retain_full as usize + 2);
        }
        let now = OffsetDateTime::now_utc();
        report.recent_exits = recent_exits(&self.persisted.exits, now);
        report.crash_loop = report.recent_exits.len() > CRASH_LOOP_EXITS;
        report.restart_at = match (self.phase, self.retry_at) {
            (Phase::Failed, Some(at)) => {
                let wait = at.saturating_duration_since(Instant::now());
                // Whole seconds: the view only changes when the time does.
                let at = now + time::Duration::try_from(wait).unwrap_or(time::Duration::ZERO);
                at.replace_nanosecond(0).ok()
            }
            _ => None,
        };
        let view = PgView {
            generation: self.desired.as_ref().map_or(self.persisted.generation, |d| d.generation),
            phase: self.phase,
            message: self.message.clone(),
            restarts: self.persisted.restarts,
            started_at: if self.phase == Phase::Running { self.started_at } else { None },
            address: Some(self.address),
            container_id: self.container.as_ref().map(|c| c.id.clone()),
            volume_id: self.volume_id.clone(),
            report,
        };
        let changed = self.view_tx.send_if_modified(|current| {
            if *current == view {
                false
            } else {
                *current = view;
                true
            }
        });
        if changed {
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
        let hash = match &self.desired {
            Some(d) => adopted_hash(&current.spec_hash, &d.spec),
            None => current.spec_hash.clone(),
        };
        self.container = Some(Current { id: current.container_id.clone(), hash });
        match current.task.as_ref().map(|t| (t.status, t.pid)) {
            Some((TaskStatus::Running | TaskStatus::Paused, _)) if self.unfinished_copy() => {
                self.copy_left = true;
                self.set(Phase::Pending, None);
            }
            Some((TaskStatus::Running | TaskStatus::Paused, pid)) => {
                tracing::info!(instance = %self.id, container = %current.container_id, "adopted running postgres");
                self.started_at = crate::metrics::process_start_time(pid);
                self.set(Phase::Running, None);
                self.idle_since = Some(Instant::now());
                self.next_tick = Instant::now() + Duration::from_secs(1);
                self.files_dirty = true;
            }
            _ if self.persisted.sleeping => {
                // Not only with its next turn, up to a day from now: the agent before may be one
                // that said nothing.
                if !self.backup_needed_while_sleeping() {
                    self.persisted.report.backup_unchanged_at = Some(OffsetDateTime::now_utc());
                }
                self.set(Phase::Sleeping, None);
            }
            _ if self.persisted.stopped => self.set(Phase::Stopped, None),
            _ => self.set(Phase::Pending, None),
        }
    }

    /// A copy that is to be checked or downloaded, and has no report of it yet.
    fn unfinished_copy(&self) -> bool {
        let report = &self.persisted.report;
        self.desired.as_ref().is_some_and(|d| match d.spec.dumping() {
            Some(_) => report.dump.is_none(),
            None => d.spec.verifying() && report.verification.is_none(),
        })
    }

    async fn step(&mut self) {
        let Some(d) = self.desired.clone() else {
            self.retire().await;
            return;
        };
        if self.persisted.generation != d.generation {
            self.persisted.generation = d.generation;
            self.persisted.restarts = 0;
            self.save().await;
        }
        if self.retry_at.is_some_and(|at| at > Instant::now()) {
            return;
        }
        self.retry_at = None;
        if !self.stale.is_empty() {
            self.remove_stale().await;
        }
        if self.layout.is_none() || self.prepared_quota != Some(d.spec.volume.quota_bytes) {
            match self.ctx.storage.prepare(&d.spec.volume.id, d.spec.volume.quota_bytes, &self.id).await {
                Ok(info) => {
                    let layout = Layout::new(&info.path);
                    if let Err(e) = layout.prepare() {
                        self.fail(format!("volume: {e}"));
                        return;
                    }
                    self.layout = Some(layout);
                    self.prepared_quota = Some(d.spec.volume.quota_bytes);
                }
                Err(e) => {
                    self.fail(format!("volume: {e}"));
                    return;
                }
            }
        }
        self.follow_backup_storage(&d).await;
        // The agent before this one ended before a copy had its report. The server starts again, so
        // that everything has the order of a first start: it reads its files, the restore ends, the
        // network goes, then comes the first statement. A copy that still fetches its backup has all
        // that ahead of it, and goes on.
        if std::mem::take(&mut self.copy_left)
            && self.layout.as_ref().is_some_and(Layout::initialized)
            && let Some(c) = &mut self.container
        {
            tracing::info!(instance = %self.id, "a copy without a report: starting it again");
            c.hash.clear();
        }
        // Settings, resources or image changed: a new container.
        if let Some(c) = self.container.clone()
            && c.hash != restart_hash(&d.spec)
        {
            tracing::info!(instance = %self.id, "postgres resources or image changed; restarting");
            self.set(Phase::Starting, Some("restarting for new resources or image".into()));
            self.publish();
            if let Err(e) = self.remove_container(&c.id, true).await {
                self.fail(e);
                return;
            }
            self.container = None;
            self.started_at = None;
            if matches!(self.phase, Phase::Sleeping | Phase::Stopped) {
                self.set(Phase::Pending, None);
            }
        }
        if self.check_task {
            self.check_task = false;
            self.detect_exit().await;
        }
        match d.run {
            RunState::Stopped => self.converge_stopped(&d).await,
            RunState::Running => match self.phase {
                Phase::Running => {
                    self.stop_backup_tried = false;
                    self.converge_running(&d).await;
                }
                Phase::Sleeping => {
                    let due = self.backup_due_at().is_some_and(|at| at <= Instant::now());
                    if self.wake_requested {
                        self.wake_requested = false;
                        self.start(&d).await;
                    } else if self.other_apps(&d) {
                        // An app waits for its database, or another must not get in any more.
                        tracing::info!(instance = %self.id, "waking postgres: its apps changed");
                        self.start(&d).await;
                    } else if due {
                        // The turn is asked before waking: a backup the node
                        // would defer must not cost a start and a sleep (WAL,
                        // checkpoints, fsyncs) every retry.
                        let needed = self.backup_needed_while_sleeping();
                        let turn = if needed {
                            let short = backup_memory_short(self.ctx.pressure.available());
                            self.ctx.budget.try_background(short).map(drop)
                        } else {
                            Ok(())
                        };
                        match asleep_backup(needed, turn) {
                            AsleepBackup::Wake => {
                                tracing::info!(instance = %self.id, "waking postgres for a scheduled base backup");
                                self.sleep_soon = true;
                                self.start(&d).await;
                            }
                            AsleepBackup::Skip => self.skip_backup().await,
                            AsleepBackup::Defer(why) => self.defer_asleep_backup(why).await,
                        }
                    }
                }
                _ => {
                    self.wake_requested = false;
                    if !self.take_verify_turn(&d) || !self.take_init_slot(&d) {
                        return;
                    }
                    if self.container.is_some() || self.create(&d).await {
                        self.start(&d).await;
                    }
                    self.init_permit = None;
                }
            },
        }
    }

    /// Backups were switched on or off, or go to another bucket (fleet-protocol "Backup storage of a
    /// running instance"): what is recorded is of the place before, and the new one needs a base
    /// backup before its WAL is worth anything. A sleeping database is woken for it in its turn.
    async fn follow_backup_storage(&mut self, d: &PgDesired) {
        let place = d.spec.archives().map(|b| files::backup_place(&b.storage)).unwrap_or_default();
        if self.persisted.backup_place.as_ref() == Some(&place) {
            return;
        }
        let before = self.persisted.backup_place.take().or_else(|| {
            let config = std::fs::read_to_string(self.layout.as_ref()?.secret("walg.json")).ok()?;
            files::configured_place(&config)
        });
        if self.persisted.backups_go_to(place, &before.unwrap_or_default(), OffsetDateTime::now_utc()) {
            self.wal_tail = WalTail::default();
            self.wal_tail_sent = None;
            self.wal_tail_inflight = None;
            if d.spec.archives().is_some() && matches!(self.phase, Phase::Running | Phase::Sleeping) {
                tracing::info!(instance = %self.id, "new backup storage: a base backup comes first");
                self.plan_first_backup();
            }
        }
        self.save().await;
    }

    /// A database's first base backup in its storage comes right away.
    fn plan_first_backup(&mut self) {
        let delay = jitter(&self.id, "first", Duration::from_secs(30));
        self.persisted.next_backup_at =
            Some(OffsetDateTime::now_utc() + time::Duration::try_from(delay).unwrap_or(time::Duration::ZERO));
    }

    /// A restore verification is background work: it waits for the node's
    /// background turn (a scheduled job's rules) before its restore.
    fn take_verify_turn(&mut self, d: &PgDesired) -> bool {
        if !d.spec.verifying() || self.persisted.restore_done || self.verify_permit.is_some() {
            return true;
        }
        let reserve = d.spec.resources.memory_bytes + crate::app::pressure::DEFAULT_RESERVE_BYTES;
        let short = self.ctx.pressure.available().is_some_and(|a| a < reserve);
        match self.ctx.budget.try_background(short) {
            Ok(permit) => {
                self.verify_permit = Some(permit);
                true
            }
            Err(why) => {
                tracing::info!(instance = %self.id, reason = why.as_str(), "restore verification waits for the background turn");
                self.set(Phase::Pending, Some(format!("verification waits: {}", why.as_str())));
                self.publish();
                self.retry_at = Some(Instant::now() + VERIFY_RETRY);
                false
            }
        }
    }

    /// A cluster that was never bootstrapped waits for one of the node's
    /// initialisation slots (restores are not limited: they wait on S3).
    fn take_init_slot(&mut self, d: &PgDesired) -> bool {
        if self.persisted.sql_hash.is_some() || !matches!(d.spec.init, InitSpec::New) || self.init_permit.is_some() {
            return true;
        }
        match self.ctx.init_slots.clone().try_acquire_owned() {
            Ok(permit) => {
                self.init_permit = Some(permit);
                true
            }
            Err(_) => {
                self.set(Phase::Pending, Some("waiting for an initialisation slot".into()));
                self.publish();
                self.retry_at = Some(Instant::now() + INIT_SLOT_POLL);
                false
            }
        }
    }

    fn fail(&mut self, message: String) {
        // A verification does not keep the background turn while it backs off.
        self.verify_permit = None;
        let delay = self.backoff.next_delay();
        tracing::warn!(instance = %self.id, error = %message, retry_in_s = delay.as_secs(), "postgres instance failed");
        self.set(Phase::Failed, Some(message));
        self.retry_at = Some(Instant::now() + delay);
    }

    fn layout(&self) -> Result<&Layout, String> {
        self.layout.as_ref().ok_or_else(|| "volume not prepared".to_owned())
    }

    /// Renders every file of the volume; returns whether a reloadable file
    /// changed.
    fn write_files(&mut self, d: &PgDesired, locked: bool) -> Result<bool, String> {
        let restoring = matches!(d.spec.init, InitSpec::Restore { .. }) && !self.persisted.restore_done;
        let layout = self.layout()?.clone();
        if restoring && d.spec.backup.is_none() && !layout.initialized() {
            return Err("restore_failed: there is no backup storage to restore from".to_owned());
        }
        let io = |e: std::io::Error| format!("cannot write instance files: {e}");
        let pg = Some((files::PG_UID, files::PG_GID));
        // `ingress_from` holds the DB routers' overlay addresses and
        // `node_sources` the bridge gateway a router on this node connects
        // from: every source here is a router.
        let mut allow = d.spec.ingress_from.clone();
        allow.extend(d.node_sources.iter().copied());
        let (used, available) = crate::metrics::disk_usage(&layout.root);
        let conf = files::postgresql_conf(&d.spec, self.address, used.saturating_add(available));
        let mut changed = false;
        changed |= layout.write(&layout.conf("postgresql.conf"), &conf, 0o644, None).map_err(io)?;
        changed |= layout
            .write(&layout.conf("pg_hba.conf"), &files::pg_hba(&d.spec, &allow, &allow, locked), 0o644, None)
            .map_err(io)?;
        changed |= layout.write(&layout.conf("pg_ident.conf"), &files::pg_ident(&d.spec), 0o644, None).map_err(io)?;
        layout
            .write(
                &layout.conf("bootstrap.env"),
                &files::bootstrap_env(&d.spec.init, files::new_wal_segment_mib(&d.spec)),
                0o644,
                None,
            )
            .map_err(io)?;
        match d.spec.archives() {
            Some(b) => {
                changed |= layout
                    .write(&layout.secret("walg.json"), &files::walg_config(b, &b.storage.prefix), 0o600, pg)
                    .map_err(io)?;
            }
            None => {
                layout.remove(&layout.secret("walg.json")).map_err(io)?;
            }
        }
        match (&d.spec.init, &d.spec.backup) {
            (InitSpec::Restore { from_prefix, target, .. }, Some(b)) if restoring => {
                layout
                    .write(&layout.secret("walg-restore.json"), &files::walg_config(b, from_prefix), 0o600, pg)
                    .map_err(io)?;
                layout.write(&layout.conf("restore.conf"), &files::restore_conf(target), 0o644, None).map_err(io)?;
            }
            _ => {
                layout.remove(&layout.secret("walg-restore.json")).map_err(io)?;
                layout.remove(&layout.conf("restore.conf")).map_err(io)?;
            }
        }
        Ok(changed)
    }

    async fn prepare_network(&self, container_id: &str) -> Result<(), String> {
        self.ctx.network.attach(container_id, self.address).await.map_err(|e| format!("network attach failed: {e}"))?;
        support::write_etc_files(
            &support::etc_dir(&self.ctx.run_dir, container_id),
            container_id,
            self.address,
            &self.ctx.instance_dns,
            &self.ctx.extra_hosts,
        )
        .map_err(|e| format!("cannot write instance files: {e}"))
    }

    /// Pulls the image and creates the container. `false` on failure.
    async fn create(&mut self, d: &PgDesired) -> bool {
        if !matches!(self.ctx.runtime.image_ready(&d.spec.image).await, Ok(true)) {
            self.set(Phase::Pulling, None);
            self.publish();
            if let Err(e) = self.ctx.puller.ensure(&d.spec.image, None).await {
                self.fail(format!("image pull failed: {e}"));
                return false;
            }
        }
        let Some(layout) = self.layout.clone() else { return false };
        let key = WorkloadKey::new(self.id.clone(), d.generation);
        let container_id = key.container_id();
        self.set(Phase::Starting, None);
        self.publish();
        if let Err(e) = self.prepare_network(&container_id).await {
            self.fail(e);
            return false;
        }
        let hash = restart_hash(&d.spec);
        let request = CreateRequest {
            key,
            spec: ContainerSpec {
                image: d.spec.image.clone(),
                command: Some(vec![files::ENTRYPOINT.to_owned()]),
                args: Some(vec![]),
                env: Default::default(),
                resources: d.spec.resources,
                ports: vec![],
                sandbox: Sandbox::Runc,
                health: None,
                identity: None,
                network: NetworkMode::Bridge,
                host_ports: vec![],
                egress_to: None,
                app: None,
            },
            spec_hash: hash.clone(),
            network: WorkloadNetwork::Bridge {
                address: self.address,
                netns_path: self.ctx.network.netns_path(&container_id),
            },
            hostname: container_id.clone(),
            etc_dir: support::etc_dir(&self.ctx.run_dir, &container_id),
            pids_limit: PIDS_LIMIT,
            kind: WorkloadKind::Postgres,
            mounts: vec![BindMount {
                source: layout.root.clone(),
                destination: files::MOUNT.to_owned(),
                read_only: false,
            }],
            volumes: vec![],
            user: Some((files::PG_UID, files::PG_GID)),
            locked_down: true,
            volume: Some(self.volume_id.clone()),
            builder: None,
            repeatable: d.spec.verifying(),
        };
        tracing::info!(instance = %self.id, container = %container_id, address = %self.address, image = %d.spec.image, "creating postgres");
        if let Err(e) = self.ctx.runtime.create(&request).await {
            let _ = self.ctx.runtime.remove(&container_id, Duration::from_secs(5)).await;
            self.fail(format!("create failed: {e}"));
            return false;
        }
        self.container = Some(Current { id: container_id, hash });
        true
    }

    /// Starts the task and brings the database to `running`.
    async fn start(&mut self, d: &PgDesired) {
        let Some(c) = self.container.clone() else { return };
        let began = Instant::now();
        let stalls_before = Stalls::now();
        let was_sleeping = self.phase == Phase::Sleeping;
        // Short of memory: the instance idle longest sleeps first; at every
        // start, not only a wake (fleet-protocol.md "Fit on a `system` node").
        self.ctx.pressure.make_room(&self.id, d.spec.resources.memory_bytes / 2).await;
        // A limit still lifted for the previous task is written back first.
        self.boost = None;
        self.last_cpu = None;
        self.unknown_since = None;
        self.persisted.report.cpu_millis = None;
        if let Err(e) = self.write_files(d, false) {
            self.fail(e);
            return;
        }
        self.files_dirty = false;
        if let Err(e) = self.prepare_network(&c.id).await {
            self.fail(e);
            return;
        }
        self.set(Phase::Starting, None);
        self.publish();
        // File times have coarser clocks than this one on some filesystems.
        let task_started = std::time::SystemTime::now() - Duration::from_secs(1);
        let prepare_ms = began.elapsed().as_millis() as u64;
        let pid = match self.ctx.runtime.start(&c.id).await {
            Ok(pid) => pid,
            Err(e) => {
                self.fail(format!("start failed: {e}"));
                return;
            }
        };
        self.started_at = crate::metrics::process_start_time(pid).or_else(|| Some(OffsetDateTime::now_utc()));
        // A fresh server reads every setting.
        self.persisted.report.pending_restart = false;
        let restoring = matches!(d.spec.init, InitSpec::Restore { .. }) && !self.persisted.restore_done;
        let timeout = if restoring { RESTORE_TIMEOUT } else { READY_TIMEOUT };
        // A restore is foreground work: base backups wait while it runs
        // (#38). A verification's is background work and holds the turn.
        let _busy = (restoring && !d.spec.verifying()).then(|| self.ctx.budget.busy());
        let task_ms = began.elapsed().as_millis() as u64;
        // Starting Postgres needs a burst of CPU (100-200 ms of it), and so
        // does its first backend. Under a small CFS quota that burst is
        // stretched over many periods and a waiting client pays for it: lift
        // the limit until shortly after the server accepts connections.
        let cgroup = self.ctx.runtime.cgroup_dir(&c.id);
        // A new task has a new cgroup: its kills count from here.
        self.oom_seen = cgroup.as_deref().and_then(oom_kills).unwrap_or(0);
        crate::cgroup::set_cpu_weight(cgroup.as_deref(), d.spec.resources.cpu_millis, false);
        set_memory(cgroup.as_deref(), &d.spec);
        self.activity.clear();
        let replaying = restoring && !d.spec.verifying();
        self.boost = Some(if replaying {
            StartBoost::begin_up_to(cgroup, RESTORE_TIMEOUT, RESTORE_BOOST_MILLIS)
        } else {
            StartBoost::begin(cgroup, START_BOOST)
        });
        // Waking from a clean sleep: the status line is enough, the first
        // connection is the client's.
        let trust_status = was_sleeping && !restoring;
        if let Err(e) = self.wait_ready(&c.id, timeout, task_started, trust_status).await {
            self.boost = None;
            self.fail(e);
            return;
        }
        if !replaying && let Some(boost) = &mut self.boost {
            boost.settle(START_SETTLE);
        }
        let ready_ms = began.elapsed().as_millis() as u64;
        // A database that went to sleep was stopped cleanly while it served:
        // there is no archive recovery to wait for.
        if !trust_status && let Err(e) = self.finish_recovery(&c.id, d).await {
            self.boost = None;
            self.fail(e);
            return;
        }
        // A copy that is checked or downloaded needed the network for the backup only.
        if d.spec.verifying()
            && let Err(e) = self.ctx.network.cut(&c.id, self.address).await
        {
            self.boost = None;
            self.fail(format!("cannot take the network away: {e}"));
            return;
        }
        if replaying && let Some(boost) = &mut self.boost {
            boost.settle(START_SETTLE);
        }
        if let Err(e) = self.converge_sql(d).await {
            if self.persisted.sql_hash.is_none() {
                self.fail(e);
                return;
            }
            tracing::warn!(instance = %self.id, error = %e, "postgres convergence failed; retrying");
            self.message = Some(e);
        } else {
            self.message = None;
        }
        // Before anybody is sent here: a restore or PITR may have brought back old grants and an
        // old login. A clean wake from sleep changed nothing, unless the field did.
        self.converge_data_api(d, true, !trust_status).await;
        if !trust_status {
            self.persisted.app_extensions.clear();
        }
        self.converge_apps(d, !trust_status).await;
        self.phase = Phase::Running;
        self.wake_requested = false;
        self.persisted.sleeping = false;
        self.persisted.stopped = false;
        self.save().await;
        // In a crash loop the next restart waits longer each time (#39).
        if recent_exits(&self.persisted.exits, OffsetDateTime::now_utc()).len() <= CRASH_LOOP_EXITS {
            self.backoff.reset();
        }
        self.idle_since = Some(Instant::now());
        self.next_tick = Instant::now() + if self.sleep_soon { Duration::from_secs(1) } else { TICK };
        if let Some(dump) = d.spec.dumping() {
            if self.persisted.report.dump.is_none() {
                let restore_ms = began.elapsed().as_millis() as u64;
                let report = self.dump(dump, restore_ms).await;
                tracing::info!(instance = %self.id, result = %report.result, error = ?report.error, size = ?report.size_bytes, "backup dump done");
                self.persisted.report.dump = Some(report);
                self.save().await;
                self.publish();
            }
        } else if d.spec.verifying() && self.persisted.report.verification.is_none() {
            let restore_ms = began.elapsed().as_millis() as u64;
            let report = self.verify(restore_ms).await;
            tracing::info!(instance = %self.id, result = %report.result, error = ?report.error, "restore verification done");
            self.persisted.report.verification = Some(report);
            self.save().await;
            self.publish();
        }
        self.verify_permit = None;
        // Time tasks waited for memory and I/O meanwhile (the node's cgroup,
        // else the host): tells a slow start on a starved box from a slow
        // Postgres.
        let stalls = stalled(stalls_before, Stalls::now());
        tracing::info!(
            instance = %self.id,
            woke = was_sleeping,
            duration_ms = began.elapsed().as_millis() as u64,
            // Cumulative: files and network, task started, accepting connections.
            prepare_ms,
            task_ms,
            ready_ms,
            memory_stall_ms = stalls.map(|s| s.memory_ms),
            io_stall_ms = stalls.map(|s| s.io_ms),
            "postgres running"
        );
        // A fresh database gets its first base backup right away (also the
        // first one in its own prefix after a restore).
        if self.persisted.next_backup_at.is_none() && d.spec.archives().is_some() {
            self.plan_first_backup();
            self.save().await;
        }
        self.check_quota().await;
    }

    async fn connect(&self, database: &str) -> Result<PgConn, PgError> {
        let layout = self.layout.as_ref().ok_or_else(|| PgError::Io("volume not prepared".into()))?;
        PgConn::connect(&layout.socket(), "postgres", database, CONNECT_TIMEOUT).await
    }

    /// `None`: nobody knows.
    async fn task_running(&self, container_id: &str) -> Option<bool> {
        match self.ctx.runtime.inspect(container_id).await {
            Ok(Some(w)) => w.runs(),
            Ok(None) => Some(false),
            Err(_) => None,
        }
    }

    /// `signal` (killed, or exit code above 128) or `error`.
    async fn exit_kind(&self, container_id: &str) -> &'static str {
        match self.ctx.runtime.inspect(container_id).await {
            Ok(Some(w)) => match w.task.map(|t| t.status) {
                Some(TaskStatus::Stopped { exit_code }) if exit_code <= 128 => "error",
                _ => "signal",
            },
            _ => "signal",
        }
    }

    async fn exit_reason(&self, container_id: &str) -> String {
        let code = match self.ctx.runtime.inspect(container_id).await {
            Ok(Some(w)) => match w.task.map(|t| t.status) {
                Some(TaskStatus::Stopped { exit_code }) => format!(" with code {exit_code}"),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let detail = self.layout.as_ref().and_then(Layout::init_failure).map(|f| format!(": {f}")).unwrap_or_default();
        format!("postgres exited{code}{detail}")
    }

    /// Waits until the server accepts connections.
    ///
    /// While `postmaster.pid` says the server is still starting, no
    /// connection is tried: each attempt would cost the starting server a
    /// forked backend that only answers "the database system is starting
    /// up". After [`PID_FILE_GRACE`] without a usable status line (an image
    /// that does not write one) the socket is polled as before.
    ///
    /// `trust_status`: return as soon as the status line says the server
    /// accepts connections, without opening one (a wake: every backend
    /// started here is time the waiting client does not get).
    async fn wait_ready(
        &mut self,
        container_id: &str,
        timeout: Duration,
        task_started: std::time::SystemTime,
        trust_status: bool,
    ) -> Result<(), String> {
        let began = Instant::now();
        let mut last_check = Instant::now();
        let pid_file = self.layout.as_ref().map(|l| l.postmaster_pid());
        loop {
            let status = pid_file
                .as_deref()
                .filter(|_| began.elapsed() < PID_FILE_GRACE)
                .map(|p| files::postmaster_status(p, task_started));
            if trust_status && status == Some(files::PostmasterStatus::Accepting) {
                return Ok(());
            }
            let starting = status == Some(files::PostmasterStatus::Starting);
            if !starting {
                match self.connect(sql::ADMIN_DB).await {
                    Ok(conn) => {
                        conn.close().await;
                        return Ok(());
                    }
                    Err(e) if e.is_starting() || matches!(e, PgError::Timeout) => {}
                    Err(e) => tracing::debug!(instance = %self.id, error = %e, "postgres not ready yet"),
                }
            }
            if began.elapsed() > timeout {
                return Err(format!("postgres did not accept connections within {}s", timeout.as_secs()));
            }
            if last_check.elapsed() >= Duration::from_millis(250) {
                last_check = Instant::now();
                if self.task_running(container_id).await == Some(false) {
                    return Err(self.exit_reason(container_id).await);
                }
                if self.desired_rx.has_changed().unwrap_or(false) && self.desired_rx.borrow().is_none() {
                    return Err("instance removed while starting".into());
                }
            }
            let pause = if starting {
                5
            } else if began.elapsed() < Duration::from_secs(2) {
                10
            } else {
                100
            };
            tokio::time::sleep(Duration::from_millis(pause)).await;
        }
    }

    /// Waits out archive recovery of a restore; afterwards the instance
    /// archives into its own prefix.
    async fn finish_recovery(&mut self, container_id: &str, d: &PgDesired) -> Result<(), String> {
        loop {
            let recovering = match self.connect(sql::ADMIN_DB).await {
                Ok(mut c) => {
                    let r = c.query_one(sql::IN_RECOVERY, SQL_TIMEOUT).await;
                    c.close().await;
                    r.map_err(|e| e.to_string())?.as_deref() == Some("true")
                }
                Err(e) if e.is_starting() => true,
                Err(e) => return Err(e.to_string()),
            };
            if !recovering {
                break;
            }
            if self.phase != Phase::Restoring {
                tracing::info!(instance = %self.id, "postgres is replaying WAL (restore)");
                self.set(Phase::Restoring, Some("restoring from backup".into()));
                self.publish();
            }
            if self.task_running(container_id).await == Some(false) {
                return Err(self.exit_reason(container_id).await);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if matches!(d.spec.init, InitSpec::Restore { .. }) && !self.persisted.restore_done {
            tracing::info!(instance = %self.id, "restore complete; archiving into the instance's own prefix");
            self.persisted.restore_done = true;
            self.persisted.next_backup_at = None;
            self.save().await;
            let _ = self.write_files(d, false);
        }
        Ok(())
    }

    /// A backup download copy (fleet-protocol "Backup download"): `pg_dump
    /// -Fc` of `main` into the volume, then a `PUT` to the presigned URL. The
    /// URL is never logged or reported.
    async fn dump(&self, dump: &super::spec::DumpSpec, restore_ms: u64) -> DumpReport {
        let began = Instant::now();
        let mut report = DumpReport {
            result: "failed".into(),
            at: OffsetDateTime::now_utc(),
            restore_ms,
            dump_ms: 0,
            size_bytes: None,
            error: None,
        };
        let outcome = self.dump_and_put(dump, &mut report).await;
        match outcome {
            Ok(()) => report.result = "passed".into(),
            Err(mut e) => {
                truncate(&mut e, VERIFY_ERROR_MAX);
                report.error = Some(e);
            }
        }
        report.dump_ms = began.elapsed().as_millis() as u64;
        report
    }

    async fn dump_and_put(&self, dump: &super::spec::DumpSpec, report: &mut DumpReport) -> Result<(), String> {
        const FILE: &str = "backup.dump";
        let Some(layout) = &self.layout else { return Err("no volume".into()) };
        let Some(c) = &self.container else { return Err("no container".into()) };
        let host = layout.state(FILE);
        let request = pg_dump(&format!("{}/state/{FILE}", files::MOUNT));
        let out = self.ctx.runtime.exec(&c.id, request).await.map_err(|e| format!("pg_dump: {e}"))?;
        let result = async {
            if out.exit_code != 0 {
                let mut tail = format!("{}\n{}", out.stdout, out.stderr).trim().to_owned();
                truncate(&mut tail, 400);
                return Err(format!("pg_dump exited with {}: {tail}", out.exit_code));
            }
            let size = tokio::fs::metadata(&host).await.map_err(|e| format!("dump file: {e}"))?.len();
            report.size_bytes = Some(size);
            if size > dump.max_bytes {
                return Err(format!("the dump is {size} bytes, more than {}", dump.max_bytes));
            }
            self.ctx
                .uploader
                .put(&dump.upload_url, &std::collections::BTreeMap::new(), &host, size)
                .await
                .map_err(|e| format!("upload: {e}"))
        }
        .await;
        let _ = tokio::fs::remove_file(&host).await;
        result
    }

    /// The checks of a restore verification copy (fleet-protocol "Restore
    /// verification").
    async fn verify(&self, restore_ms: u64) -> VerificationReport {
        let began = Instant::now();
        let mut report = VerificationReport {
            result: "failed".into(),
            at: OffsetDateTime::now_utc(),
            restore_ms,
            check_ms: 0,
            size_bytes: None,
            tables: None,
            checksum_failures: None,
            rows: Vec::new(),
            error: None,
        };
        let outcome = match self.layout.as_ref().map(Layout::socket) {
            Some(socket) => verify::check(&socket, &mut report).await,
            None => Err("no volume".into()),
        };
        match outcome {
            Ok(()) => report.result = "passed".into(),
            Err(mut e) => {
                truncate(&mut e, VERIFY_ERROR_MAX);
                report.error = Some(e);
            }
        }
        report.check_ms = began.elapsed().as_millis() as u64;
        report
    }

    /// Bootstraps or converges roles, schemas and extensions when the
    /// rendered SQL changed.
    async fn converge_sql(&mut self, d: &PgDesired) -> Result<(), String> {
        // A verification copy checks the backup as it was restored.
        if d.spec.verifying() {
            return Ok(());
        }
        let roles = sql::roles(&d.spec);
        let main = sql::main(&d.spec);
        let mut h = Sha256::new();
        h.update(b"sql-v1\0");
        h.update(roles.as_bytes());
        h.update(b"\0");
        h.update(main.as_bytes());
        let hash = data_encoding::HEXLOWER.encode(&h.finalize()[..16]);
        if self.persisted.sql_hash.as_deref() == Some(hash.as_str()) {
            return Ok(());
        }
        let mut c = self.connect(sql::ADMIN_DB).await.map_err(|e| format!("database setup: {e}"))?;
        let bypassing = c.query_one(sql::BYPASSING, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
        let owned = c.query_one(sql::APP_OWNS, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
        // Carries verifiers: the server's message is never passed on.
        c.query(&roles, SQL_TIMEOUT).await.map_err(|e| format!("role setup failed: {}", e.redacted()))?;
        // A role that loses BYPASSRLS: its sessions end, a prepared statement keeps its plan.
        let lost: Vec<&str> = bypassing
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .filter(|name| d.spec.roles.iter().any(|r| r.role.as_str() == *name && !r.bypass_rls))
            .collect();
        if !lost.is_empty() {
            c.query(&sql::end_sessions_of(&lost), SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
            tracing::info!(instance = %self.id, roles = %lost.join(","), "BYPASSRLS taken away; sessions ended");
        }
        let exists = c.query_one(sql::MAIN_EXISTS, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
        if exists.as_deref() == Some("0") {
            let postgres = c.query_one(sql::POSTGRES_EXISTS, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
            c.query(sql::make_main(postgres.as_deref() == Some("1")), SQL_TIMEOUT)
                .await
                .map_err(|e| format!("create database: {e}"))?;
        }
        c.close().await;
        let mut m = self.connect("main").await.map_err(|e| format!("database setup: {e}"))?;
        m.query(&main, SQL_TIMEOUT).await.map_err(|e| format!("database setup failed: {e}"))?;
        if owned.as_deref() == Some("1") && !d.spec.roles.iter().any(|r| r.as_owner) {
            m.query(&sql::end_sessions_of(&["app"]), SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
            tracing::info!(instance = %self.id, "the owner's rights taken away from the app's login; sessions ended");
        }
        m.close().await;
        tracing::info!(instance = %self.id, "postgres roles, schemas and extensions converged");
        self.persisted.sql_hash = Some(hash);
        self.save().await;
        Ok(())
    }

    /// The Data API (`data_api` of the spec, fleet-protocol "Data API in a project's database"):
    /// on (converged again), or off. `at_start`: before the instance reports `running`; `force`:
    /// also when the field did not change.
    ///
    /// A failure is tried again with backoff. At a start it leaves the API off (both logins
    /// `NOLOGIN`): a restore may have brought back old grants. On a change while the API serves,
    /// everything stays as it was and the report keeps `on` with the error: a long migration that
    /// holds a lock must not take a serving API down. Realtime's parts come after it, each by itself:
    /// what fails there leaves the API as it is, too.
    async fn converge_data_api(&mut self, d: &PgDesired, at_start: bool, force: bool) {
        if d.spec.verifying() {
            return;
        }
        let script = d.spec.data_api.as_ref().map(data_api::on);
        let realtime = d.spec.data_api.as_ref().is_some_and(|api| api.realtime);
        let mut h = Sha256::new();
        h.update(b"data-api-v1\0");
        h.update(script.as_deref().unwrap_or("off").as_bytes());
        h.update(if script.is_some() { messages::ON.as_bytes() } else { b"" });
        h.update(if realtime { changes::ON } else { changes::OFF }.as_bytes());
        let hash = data_encoding::HEXLOWER.encode(&h.finalize()[..16]);
        if !force && self.persisted.data_api_hash.as_deref() == Some(hash.as_str()) {
            return;
        }
        let serving = !at_start && self.persisted.report.data_api.as_ref().is_some_and(|r| r.state == "on");
        let mut m = match self.connect("main").await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(instance = %self.id, error = %e, "data api: cannot connect; trying again");
                self.data_api_failed();
                return;
            }
        };
        let (state, mut error) = match &script {
            Some(sql) => match m.query(sql, SQL_TIMEOUT).await {
                Ok(_) => {
                    let answer = m.query_one(data_api::STATE, SQL_TIMEOUT).await.ok().flatten();
                    data_api::parse_state(answer.as_deref())
                }
                Err(e) => {
                    // Carries verifiers: only the SQLSTATE is kept.
                    let code = e.code().map(str::to_owned);
                    let _ = m.query("ROLLBACK", SQL_TIMEOUT).await;
                    let sentence = data_api::failure_sentence(code.as_deref());
                    self.data_api_failed();
                    if serving {
                        tracing::warn!(instance = %self.id, sqlstate = ?code, "data api: change failed; left as it was, trying again");
                        m.close().await;
                        if let Some(r) = self.persisted.report.data_api.as_mut() {
                            r.error = Some(sentence);
                        }
                        self.save().await;
                        return;
                    }
                    let _ = m.query(data_api::NOLOGIN, SQL_TIMEOUT).await;
                    let _ = m.query(data_api::END_SESSIONS, SQL_TIMEOUT).await;
                    tracing::warn!(instance = %self.id, sqlstate = ?code, "data api: setup failed; both logins stay NOLOGIN, trying again");
                    ("failed", Some(sentence))
                }
            },
            None => {
                let off = m.query(data_api::OFF, SQL_TIMEOUT).await;
                let nologin = m.query(data_api::NOLOGIN, SQL_TIMEOUT).await;
                let _ = m.query(data_api::END_SESSIONS, SQL_TIMEOUT).await;
                if let Err(e) = off.and(nologin) {
                    tracing::warn!(instance = %self.id, error = %e, "data api: switching off failed; trying again");
                    let _ = m.query("ROLLBACK", SQL_TIMEOUT).await;
                    m.close().await;
                    self.data_api_failed();
                    return;
                }
                ("off", None)
            }
        };
        let mut done = state != "failed";
        if state == "on" {
            let failed = match m.query_one(messages::OURS, SQL_TIMEOUT).await {
                Ok(Some(ours)) if ours == "t" => m.query(messages::ON, SQL_TIMEOUT).await.err(),
                Ok(_) => {
                    if realtime {
                        error = Some(messages::TAKEN.to_owned());
                    }
                    None
                }
                Err(e) => Some(e),
            };
            if let Some(e) = failed {
                let code = e.code().map(str::to_owned);
                let _ = m.query("ROLLBACK", SQL_TIMEOUT).await;
                tracing::warn!(instance = %self.id, sqlstate = ?code, "data api: messages could not be set up; trying again");
                error = Some(messages::failure_sentence(code.as_deref()));
                done = false;
            }
        }
        if state != "failed"
            && let Err(e) = m.query(if realtime { changes::ON } else { changes::OFF }, SQL_TIMEOUT).await
        {
            let code = e.code().map(str::to_owned);
            let _ = m.query("ROLLBACK", SQL_TIMEOUT).await;
            tracing::warn!(instance = %self.id, sqlstate = ?code, "data api: changes of tables could not be set up; trying again");
            if state == "on" {
                error = Some(changes::failure_sentence(code.as_deref()));
            }
            done = false;
        }
        if state != "failed" && !done {
            self.data_api_failed();
        }
        m.close().await;
        tracing::info!(instance = %self.id, state, "data api converged");
        // Reported from the first spec that had the field on: an older control plane never sees it.
        if script.is_some() || self.persisted.report.data_api.is_some() {
            self.persisted.report.data_api = Some(DataApiReport { state: state.to_owned(), error });
        }
        if done {
            self.persisted.data_api_hash = Some(hash);
            self.data_api_retry = None;
            self.data_api_backoff.reset();
        }
        self.save().await;
    }

    fn data_api_failed(&mut self) {
        self.data_api_retry = Some(Instant::now() + self.data_api_backoff.next_delay());
    }

    /// The error a trigger recorded, read again about once a minute while the API is on (not
    /// while a failed change waits for its retry: that error is the one to show).
    async fn refresh_data_api(&mut self) {
        if Instant::now() < self.data_api_checked_at
            || self.data_api_retry.is_some()
            || !self.persisted.report.data_api.as_ref().is_some_and(|r| r.state == "on")
        {
            return;
        }
        self.data_api_checked_at = Instant::now() + DATA_API_CHECK;
        let Ok(mut m) = self.connect("main").await else { return };
        let answer = m.query_one(data_api::STATE, SQL_TIMEOUT).await;
        m.close().await;
        if let Ok(answer) = answer {
            let (_, error) = data_api::parse_state(answer.as_deref());
            if let Some(r) = self.persisted.report.data_api.as_mut()
                && r.error != error
            {
                r.error = error;
                self.save().await;
            }
        }
    }

    /// Whether the spec's apps are not those of the last pass.
    fn other_apps(&self, d: &PgDesired) -> bool {
        d.spec.apps.as_deref().is_some_and(|wanted| self.persisted.apps_hash != Some(apps::hash(wanted)))
    }

    /// The apps' databases ([`apps::converge`]): when the spec's `apps` changed, and with `force`
    /// also without that (a start that was no clean wake, and every [`APPS_CHECK`]).
    async fn converge_apps(&mut self, d: &PgDesired, force: bool) {
        let Some(wanted) = d.spec.apps.as_deref() else { return };
        // A verification copy is looked at as it was restored.
        if d.spec.verifying() || !(force || self.other_apps(d)) {
            return;
        }
        let Some(socket) = self.layout.as_ref().map(Layout::socket) else { return };
        let mut extensions = self.persisted.app_extensions.clone();
        let full = self.persisted.report.over_quota;
        let pass = match apps::converge(&socket, wanted, full, &mut extensions).await {
            Ok(pass) => pass,
            Err(e) => {
                tracing::warn!(instance = %self.id, error = %e, "the apps' databases: trying again");
                self.apps_at = Instant::now() + self.apps_backoff.next_delay();
                return;
            }
        };
        if pass.created > 0 {
            tracing::info!(instance = %self.id, databases = pass.created, "databases made for apps");
        }
        if pass.ended > 0 {
            tracing::warn!(instance = %self.id, transactions = pass.ended, "ended transactions of apps that were open for a day");
        }
        for app in pass.apps.iter().filter(|a| a.message.is_some()) {
            tracing::warn!(instance = %self.id, app = %app.name, error = ?app.message, "an app's database is not ready; trying again");
        }
        self.apps_at = Instant::now()
            + if pass.failed() {
                self.apps_backoff.next_delay()
            } else {
                self.apps_backoff.reset();
                APPS_CHECK
            };
        let hash = Some(apps::hash(wanted));
        let before = PostgresReport { apps: self.persisted.report.apps.take(), ..PostgresReport::default() };
        let after = PostgresReport { apps: Some(pass.apps), ..PostgresReport::default() };
        let changed = before.notable_change(&after)
            || self.persisted.apps_hash != hash
            || self.persisted.app_extensions != extensions;
        self.persisted.report.apps = after.apps;
        self.persisted.apps_hash = hash;
        self.persisted.app_extensions = extensions;
        if changed {
            self.save().await;
        }
    }

    /// `postgres.app_database.delete`: one app's database and role, by name. Not while the spec has
    /// the app open: the next pass would make it again, empty.
    async fn delete_app_database(&mut self, d: &PgDesired, name: &str) -> Result<bool, String> {
        let Some(wanted) = d.spec.apps.as_deref() else { return Err("not_an_apps_instance".into()) };
        if wanted.iter().any(|a| a.name == name && !a.locked) {
            return Err("app_database_in_use".into());
        }
        let socket = self.layout()?.socket();
        let dropped = apps::delete(&socket, name).await.map_err(|e| format!("app_database_delete_failed: {e}"))?;
        tracing::info!(instance = %self.id, app = %name, dropped, "an app's database deleted");
        self.persisted.app_extensions.remove(name);
        self.persisted.report.apps.iter_mut().for_each(|apps| apps.retain(|a| a.name != name));
        self.apps_at = Instant::now();
        self.save().await;
        Ok(dropped)
    }

    async fn converge_running(&mut self, d: &PgDesired) {
        if self.files_dirty {
            // The limit and the guarantee are written to the running task: a change restarts nothing.
            if let Some(c) = &self.container {
                set_memory(self.ctx.runtime.cgroup_dir(&c.id).as_deref(), &d.spec);
            }
            match self.write_files(d, false) {
                Ok(changed) => {
                    self.files_dirty = false;
                    if changed && let Ok(mut c) = self.connect(sql::ADMIN_DB).await {
                        let _ = c.query(sql::RELOAD, SQL_TIMEOUT).await;
                        // The reload is signalled; give the postmaster a moment
                        // to read the files before asking what is pending.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let pending = c.query_one(sql::PENDING_RESTART, SQL_TIMEOUT).await;
                        c.close().await;
                        let pending: Vec<String> = pending
                            .ok()
                            .flatten()
                            .map(|names| names.split(',').filter(|n| !n.is_empty()).map(str::to_owned).collect())
                            .unwrap_or_default();
                        if pending.is_empty() {
                            tracing::info!(instance = %self.id, "postgres configuration reloaded");
                        } else {
                            tracing::info!(instance = %self.id, pending = %pending.join(","), "postgres configuration reloaded; some settings apply at the next start");
                        }
                        self.persisted.report.pending_restart = !pending.is_empty();
                    }
                }
                Err(e) => self.message = Some(e),
            }
            match self.converge_sql(d).await {
                Ok(()) => {
                    if self.message.as_deref().is_some_and(|m| m.contains("failed")) {
                        self.message = None;
                    }
                    self.converge_data_api(d, false, false).await;
                    self.converge_apps(d, false).await;
                }
                Err(e) => {
                    tracing::warn!(instance = %self.id, error = %e, "postgres convergence failed");
                    self.message = Some(e);
                    self.files_dirty = true;
                }
            }
            // The quota may have changed with the spec.
            self.check_quota().await;
        }
        if Instant::now() >= self.wal_tail_at {
            self.ship_wal_tail(d).await;
        }
        if self.data_api_retry.is_some_and(|at| Instant::now() >= at) {
            self.converge_data_api(d, false, true).await;
        }
        if Instant::now() >= self.next_tick {
            self.tick(d).await;
            self.refresh_data_api().await;
        }
        // The tick may have put it to sleep.
        if self.phase == Phase::Running && d.spec.apps.is_some() && Instant::now() >= self.apps_at {
            self.converge_apps(d, true).await;
            self.check_quota().await;
        }
    }

    /// Called when some task on the node exited, and when the server has not answered.
    async fn detect_exit(&mut self) {
        if self.phase != Phase::Running {
            return;
        }
        let Some(c) = self.container.clone() else { return };
        let ended = match self.task_running(&c.id).await {
            Some(running) => {
                self.unknown_since = None;
                !running
            }
            // Nobody knows: asked again a second later. A database that is only slow goes on.
            None => {
                self.check_task = true;
                self.silent_for_long().await
            }
        };
        if ended {
            let killed = self.count_oom_kills(&c.id);
            let kind = if killed { "oom_killed" } else { self.exit_kind(&c.id).await };
            let reason = self.exit_reason(&c.id).await;
            let reason = if killed { format!("oom_killed: {reason}") } else { reason };
            self.persisted.restarts = self.persisted.restarts.saturating_add(1);
            record_exit(&mut self.persisted.exits, kind, OffsetDateTime::now_utc());
            self.save().await;
            self.started_at = None;
            self.fail(format!("{reason}; restarting"));
        }
    }

    /// Nobody knows whether the task runs. It counts as ended when that has lasted long enough and its server has said
    /// nothing meanwhile, nor does so now.
    async fn silent_for_long(&mut self) -> bool {
        if self.unknown_since.get_or_insert_with(Instant::now).elapsed() < self.ctx.unknown_for {
            return false;
        }
        self.unknown_since = None;
        match self.connect(sql::ADMIN_DB).await {
            Ok(conn) => {
                conn.close().await;
                false
            }
            // Also one that is still starting, or has no place for one more, says so itself.
            Err(e) => e.code().is_none(),
        }
    }

    /// Adds the kills of the running task's cgroup since the last look to
    /// the report (with the activity snapshot taken before them). Returns
    /// whether there were any.
    fn count_oom_kills(&mut self, container_id: &str) -> bool {
        let Some(now) = self.ctx.runtime.cgroup_dir(container_id).as_deref().and_then(oom_kills) else {
            return false;
        };
        if now <= self.oom_seen {
            // A smaller count is a new cgroup.
            self.oom_seen = now;
            return false;
        }
        let rise = now - self.oom_seen;
        self.oom_seen = now;
        let r = &mut self.persisted.report;
        r.oom_kills = r.oom_kills.saturating_add(rise);
        r.last_oom = Some(OomReport { at: OffsetDateTime::now_utc(), activity: self.activity.clone() });
        tracing::warn!(instance = %self.id, kills = rise, total = r.oom_kills, "postgres was killed for memory");
        true
    }

    async fn tick(&mut self, d: &PgDesired) {
        self.next_tick = Instant::now() + TICK;
        let (row, activity) = match self.connect(sql::ADMIN_DB).await {
            Ok(mut c) => {
                let r = c.query(sql::STATS, SQL_TIMEOUT).await;
                let a = c.query(sql::ACTIVITY, SQL_TIMEOUT).await;
                c.close().await;
                (r.ok().and_then(|rows| rows.into_iter().next()), a.ok())
            }
            Err(_) => (None, None),
        };
        // A backend killed for memory takes the server through crash
        // recovery; the task keeps running, so the count is read here too.
        if let Some(c) = self.container.clone()
            && self.count_oom_kills(&c.id)
        {
            self.save().await;
        }
        if let Some(rows) = activity {
            self.activity = parse_activity(rows);
        }
        self.sample_usage();
        let Some(row) = row else {
            self.check_task = true;
            self.detect_exit().await;
            return;
        };
        self.unknown_since = None;
        let col = |i: usize| row.get(i).cloned().flatten();
        let num = |i: usize| col(i).and_then(|v| v.parse::<i64>().ok());
        let clients = num(0).unwrap_or(0).max(0) as u32;
        let now = OffsetDateTime::now_utc();
        let archives = d.spec.archives().is_some();
        let (archived, failed_at) = self.persisted.archiver(&row);
        {
            let r = &mut self.persisted.report;
            r.connections = clients;
            if let Some(size) = num(1) {
                let apps: u64 = r.apps.iter().flatten().filter_map(|a| a.bytes_used).sum();
                r.size_bytes = size.max(0) as u64 + apps;
            }
            if clients > 0 {
                r.last_active_at = Some(now);
            }
            if let Some(max) = num(8).and_then(|n| u32::try_from(n).ok()) {
                r.max_connections = Some(max);
            }
            let ready = num(7).unwrap_or(0);
            r.archive_failing =
                archives && ready > 0 && failed_at.is_some_and(|f| archived.as_ref().is_none_or(|(_, a)| f > *a));
            // Without storage `/bin/true` archives, which stores nothing.
            if archives && let Some((wal, at)) = archived {
                r.last_archived_wal = Some(wal);
                r.last_archived_wal_at = Some(at);
            }
        }
        if clients > 0 {
            self.idle_since = None;
            self.sleep_soon = false;
        } else if self.idle_since.is_none() {
            self.idle_since = Some(Instant::now());
        }
        // Not while a base backup runs, nor while its WAL archive fails: it would
        // stay awake when asked (go_to_sleep), and the start that asked would
        // wait for nothing.
        let candidate = self.idle_since.filter(|_| {
            d.spec.sleep_after_s.is_some() && self.backup_job.is_none() && !self.persisted.report.archive_failing
        });
        self.ctx.pressure.set_idle(&self.id, candidate, &self.sleep_now);
        if self.backup_job.is_none() {
            if self.backup_due_at().is_some_and(|at| at <= Instant::now()) {
                self.start_backup(d, None, true);
            } else if archives && self.persisted.catalogue_at.is_none_or(|at| now - at >= CATALOGUE_INTERVAL) {
                self.refresh_catalogue(d).await;
            }
        }
        self.maybe_sleep(d, clients).await;
    }

    /// CPU (since the previous tick) and memory of the running task's cgroup.
    fn sample_usage(&mut self) {
        let Some(c) = &self.container else { return };
        let Some(usage) = self.ctx.runtime.cgroup_dir(&c.id).as_deref().and_then(crate::metrics::cgroup_usage) else {
            return;
        };
        let now = Instant::now();
        // What is really in use: the page cache is no need for memory, the kernel takes it back
        // as soon as anything else asks (fleet-protocol.md).
        let cache = self.ctx.runtime.cgroup_dir(&c.id).as_deref().and_then(crate::cgroup::page_cache_bytes);
        let r = &mut self.persisted.report;
        r.memory_bytes = Some(usage.memory_bytes.saturating_sub(cache.unwrap_or(0)));
        if let Some((at, before)) = self.last_cpu {
            let wall = now.duration_since(at).as_micros().max(1) as u64;
            let used = usage.cpu_usage_usec.saturating_sub(before);
            r.cpu_millis = Some(u32::try_from(used.saturating_mul(1000) / wall).unwrap_or(u32::MAX));
        }
        self.last_cpu = Some((now, usage.cpu_usage_usec));
    }

    fn backup_due_at(&self) -> Option<Instant> {
        let d = self.desired.as_ref()?;
        d.spec.archives()?;
        let next = self.persisted.next_backup_at?;
        let wait = Duration::try_from(next - OffsetDateTime::now_utc()).unwrap_or(Duration::ZERO);
        Some(Instant::now() + wait)
    }

    /// A sleeping database needs a base backup only if something was
    /// written since the last one.
    fn backup_needed_while_sleeping(&self) -> bool {
        match (&self.persisted.xid_at_sleep, &self.persisted.xid_at_backup) {
            (Some(sleep), Some(backup)) => sleep != backup,
            _ => true,
        }
    }

    /// A scheduled backup of a sleeping database the node cannot take now:
    /// tried again later without waking it, spread so the databases of a
    /// busy node do not all come back at once.
    async fn defer_asleep_backup(&mut self, why: crate::budget::Defer) {
        let spread = jitter(&self.id, "deferred", BACKUP_DEFER_SPREAD);
        let retry = OffsetDateTime::now_utc()
            + BACKUP_DEFER_RETRY
            + time::Duration::try_from(spread).unwrap_or(time::Duration::ZERO);
        tracing::info!(instance = %self.id, reason = why.as_str(), retry_at = %retry, "base backup deferred; the database stays asleep");
        self.persisted.next_backup_at = Some(retry);
        self.save().await;
    }

    async fn skip_backup(&mut self) {
        let Some(spec) = self.spec() else { return };
        let Some((interval, spread)) = backup_interval(&spec) else { return };
        tracing::info!(instance = %self.id, "skipping base backup of a sleeping database without new WAL");
        let jitter = time::Duration::try_from(jitter(&self.id, "backup", spread)).unwrap_or(time::Duration::ZERO);
        let now = OffsetDateTime::now_utc();
        self.persisted.next_backup_at = Some(now + interval + jitter);
        // The control plane sees the last backup only, and would miss the one that is left out.
        self.persisted.report.backup_unchanged_at = Some(now);
        self.save().await;
    }

    async fn maybe_sleep(&mut self, d: &PgDesired, clients: u32) {
        let Some(after) = d.spec.sleep_after_s else {
            self.sleep_soon = false;
            return;
        };
        if clients > 0 || self.backup_job.is_some() {
            return;
        }
        let idle = self.idle_since.map_or(Duration::ZERO, |s| s.elapsed());
        if self.sleep_soon || idle >= Duration::from_secs(u64::from(after)) {
            self.go_to_sleep(d).await;
        }
    }

    /// WAL switch, archive flush; `false` if the archive did not catch up
    /// within `wait`.
    async fn flush_archive(&mut self, d: &PgDesired, wait: Duration) -> Result<bool, String> {
        let mut c = self.connect(sql::ADMIN_DB).await.map_err(|e| e.to_string())?;
        let segment = c.query_one(sql::SWITCH_WAL, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
        tracing::debug!(instance = %self.id, segment = ?segment, "WAL switched");
        let began = Instant::now();
        let mut done = d.spec.archives().is_none();
        while !done {
            let ready = c.query_one(sql::READY_SEGMENTS, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
            if ready.as_deref() == Some("0") {
                done = true;
                break;
            }
            if began.elapsed() >= wait {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // Not the one of the sleep before: without it a base backup is needed.
        self.persisted.xid_at_sleep = None;
        if let Ok(rows) = c.query(sql::STATS, SQL_TIMEOUT).await
            && let Some(row) = rows.into_iter().next()
        {
            if d.spec.archives().is_some()
                && let (Some((wal, at)), _) = self.persisted.archiver(&row)
            {
                self.persisted.report.last_archived_wal = Some(wal);
                self.persisted.report.last_archived_wal_at = Some(at);
            }
            self.persisted.xid_at_sleep = row.get(5).cloned().flatten();
        }
        c.close().await;
        self.persisted.report.archive_failing = !done;
        Ok(done)
    }

    async fn go_to_sleep(&mut self, d: &PgDesired) {
        let Some(c) = self.container.clone() else { return };
        self.set(Phase::Dozing, None);
        self.publish();
        // Until the server is told to stop, a wake simply cancels the sleep.
        let wake = self.wake.clone();
        let flushed = tokio::select! {
            r = self.flush_archive(d, ARCHIVE_WAIT_SLEEP) => Some(r),
            () = wake.notified() => None,
        };
        let Some(flushed) = flushed else {
            self.stay_awake();
            return;
        };
        match flushed {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(instance = %self.id, "WAL archive is not catching up; staying awake");
                self.set(Phase::Running, Some("archive_failing: not sleeping until the WAL archive catches up".into()));
                self.idle_since = Some(Instant::now());
                return;
            }
            Err(e) => {
                tracing::warn!(instance = %self.id, error = %e, "cannot prepare postgres for sleep");
                self.set(Phase::Running, None);
                self.check_task = true;
                return;
            }
        }
        // Dirty pages are written now, not by the shutdown checkpoint: on a
        // slow disk that one would outlast the fast-shutdown grace, end in an
        // immediate shutdown and make the next wake a crash recovery.
        let checkpointed = tokio::select! {
            r = self.checkpoint() => Some(r),
            () = wake.notified() => None,
        };
        match checkpointed {
            None => {
                self.stay_awake();
                return;
            }
            Some(Err(e)) => tracing::warn!(instance = %self.id, error = %e, "checkpoint before sleep failed"),
            Some(Ok(())) => {}
        }
        if let Err(e) = self.stop_server(&c.id, false).await {
            tracing::warn!(instance = %self.id, error = %e, "cannot stop postgres for sleep");
            self.set(Phase::Running, None);
            self.check_task = true;
            return;
        }
        self.persisted.sleeping = true;
        self.persisted.report.connections = 0;
        self.save().await;
        self.sleep_soon = false;
        self.started_at = None;
        self.set(Phase::Sleeping, None);
        tracing::info!(instance = %self.id, "postgres is sleeping");
    }

    async fn checkpoint(&self) -> Result<(), String> {
        let mut c = self.connect(sql::ADMIN_DB).await.map_err(|e| e.to_string())?;
        let r = c.query(sql::CHECKPOINT, SQL_TIMEOUT).await.map(|_| ()).map_err(|e| e.to_string());
        c.close().await;
        r
    }

    /// A wake came in while preparing to sleep: back to running.
    fn stay_awake(&mut self) {
        tracing::info!(instance = %self.id, "wake while going to sleep; staying awake");
        self.set(Phase::Running, None);
        self.idle_since = Some(Instant::now());
    }

    /// Smart (or fast) shutdown, escalating; then the task is deleted.
    async fn stop_server(&self, container_id: &str, fast: bool) -> Result<(), String> {
        let rt = &self.ctx.runtime;
        let running = self.task_running(container_id).await.unwrap_or(true);
        if running {
            let _ = rt.signal(container_id, if fast { 2 } else { 15 }).await;
            let mut stopped = rt.wait_stopped(container_id, SMART_STOP).await.unwrap_or(false);
            if !stopped {
                let _ = rt.signal(container_id, 2).await;
                stopped = rt.wait_stopped(container_id, FAST_STOP).await.unwrap_or(false);
            }
            if !stopped {
                tracing::warn!(container = container_id, "postgres ignored a fast shutdown; stopping immediately");
                let _ = rt.signal(container_id, 3).await;
                stopped = rt.wait_stopped(container_id, Duration::from_secs(10)).await.unwrap_or(false);
            }
            if !stopped {
                rt.stop(container_id, Duration::from_secs(5)).await.map_err(|e| e.to_string())?;
            }
        }
        rt.delete_task(container_id).await.map_err(|e| e.to_string())
    }

    /// Stops the server and removes the container and its network.
    async fn remove_container(&self, container_id: &str, fast: bool) -> Result<(), String> {
        self.stop_server(container_id, fast).await?;
        self.ctx
            .runtime
            .remove(container_id, Duration::from_secs(10))
            .await
            .map_err(|e| format!("remove failed: {e}"))?;
        if let Err(e) = self.ctx.network.detach(container_id, Some(self.address)).await {
            tracing::warn!(container = container_id, error = %e, "cannot detach postgres network");
        }
        support::remove_etc_files(&support::etc_dir(&self.ctx.run_dir, container_id));
        Ok(())
    }

    async fn remove_stale(&mut self) {
        let stale = std::mem::take(&mut self.stale);
        for w in stale {
            tracing::info!(instance = %self.id, container = %w.container_id, "removing previous postgres container");
            if let Err(e) = self.remove_container(&w.container_id, true).await {
                tracing::warn!(container = %w.container_id, error = %e, "cannot remove previous container; retrying");
                self.stale.push(w);
            }
        }
    }

    /// Desired `stopped`: lock tenants out, flush the archive, stop cleanly.
    async fn converge_stopped(&mut self, d: &PgDesired) {
        match self.phase {
            Phase::Stopped => return,
            Phase::Sleeping
                if wake_before_stop(
                    d.spec.archives().is_some(),
                    self.persisted.last_backup_at.is_some(),
                    self.stop_backup_tried,
                ) =>
            {
                // A restore somewhere else follows and needs a base backup:
                // the running path below takes the first one.
                tracing::info!(instance = %self.id, "no base backup yet: waking the database to take one before stopping");
                self.start(d).await;
                if self.phase != Phase::Running {
                    // Tried once: a failure does not block the stop.
                    self.stop_backup_tried = true;
                }
                return;
            }
            Phase::Sleeping => {
                // Archived completely before it went to sleep.
                self.persisted.stopped = true;
                self.persisted.sleeping = false;
                self.save().await;
                self.set(Phase::Stopped, None);
                return;
            }
            _ => {}
        }
        let Some(c) = self.container.clone() else {
            self.set(Phase::Stopped, None);
            return;
        };
        if self.task_running(&c.id).await != Some(true) || self.layout.is_none() {
            let _ = self.stop_server(&c.id, true).await;
            self.set(Phase::Stopped, None);
            self.persisted.stopped = true;
            self.save().await;
            return;
        }
        // A stop is followed by a restore somewhere else (move, tier change,
        // drain), and that needs a base backup: let the one in flight finish,
        // and take the first one if the database never had any (a move right
        // after its creation). Tried once; a failure does not block the stop.
        if self.phase == Phase::Running && d.spec.archives().is_some() {
            if self.backup_job.is_some() {
                self.message = Some("waiting for the base backup in flight before stopping".into());
                return;
            }
            if self.persisted.last_backup_at.is_none() && !self.stop_backup_tried {
                tracing::info!(instance = %self.id, "no base backup yet: taking one before stopping");
                self.stop_backup_tried = true;
                self.start_backup(d, None, false);
                self.message = Some("taking the first base backup before stopping".into());
                return;
            }
        }
        if self.phase != Phase::Stopping {
            tracing::info!(instance = %self.id, "stopping postgres (desired state: stopped): final WAL archive");
            self.set(Phase::Stopping, Some("locking out clients and archiving WAL".into()));
            self.publish();
            if let Err(e) = self.write_files(d, true) {
                self.message = Some(e);
                return;
            }
            self.files_dirty = true;
            if let Ok(mut conn) = self.connect(sql::ADMIN_DB).await {
                let _ = conn.query(sql::RELOAD, SQL_TIMEOUT).await;
                let _ = conn.query(sql::TERMINATE_TENANTS, SQL_TIMEOUT).await;
                conn.close().await;
            }
        }
        match self.flush_archive(d, Duration::from_secs(5)).await {
            Ok(true) => {}
            Ok(false) => {
                self.message = Some("waiting for the WAL archive (archive_failing)".into());
                return;
            }
            Err(e) => {
                self.message = Some(format!("cannot switch WAL: {e}"));
                return;
            }
        }
        match self.stop_server(&c.id, false).await {
            Ok(()) => {
                tracing::info!(instance = %self.id, last_archived_wal = ?self.persisted.report.last_archived_wal, "postgres stopped cleanly");
                self.persisted.stopped = true;
                self.persisted.sleeping = false;
                self.persisted.report.connections = 0;
                self.save().await;
                self.started_at = None;
                self.set(Phase::Stopped, None);
            }
            Err(e) => self.message = Some(format!("stop failed: {e}")),
        }
    }

    /// No longer desired: clean shutdown and removal; the volume is kept.
    async fn retire(&mut self) {
        if let Some(job) = self.backup_job.take() {
            job.task.abort();
            for w in job.waiters {
                let _ = w.send(Err("instance_removed".into()));
            }
        }
        if self.phase != Phase::Retiring {
            tracing::info!(instance = %self.id, "removing postgres instance (the volume is kept)");
            self.set(Phase::Retiring, None);
            self.publish();
        }
        let mut containers: Vec<String> = self.stale.iter().map(|w| w.container_id.clone()).collect();
        if let Some(c) = &self.container {
            containers.push(c.id.clone());
        }
        for id in containers {
            if let Err(e) = self.remove_container(&id, false).await {
                tracing::warn!(container = %id, error = %e, "cannot remove postgres container; retrying");
                self.retry_at = Some(Instant::now() + Duration::from_secs(5));
                return;
            }
        }
        self.stale.clear();
        self.container = None;
        let _ = std::fs::remove_file(persisted_path(&self.ctx.state, &self.id));
        self.set(Phase::Gone, None);
    }

    async fn exec(&self, request: crate::runtime::ExecRequest, secrets: &[String]) -> Result<String, String> {
        let Some(c) = &self.container else { return Err("no container".into()) };
        exec_walg(&*self.ctx.runtime, &c.id, request, secrets).await.map_err(|e| e.said)
    }

    async fn refresh_catalogue(&mut self, d: &PgDesired) {
        let Some(b) = d.spec.archives() else { return };
        let secrets = owned_secrets(&d.spec);
        match self.exec(walg::backup_list(b.mode), &secrets).await {
            Ok(out) => {
                let json = out.lines().find(|l| l.trim_start().starts_with('[') || l.trim() == "null").unwrap_or("");
                match walg::parse_backup_list(json, b.retain_full as usize + 2) {
                    Ok(list) => self.persisted.report.backups = list,
                    Err(e) => tracing::warn!(instance = %self.id, error = %e, "cannot read the backup catalogue"),
                }
            }
            Err(e) => tracing::warn!(instance = %self.id, error = %e, "cannot list backups"),
        }
        self.persisted.catalogue_at = Some(OffsetDateTime::now_utc());
        self.save().await;
    }

    /// How often this instance ships the WAL it is writing: paid (PITR)
    /// databases while they run, when the node does it at all.
    fn wal_tail_every(&self, d: &PgDesired) -> Option<Duration> {
        let every = self.ctx.wal_tail?;
        let pitr = d.spec.archives().is_some_and(|b| b.mode == BackupMode::Pitr);
        (pitr && self.phase == Phase::Running && self.container.is_some()).then_some(every)
    }

    /// Ships the WAL flushed since the last look (RPO of paid databases,
    /// database.md): one push at a time, next to the loop; nothing when no
    /// WAL was written.
    async fn ship_wal_tail(&mut self, d: &PgDesired) {
        let Some(every) = self.wal_tail_every(d) else { return };
        self.wal_tail_at = Instant::now() + every;
        if self.wal_tail_job.as_ref().is_some_and(|j| !j.is_finished()) {
            return;
        }
        let inflight = self.wal_tail_inflight.take();
        if let Some(job) = self.wal_tail_job.take() {
            match job.await.unwrap_or_else(|e| Err(format!("wal tail task ended: {e}"))) {
                Ok(_) => {
                    if self.wal_tail_failing {
                        self.wal_tail_failing = false;
                        tracing::info!(instance = %self.id, "shipping the WAL being written again");
                    }
                    self.wal_tail.stored_up_to(inflight);
                }
                Err(e) => {
                    self.wal_tail_sent = None;
                    if !self.wal_tail_failing {
                        tracing::warn!(instance = %self.id, error = %e, "shipping the WAL being written failed");
                    }
                    self.wal_tail_failing = true;
                }
            }
        }
        // A finished push may cover the pending mark.
        self.report_wal_tail();
        let Ok(mut c) = self.connect(sql::ADMIN_DB).await else { return };
        // A new mark only once the last one is reported: under steady writes
        // the newest mark is never covered by the push already done, so
        // replacing it each look would never report (PITR drill, order 26).
        // Read before the flush position the push below starts from.
        let mark = match self.wal_tail.wants_mark() {
            true => c.query(sql::WAL_TAIL_MARK, SQL_TIMEOUT).await.ok(),
            false => None,
        };
        let rows = c.query(sql::WAL_POSITION, SQL_TIMEOUT).await;
        c.close().await;
        let Some(row) = rows.ok().and_then(|r| r.into_iter().next()) else { return };
        let col = |i: usize| row.get(i).cloned().flatten();
        if let Some(m) = mark.and_then(|r| r.into_iter().next()).and_then(|r| TailMark::parse(&r)) {
            self.wal_tail.offer(m);
        }
        // The archive stores whole segments: an idle database just after a
        // segment switch has nothing left to push.
        if let (Some(file), Some(size)) = (col(0), col(2).and_then(|v| v.parse::<u64>().ok())) {
            let archived = self.persisted.report.last_archived_wal.as_deref();
            let end = archived.and_then(|name| walg::archived_end(name, file.get(..8).unwrap_or_default(), size));
            self.wal_tail.stored_up_to(end);
        }
        self.report_wal_tail();
        let flushed = col(3).as_deref().and_then(walg::parse_lsn);
        let Some(at) = walg::wal_position(col(0).as_deref(), col(1).as_deref(), col(2).as_deref()) else { return };
        if self.wal_tail_sent.as_ref() == Some(&at) {
            return;
        }
        let (Some(b), Some(c)) = (d.spec.archives(), &self.container) else { return };
        let request = walg::wal_tail_push(b.mode, &at);
        let runtime = self.ctx.runtime.clone();
        let container_id = c.id.clone();
        let secrets = owned_secrets(&d.spec);
        self.wal_tail_sent = Some(at);
        self.wal_tail_inflight = flushed;
        self.wal_tail_job = Some(tokio::spawn(async move {
            exec_walg(&*runtime, &container_id, request, &secrets).await.map_err(|e| e.said)
        }));
    }

    /// Reports the pending mark once stored WAL covers it: every commit
    /// acknowledged before its clock reading is then in storage (the end of
    /// the restore window, database.md "WAL tail time").
    fn report_wal_tail(&mut self) {
        let Some(m) = self.wal_tail.take_covered() else { return };
        let r = &mut self.persisted.report;
        if r.wal_tail_at.is_none_or(|at| at < m.at) {
            r.wal_tail_at = Some(m.at);
            r.wal_tail_commit_at = Some(m.commit_at);
            r.wal_tail_commit_xid = m.commit_xid.map(|x| x.to_string());
        }
    }

    /// Starts a base backup unless one is running; `waiter` gets its result.
    /// A `deferrable` (scheduled) backup is put off while node memory is short.
    fn start_backup(&mut self, d: &PgDesired, waiter: Option<oneshot::Sender<OpResult>>, deferrable: bool) {
        if let Some(job) = &mut self.backup_job {
            job.waiters.extend(waiter);
            return;
        }
        let (Some(b), Some(c)) = (d.spec.archives(), &self.container) else {
            if let Some(w) = waiter {
                let _ = w.send(Err("backup_not_configured".into()));
            }
            return;
        };
        let runtime = self.ctx.runtime.clone();
        let (budget, pressure) = (self.ctx.budget.clone(), self.ctx.pressure.clone());
        let limits = self.ctx.backup_limits;
        let container_id = c.id.clone();
        let secrets = owned_secrets(&d.spec);
        let (retain, mode) = (b.retain_full, b.mode);
        // The disk is the server's own: two full backups rather than none of today.
        let fewer = if b.storage.on_this_server() { retain.min(FULLS_WITHOUT_ROOM) } else { retain };
        let id = self.id.clone();
        let segment =
            self.layout.as_ref().and_then(|l| std::fs::read_to_string(l.state(files::WAL_SEGMENT_STATE)).ok());
        let segment = segment.as_deref().and_then(files::walg_segment_env);
        let walg = move |mut r: crate::runtime::ExecRequest| {
            r.env.extend(segment.clone());
            r
        };
        let task = tokio::spawn(async move {
            // One background job per node; a scheduled one yields (#38).
            let short = backup_memory_short(pressure.available());
            let _permit = match budget.background(deferrable, short).await {
                Ok(permit) => permit,
                Err(why) => {
                    tracing::info!(instance = %id, reason = why.as_str(), "base backup deferred");
                    return Err(BACKUP_DEFERRED.to_owned());
                }
            };
            tracing::info!(instance = %id, "base backup started");
            let run = |request| exec_walg(&*runtime, &container_id, walg(request), &secrets);
            let out = push_making_room(|step| {
                run(match step {
                    Step::Push => walg::backup_push(mode, limits),
                    Step::Remove(name) => walg::remove_backup(mode, &name),
                    Step::Retain => walg::delete_retain(mode, fewer),
                })
            })
            .await
            .map_err(|e| e.said)?;
            let retention = run(walg::delete_retain(mode, retain)).await.map(|_| ()).map_err(|e| e.said);
            if let Err(e) = &retention {
                tracing::warn!(instance = %id, error = %e, "backup retention failed");
            }
            Ok(Pushed { out, retention })
        });
        self.backup_job = Some(BackupJob {
            task,
            began: Instant::now(),
            place: self.persisted.backup_place.clone(),
            waiters: waiter.into_iter().collect(),
        });
    }

    /// Records a finished base backup (name, catalogue, schedule) and
    /// answers the operations that waited for it.
    async fn finish_backup(&mut self, result: Result<Pushed, String>) {
        let Some(job) = self.backup_job.take() else { return };
        if job.place != self.persisted.backup_place {
            tracing::info!(instance = %self.id, "a base backup ended for the storage used before");
            for w in job.waiters {
                let _ = w.send(Err("backup_failed: the backup storage changed meanwhile".into()));
            }
            self.next_tick = self.next_tick.min(Instant::now() + Duration::from_secs(1));
            return;
        }
        let now = OffsetDateTime::now_utc();
        let spec = self.spec();
        let (interval, spread) =
            spec.as_deref().and_then(backup_interval).unwrap_or((time::Duration::DAY, Duration::ZERO));
        let no_room = matches!(&result, Err(e) if e.starts_with(NO_ROOM));
        if no_room && let Some(d) = self.desired.clone() {
            // Older backups went to make room: the earliest restore point is a later one now.
            self.refresh_catalogue(&d).await;
        }
        let outcome = match result {
            Ok(Pushed { out, retention }) => {
                record_retention(&mut self.persisted.report, retention, now);
                let pushed = out
                    .lines()
                    .find_map(|l| l.split("backup with name ").nth(1))
                    .map(|n| n.trim().to_owned())
                    .filter(|n| super::spec::valid_backup_name(n));
                if let Some(d) = self.desired.clone() {
                    self.refresh_catalogue(&d).await;
                }
                pushed
                    .or_else(|| self.persisted.report.backups.first().map(|b: &BackupReport| b.name.clone()))
                    .ok_or_else(|| "backup_failed: no backup name".to_owned())
            }
            Err(e) if e == BACKUP_DEFERRED => {
                let retry = now + BACKUP_DEFER_RETRY;
                tracing::info!(instance = %self.id, retry_at = %retry, "base backup deferred");
                self.persisted.next_backup_at = Some(retry);
                self.save().await;
                // An operation that joined the deferred backup is told to retry.
                for w in job.waiters {
                    let _ = w.send(Err("backup_failed: the node is busy, retry later".into()));
                }
                return;
            }
            Err(e) => Err(format!("backup_failed: {e}")),
        };
        match &outcome {
            Ok(name) => {
                self.persisted.report.backup_no_room = false;
                if let Ok(mut c) = self.connect(sql::ADMIN_DB).await {
                    if let Ok(rows) = c.query(sql::STATS, SQL_TIMEOUT).await {
                        self.persisted.xid_at_backup =
                            rows.into_iter().next().and_then(|r| r.get(5).cloned().flatten());
                    }
                    c.close().await;
                }
                let jitter =
                    time::Duration::try_from(jitter(&self.id, "backup", spread)).unwrap_or(time::Duration::ZERO);
                self.persisted.last_backup_at = Some(now);
                self.persisted.next_backup_at = Some(now + interval + jitter);
                tracing::info!(instance = %self.id, backup = %name, duration_ms = job.began.elapsed().as_millis() as u64, "base backup finished");
            }
            Err(e) => {
                // Retry within the hour, not at the next interval; later when the disk is full.
                self.persisted.report.backup_no_room |= no_room;
                let retry = if no_room { NO_ROOM_RETRY } else { time::Duration::minutes(15) };
                self.persisted.next_backup_at = Some(now + retry.min(interval));
                tracing::warn!(instance = %self.id, error = %e, "base backup failed");
            }
        }
        self.save().await;
        for w in job.waiters {
            let _ = w.send(outcome.clone().map(|name| serde_json::json!({ "backup": name })));
        }
        self.next_tick = self.next_tick.min(Instant::now() + Duration::from_secs(1));
    }

    /// Quota and plan write limit: read-only database and closed sessions
    /// while over (database.md "Tiers" and "Plan limits"); the same while the
    /// file system of the volumes is short of its reserve, measured once per
    /// node and tick for every database (fleet-protocol.md "A disk that is
    /// almost full stops writes before Postgres does").
    async fn check_quota(&mut self) {
        let Some(spec) = self.spec() else { return };
        let (used, disk) = {
            let usage = self.usage.borrow();
            match usage.volumes.get(&spec.volume.id) {
                Some(v) => (v.used_bytes, usage.disk),
                None => return,
            }
        };
        let disk_full = disk.map_or(self.persisted.report.disk_full, |d| {
            crate::storage::disk_short(d, self.persisted.report.disk_full)
        });
        if disk_full != self.persisted.report.disk_full {
            match disk {
                Some(d) if disk_full => tracing::warn!(
                    instance = %self.id,
                    available_bytes = d.available_bytes,
                    reserve_bytes = crate::storage::disk_reserve(d.total_bytes),
                    "the disk of the volumes is almost full: database is read-only"
                ),
                _ => tracing::info!(instance = %self.id, "the disk of the volumes has room again"),
            }
            self.persisted.report.disk_full = disk_full;
            self.save().await;
        }
        let limit = spec.volume.write_limit();
        // 75 % of the quota, or the server's disk close to its reserve: with no quota (64 TiB) the
        // second is the only warning before writes stop (fleet-protocol.md `disk_high`).
        let was_high = self.persisted.report.disk_high;
        let high = disk_high(used, limit, was_high) || disk.is_some_and(|d| crate::storage::disk_close(d, was_high));
        if high != self.persisted.report.disk_high {
            tracing::info!(instance = %self.id, used, limit, high, "volume use crossed the warning level");
            self.persisted.report.disk_high = high;
            self.save().await;
        }
        let over = used >= limit || disk_full;
        let before = self.persisted.report.over_quota;
        if over == before && self.persisted.quota_told {
            return;
        }
        let Ok(mut c) = self.connect(sql::ADMIN_DB).await else { return };
        let result = tell_quota(&mut c, over, before).await;
        c.close().await;
        match result {
            Ok(changed) => {
                if changed && over {
                    tracing::warn!(instance = %self.id, used, limit, "volume over its write limit: database is read-only");
                } else if changed {
                    tracing::info!(instance = %self.id, used, limit, "volume back under its write limit: database is writable");
                }
                self.persisted.report.over_quota = over;
                self.persisted.quota_told = true;
                // Each app's database is told by its own pass, now.
                self.apps_at = Instant::now();
                self.save().await;
            }
            Err(e) => tracing::warn!(instance = %self.id, error = %e, "cannot apply the quota state"),
        }
    }

    /// Runs an operation and answers it (a backup answers when it ends).
    async fn run_op(&mut self, op: PgOp, reply: oneshot::Sender<OpResult>) {
        let d = match self.ready_for_op().await {
            Ok(d) => d,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        let result = match op {
            PgOp::Backup => {
                self.start_backup(&d, Some(reply), false);
                return;
            }
            PgOp::SystemMigration { name, sql: script } => {
                self.system_migration(&name, &script).await.map(|applied| serde_json::json!({ "applied": applied }))
            }
            PgOp::ExtensionDrop(ext) => {
                let r = match self.connect("main").await {
                    Ok(mut c) => {
                        let r = c.query(&sql::drop_extension(ext), SQL_TIMEOUT).await;
                        c.close().await;
                        r
                    }
                    Err(e) => Err(e),
                };
                match r {
                    Ok(_) => Ok(serde_json::json!({})),
                    Err(e) if e.code() == Some("2BP01") => Err("extension_in_use".into()),
                    Err(e) => Err(format!("extension_drop_failed: {e}")),
                }
            }
            PgOp::AppDatabaseDelete(name) => {
                self.delete_app_database(&d, &name).await.map(|dropped| serde_json::json!({ "dropped": dropped }))
            }
        };
        self.next_tick = self.next_tick.min(Instant::now() + Duration::from_secs(1));
        let _ = reply.send(result);
    }

    /// Operations need a running database: a sleeping one is woken (and put
    /// back to sleep afterwards).
    async fn ready_for_op(&mut self) -> Result<PgDesired, String> {
        let Some(d) = self.desired.clone() else { return Err("instance_not_found".into()) };
        match self.phase {
            Phase::Running => Ok(d),
            Phase::Sleeping if d.run == RunState::Running => {
                self.start(&d).await;
                self.publish();
                if self.phase != Phase::Running {
                    return Err(format!("instance_not_running: {}", self.message.clone().unwrap_or_default()));
                }
                self.sleep_soon = true;
                Ok(d)
            }
            _ => Err("instance_not_running".into()),
        }
    }

    async fn system_migration(&mut self, name: &str, script: &str) -> Result<bool, String> {
        let mut c = self.connect("main").await.map_err(|e| e.to_string())?;
        let applied =
            c.query_one(&sql::system_migration_applied(name), SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
        if applied.as_deref() == Some("1") {
            c.close().await;
            return Ok(false);
        }
        let result = c.query(&sql::system_migration(name, script), Duration::from_secs(600)).await;
        c.close().await;
        match result {
            Ok(_) => {
                tracing::info!(instance = %self.id, migration = name, "system migration applied");
                // New schemas may enable grants that were skipped.
                self.persisted.sql_hash = None;
                self.files_dirty = true;
                self.save().await;
                Ok(true)
            }
            Err(e) => Err(format!("migration_failed: {e}")),
        }
    }
}

/// `pg_dump` of `main` into the file `to` of the container.
fn pg_dump(to: &str) -> crate::runtime::ExecRequest {
    let args = [
        "/usr/lib/postgresql/18/bin/pg_dump",
        "-h",
        files::SOCKET_DIR,
        "-U",
        "postgres",
        "-Fc",
        "--no-owner",
        "--no-privileges",
        "-d",
        "main",
        "-f",
        to,
    ];
    crate::runtime::ExecRequest {
        args: args.map(str::to_owned).to_vec(),
        env: walg::EXEC_ENV.map(str::to_owned).to_vec(),
        uid: files::PG_UID,
        gid: files::PG_GID,
        cwd: "/tmp".into(),
        timeout: Duration::from_secs(6 * 3600),
        max_output: 4096,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pressure_totals_and_deltas() {
        let text =
            "some avg10=0.00 avg60=0.10 avg300=0.05 total=2500000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=900\n";
        assert_eq!(super::some_total(text), Some(2_500_000));
        assert_eq!(super::some_total("garbage"), None);
        let at = |m, i| Some(super::Stalls { memory_us: m, io_us: i });
        assert_eq!(
            super::stalled(at(1_000, 5_000), at(2_501_000, 7_005_000)),
            Some(super::StallDelta { memory_ms: 2500, io_ms: 7000 })
        );
        assert_eq!(super::stalled(None, at(1, 1)), None);
    }

    use super::*;

    /// An exec gets nothing of the image's environment: without a `PATH` of its own, a program
    /// without its folder is not found.
    #[test]
    fn a_dump_says_where_its_program_is() {
        let request = pg_dump("/var/lib/postgresql/state/backup.dump");
        assert!(request.args[0].starts_with('/'), "{:?}", request.args);
        assert!(request.env.iter().any(|v| v.starts_with("PATH=/")), "{:?}", request.env);
    }

    #[test]
    fn a_failed_data_api_change_is_tried_again_once_a_minute() {
        let mut b = data_api_backoff();
        assert_eq!(b.ceiling(), Duration::from_secs(15));
        for _ in 0..50 {
            assert!(b.next_delay() <= Duration::from_secs(60));
        }
        assert_eq!(b.ceiling(), Duration::from_secs(60));
    }
    use crate::postgres::spec::parse_postgres_spec;
    use crate::postgres::spec::tests::{VERIFIER, apps_sample, sample};

    #[test]
    fn activity_snapshots_keep_ids_durations_and_roles_only() {
        let row = |q: Option<&str>, ms: Option<&str>, user: Option<&str>| {
            vec![q.map(str::to_owned), ms.map(str::to_owned), user.map(str::to_owned)]
        };
        let long = "r".repeat(70);
        let mut rows = vec![
            row(Some("-4235617893214"), Some("8120"), Some("app")),
            row(None, Some("-5"), Some(&long)),
            row(Some("1"), None, Some("app")),
        ];
        rows.extend((0..20).map(|i| row(Some("7"), Some(&i.to_string()), Some("migration"))));
        let a = parse_activity(rows);
        assert_eq!(a.len(), OOM_ACTIVITY_MAX);
        assert_eq!(a[0], OomActivity { queryid: Some(-4_235_617_893_214), duration_ms: 8120, usename: "app".into() });
        assert_eq!((a[1].queryid, a[1].duration_ms, a[1].usename.len()), (None, 0, 63));
        assert_eq!(a[2].usename, "migration", "a row without a duration is skipped");
    }

    #[test]
    fn disk_warning_starts_at_75_percent_and_ends_under_70() {
        assert!(!disk_high(749, 1000, false));
        assert!(disk_high(750, 1000, false));
        assert!(disk_high(700, 1000, true), "stays on until under 70 %");
        assert!(!disk_high(699, 1000, true));
        assert!(disk_high(u64::MAX, u64::MAX, false) && !disk_high(0, 0, false));
    }

    #[test]
    fn more_than_three_exits_in_ten_minutes_is_a_crash_loop() {
        let t0 = OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1);
        let mut exits = Vec::new();
        for i in 0..4 {
            record_exit(&mut exits, if i == 0 { "oom_killed" } else { "signal" }, t0 + time::Duration::minutes(i));
        }
        let now = t0 + time::Duration::minutes(4);
        assert_eq!(recent_exits(&exits, now).len(), 4, "4 > 3: a crash loop");
        assert_eq!(recent_exits(&exits, now)[0].reason, "oom_killed");
        // Ten minutes after the first, it has left the window.
        assert_eq!(recent_exits(&exits, t0 + time::Duration::minutes(10)).len(), 3);
        assert!(recent_exits(&exits, t0 + time::Duration::minutes(30)).is_empty());
        for i in 0..20 {
            record_exit(&mut exits, "error", t0 + time::Duration::seconds(i));
        }
        assert_eq!(exits.len(), EXITS_KEPT);
        let sent = serde_json::to_value(PostgresReport::default()).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            sent.get("crash_loop").is_none() && sent.get("recent_exits").is_none() && sent.get("restart_at").is_none()
        );
    }

    #[test]
    fn retention_failures_count_until_a_success() {
        let mut r = PostgresReport::default();
        let t = OffsetDateTime::UNIX_EPOCH;
        record_retention(&mut r, Err(format!("  delete: AccessDenied {}", "x".repeat(300))), t);
        record_retention(&mut r, Err("timeout".into()), t);
        assert_eq!(
            (r.retention_failures, r.retention_failed_at, r.retention_error.as_deref()),
            (2, Some(t), Some("timeout"))
        );
        record_retention(&mut r, Err(format!("delete: {}", "x".repeat(300))), t);
        assert_eq!(r.retention_error.as_ref().map(|e| e.chars().count()), Some(RETENTION_ERROR_MAX));
        record_retention(&mut r, Ok(()), t);
        assert_eq!((r.retention_failures, r.retention_failed_at, r.retention_error), (0, None, None));
    }

    #[test]
    fn reports_persisted_before_oom_counting_still_load() {
        let old = serde_json::json!({
            "size_bytes": 1, "connections": 0, "last_active_at": null, "last_archived_wal": null,
            "last_archived_wal_at": null, "archive_failing": false, "over_quota": false, "backups": []
        });
        let report: PostgresReport = serde_json::from_value(old).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((report.oom_kills, report.last_oom.is_none()), (0, true));
        let sent = serde_json::to_value(&report).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sent["oom_kills"], 0);
        assert!(sent.get("last_oom").is_none());
    }

    #[test]
    fn restart_hash_tracks_restart_fields_only() {
        let base = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        let h = restart_hash(&base);
        let mut v = sample();
        v["roles"][0]["verifier"] = serde_json::json!(VERIFIER.replace("4096", "8192"));
        v["ingress_from"] = serde_json::json!(["10.90.0.9/32"]);
        v["sleep_after_s"] = serde_json::json!(60);
        v["extensions"] = serde_json::json!(["pgcrypto"]);
        let same = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(restart_hash(&same), h, "convergeable fields must not restart");
        v["settings"]["work_mem"] = serde_json::json!("4MB");
        v["settings"]["max_connections"] = serde_json::json!(15);
        let settings = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(restart_hash(&settings), h, "settings are reloaded, never a restart by themselves");
        v = sample();
        v["image"] = serde_json::json!("oxarium-registry:5000/oxarium-postgres:18.8-1");
        assert_ne!(restart_hash(&parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"))), h);
        v = sample();
        v["resources"]["memory_bytes"] = serde_json::json!(536_870_912u64);
        assert_ne!(restart_hash(&parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"))), h);
        // The limit above the guarantee is written to the running task: no restart.
        v = sample();
        v["resources"]["memory_max_bytes"] = serde_json::json!(2_147_483_648u64);
        assert_eq!(restart_hash(&parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"))), h);
        // Another app gets its database while the others go on.
        let app = serde_json::json!([{ "name": "a_7hq2m4xk", "verifier": VERIFIER, "connections": 30 }]);
        let [none, one] = [serde_json::json!([]), app]
            .map(|apps| parse_postgres_spec(&apps_sample(apps)).unwrap_or_else(|e| panic!("{e}")));
        assert_eq!(restart_hash(&none), restart_hash(&one));
    }

    #[test]
    fn containers_of_older_agents_are_adopted_without_a_restart() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        // Labelled by an agent before pg-v2, for this very spec: current.
        assert_eq!(adopted_hash(&restart_hash_v1(&spec), &spec), restart_hash(&spec));
        assert_eq!(adopted_hash(&restart_hash(&spec), &spec), restart_hash(&spec));
        // Created for another image: still recreated.
        let mut v = sample();
        v["image"] = serde_json::json!("oxarium-registry:5000/oxarium-postgres:18.6-1");
        let old = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(adopted_hash(&restart_hash_v1(&old), &spec), restart_hash(&spec));
    }

    #[test]
    fn a_sleeping_database_without_any_backup_wakes_once_before_a_stop() {
        assert!(wake_before_stop(true, false, false), "a move would have nothing to restore");
        assert!(!wake_before_stop(true, true, false), "archived completely before it slept");
        assert!(!wake_before_stop(true, false, true), "tried once: the stop goes on");
        assert!(!wake_before_stop(false, false, false), "no backups configured");
    }

    #[test]
    fn a_sleeping_database_wakes_for_a_backup_only_when_the_node_takes_it() {
        use crate::budget::{Budget, Defer};
        assert_eq!(asleep_backup(true, Ok(())), AsleepBackup::Wake);
        assert_eq!(asleep_backup(false, Ok(())), AsleepBackup::Skip);
        assert_eq!(asleep_backup(false, Err(Defer::Io)), AsleepBackup::Skip);
        assert_eq!(asleep_backup(true, Err(Defer::Cpu)), AsleepBackup::Defer(Defer::Cpu));
        // Another backup holds the turn: the next sleeper stays asleep.
        let budget = Budget::new(None);
        let held = budget.try_background(false);
        assert!(held.is_ok());
        assert_eq!(asleep_backup(true, budget.try_background(false).map(drop)), AsleepBackup::Defer(Defer::Turn));
        drop(held);
        assert_eq!(asleep_backup(true, budget.try_background(false).map(drop)), AsleepBackup::Wake);
    }

    #[test]
    fn a_new_backup_storage_begins_with_nothing_recorded() {
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(s).unwrap_or_else(|e| panic!("{e}"));
        let row = |wal: &str, archived: i64, failed: Option<i64>| {
            let time = |t: Option<i64>| t.map(|t| t.to_string());
            vec![None, None, Some(wal.to_owned()), time(Some(archived)), time(failed)]
        };
        let mut p = Persisted {
            last_backup_at: Some(at(100)),
            next_backup_at: Some(at(900)),
            xid_at_backup: Some("7".into()),
            xid_at_sleep: Some("7".into()),
            catalogue_at: Some(at(100)),
            ..Default::default()
        };
        p.report.last_archived_wal_at = Some(at(150));
        (p.report.archive_failing, p.report.backup_no_room) = (true, true);
        p.report.wal_tail_at = Some(at(155));
        p.report.retention_failures = 2;
        p.report.backup_unchanged_at = Some(at(160));
        // The state of an older agent, with the storage it had: only written down.
        assert!(!p.backups_go_to("here".into(), "here", at(300)));
        assert_eq!(p.report.backup_unchanged_at, Some(at(160)));
        assert_eq!((p.last_backup_at, p.next_backup_at), (Some(at(100)), Some(at(900))));
        assert_eq!((p.backup_place.as_deref(), p.backup_place_since), (Some("here"), None));
        assert_eq!(p.archiver(&row("a", 150, Some(160))), (Some(("a".into(), at(150))), Some(at(160))));
        // Another bucket, or the first one: a base backup is due before the WAL counts.
        assert!(p.backups_go_to("there".into(), "here", at(300)));
        assert_eq!((p.last_backup_at, p.next_backup_at, p.catalogue_at), (None, None, None));
        assert_eq!((p.xid_at_backup.as_deref(), p.xid_at_sleep.as_deref()), (None, Some("7")));
        assert_eq!(p.report, PostgresReport::default());
        // What the server archived until then, or failed to, was for the place before.
        assert_eq!(p.archiver(&row("a", 299, Some(299))), (None, None));
        assert_eq!(p.archiver(&row("b", 300, None)), (Some(("b".into(), at(300))), None));
    }

    #[test]
    fn jitter_is_bounded_and_stable() {
        let a = jitter("x", "backup", Duration::from_secs(3600));
        assert_eq!(a, jitter("x", "backup", Duration::from_secs(3600)));
        assert!(a < Duration::from_secs(3600));
        assert_ne!(a, jitter("y", "backup", Duration::from_secs(3600)));
    }

    #[test]
    fn scheduled_backups_wait_for_memory() {
        assert!(backup_memory_short(Some(100 << 20)));
        assert!(!backup_memory_short(Some(1 << 30)));
        assert!(!backup_memory_short(None), "unknown memory never blocks backups");
    }
    #[test]
    fn a_wal_tail_mark_waits_for_the_push_that_covers_it() {
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(s).unwrap_or_else(|e| panic!("{e}"));
        let mark = |s: i64, need: u64| TailMark { at: at(s), commit_at: at(s - 1), commit_xid: Some(760), need };
        // One reading: clock, commit time, insert position, the commit's xid.
        let row = |xid: Option<&str>| {
            vec![
                Some("1765000000000000".to_owned()),
                Some("1764999999500000".to_owned()),
                Some("0/3000060".to_owned()),
                xid.map(str::to_owned),
            ]
        };
        assert_eq!(TailMark::parse(&row(Some("760"))).and_then(|m| m.commit_xid), Some(760));
        assert_eq!(TailMark::parse(&row(None)).map(|m| (m.need, m.commit_xid)), Some((0x300_0060, None)));
        let mut tail = WalTail::default();
        // Steady writes: each look marks past what the running push copies.
        assert!(tail.wants_mark());
        tail.offer(mark(10, 1_000));
        tail.stored_up_to(Some(900));
        assert_eq!(tail.take_covered(), None);
        // A newer mark does not replace the waiting one...
        assert!(!tail.wants_mark());
        tail.offer(mark(13, 2_000));
        // ...which the next push covers.
        tail.stored_up_to(Some(1_500));
        assert_eq!(tail.take_covered(), Some(mark(10, 1_000)));
        assert!(tail.wants_mark());
        // Idle: the stored position already covers a new mark (a page header
        // apart), and an older stored position never lowers it.
        tail.stored_up_to(Some(8192));
        tail.stored_up_to(Some(100));
        tail.offer(mark(20, 8192 + 24));
        assert_eq!(tail.take_covered().map(|m| m.at), Some(at(20)));
        // Nothing stored yet: nothing reported.
        let mut fresh = WalTail::default();
        fresh.offer(mark(5, 1));
        assert_eq!(fresh.take_covered(), None);
    }

    #[tokio::test]
    async fn a_base_backup_without_room_makes_some_and_is_tried_once_more() {
        let attempt = |answers: Vec<Result<&'static str, WalgFailure>>| async move {
            let (answers, steps) = (std::cell::RefCell::new(answers.into_iter()), std::cell::RefCell::new(Vec::new()));
            let result = push_making_room(|step| {
                let answer = match &step {
                    Step::Push => answers.borrow_mut().next().unwrap_or(Ok("one too many")).map(str::to_owned),
                    // As WAL-G ends when nothing of it was stored.
                    Step::Remove(_) => Err(WalgFailure { said: "wal-g exited with 1: x".to_owned(), left: None }),
                    Step::Retain => Ok(String::new()),
                };
                steps.borrow_mut().push(match step {
                    Step::Push => "push".to_owned(),
                    Step::Remove(name) => format!("remove {name}"),
                    Step::Retain => "retain".to_owned(),
                });
                async { answer }
            })
            .await;
            (result, steps.into_inner().join(", "))
        };
        let full = |left: Option<&str>| {
            let said = format!("{NO_ROOM}wal-g exited with 1: x");
            Err(WalgFailure { said, left: left.map(str::to_owned) })
        };
        let (result, steps) = attempt(vec![Ok("a")]).await;
        assert!(result.is_ok() && steps == "push", "{steps}");
        let (result, steps) = attempt(vec![full(Some("base_1")), Ok("b")]).await;
        assert_eq!((result, steps.as_str()), (Ok("b".to_owned()), "push, remove base_1, retain, push"));
        let (result, steps) = attempt(vec![full(None), full(Some("base_2"))]).await;
        assert!(result.is_err_and(|e| e.no_room()), "what the storage said stays");
        assert_eq!(steps, "push, retain, push, remove base_2", "never a third time, and nothing is left behind");
        let other = Err(WalgFailure { said: "wal-g exited with 1: AccessDenied".to_owned(), left: None });
        let (result, steps) = attempt(vec![other]).await;
        assert!(result.is_err() && steps == "push", "nothing is deleted for another failure: {steps}");
    }
}
