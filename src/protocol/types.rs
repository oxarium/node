//! Wire types of `/agent/v1` (contract: `fleet-protocol.md`).
//!
//! Outgoing types are exact. Incoming documents are parsed leniently at the
//! top level (unknown fields are ignored so a newer control plane does not
//! break an older agent) and then validated strictly by [`crate::validate`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capacity {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    /// What all containers together may hold. `None`: they have no limit together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_memory_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireguardJoin {
    pub public_key: String,
    pub listen_port: u16,
}

#[derive(Clone, Serialize)]
pub struct JoinRequest {
    pub token: String,
    pub csr_pem: String,
    pub hostname: String,
    pub agent_version: String,
    pub os: String,
    pub arch: String,
    pub capacity: Capacity,
    pub labels: BTreeMap<String, String>,
    pub advertise_address: String,
    pub wireguard: WireguardJoin,
}

impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("token", &"<redacted>")
            .field("hostname", &self.hostname)
            .field("advertise_address", &self.advertise_address)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct JoinResponse {
    pub node_id: String,
    pub pool: String,
    pub certificate_pem: String,
    pub ca_pem: String,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub renew_after: Option<OffsetDateTime>,
    pub overlay_address: String,
    pub instance_subnet: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RenewRequest {
    pub csr_pem: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RenewResponse {
    pub certificate_pem: String,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub renew_after: Option<OffsetDateTime>,
}

/// `POST /agent/v1/instances/{instance_id}/certificate` answer (service
/// identity of a system workload).
#[derive(Clone, Debug, Deserialize)]
pub struct ServiceCertificateResponse {
    pub certificate_pem: String,
    pub ca_pem: String,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub renew_after: Option<OffsetDateTime>,
}

/// Top level of `GET /agent/v1/desired`. Instances and operations are kept
/// as raw JSON so one malformed entry cannot poison the whole snapshot.
#[derive(Clone, Debug, Deserialize)]
pub struct RawDesiredState {
    pub generation: u64,
    #[serde(default)]
    pub node: Option<serde_json::Value>,
    #[serde(default)]
    pub instances: Vec<serde_json::Value>,
    #[serde(default)]
    pub network: Option<serde_json::Value>,
    #[serde(default)]
    pub operations: Vec<serde_json::Value>,
    #[serde(default)]
    pub log_tails: Vec<serde_json::Value>,
    /// Images to hold before they are needed (iteration 8).
    #[serde(default)]
    pub prefetch: Vec<serde_json::Value>,
    /// What all sandboxes of the node have together.
    #[serde(default)]
    pub sandboxes: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum InstanceState {
    #[default]
    Pending,
    Pulling,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    /// Stopped by the agent for idleness, wakeable (postgres and apps).
    Sleeping,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OperationState {
    Running,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Usage {
    pub cpu_millis_used: u64,
    pub memory_bytes_used: u64,
    /// What a container can still get: the server has it, and all of them together may have it.
    pub memory_bytes_available: u64,
    pub disk_bytes_used: u64,
    pub disk_bytes_available: u64,
    pub load1: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct InstanceReport {
    pub id: String,
    pub generation: u64,
    pub state: InstanceState,
    pub message: Option<String>,
    pub restarts: u32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    pub healthy: Option<bool>,
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postgres: Option<PostgresReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AppReport>,
    /// `build` instances: what the builder reports and how it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<crate::app::build::BuildReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxReport>,
}

impl InstanceReport {
    /// Whether `new` differs from this report in more than the usage
    /// numbers of an app instance: only such a change is worth a report of
    /// its own (the numbers travel with the next periodic one).
    pub fn notable_change(&self, new: &Self) -> bool {
        let app = match (&self.app, &new.app) {
            (Some(old), Some(new)) => old.notable_change(new),
            (None, None) => false,
            _ => true,
        };
        app || self.id != new.id
            || self.generation != new.generation
            || self.state != new.state
            || self.message != new.message
            || self.restarts != new.restarts
            || self.started_at != new.started_at
            || self.healthy != new.healthy
            || self.address != new.address
            || match (&self.postgres, &new.postgres) {
                (Some(old), Some(new)) => old.notable_change(new),
                (None, None) => false,
                _ => true,
            }
            || self.build != new.build
            || match (&self.sandbox, &new.sandbox) {
                (Some(old), Some(new)) => old.notable_change(new),
                (None, None) => false,
                _ => true,
            }
    }
}

/// How a sandbox has ended (`sandboxes.md`, "How it ends").
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEnd {
    /// Somebody ended it, or the command that it was made for has.
    Ended,
    TimeOver,
    OutOfMemory,
    /// More processes than all its users may have together: gVisor itself gets none any more then.
    TooManyProcesses,
    /// The instance's `message` says why.
    Failed,
    ServerRestarted,
}

/// Report addition of a `sandbox` instance (`fleet-protocol.md`, "Sandboxes").
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxReport {
    /// `None` while it lives.
    pub end: Option<SandboxEnd>,
    pub memory_bytes: u64,
    pub cpu_millis: u32,
    pub disk_bytes: u64,
    /// The disk is full now, or was when it ended.
    pub disk_full: bool,
    /// Those of `detach` that have ended since the last accepted report, at most [`SANDBOX_COMMANDS_MAX`].
    pub commands: Vec<EndedCommand>,
}

/// Ended commands in one report. The others come with the next.
pub const SANDBOX_COMMANDS_MAX: usize = 20;

/// A command of a sandbox that nobody waited for.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndedCommand {
    /// The id of its operation (`instance.exec`).
    pub id: String,
    pub exit_code: Option<u32>,
    /// One word when it has not ended by itself.
    pub problem: Option<String>,
}

impl SandboxReport {
    /// Something that the control plane has not seen: an end, a full disk, a command's end. What it uses of the server is
    /// not, neither is a command leaving the list once it was accepted.
    pub fn notable_change(&self, new: &Self) -> bool {
        self.end != new.end
            || self.disk_full != new.disk_full
            || new.commands.iter().any(|command| !self.commands.contains(command))
    }
}

/// Why an app instance's process last ended on its own.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LastExit {
    /// Killed by the kernel for exceeding its memory limit.
    Oom,
    /// A non-zero exit code.
    Error,
    /// Ended by a signal.
    Signal,
}

/// Report addition of an app instance (`fleet-protocol.md` "App instances").
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppReport {
    /// Open inbound TCP connections at the last sample.
    pub connections: u32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_active_at: Option<OffsetDateTime>,
    pub last_exit: Option<LastExit>,
    pub exit_code: Option<u32>,
    pub memory_bytes: u64,
    pub cpu_millis: u32,
    /// Cron instances: runs since the last accepted report (at most 20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs: Option<Vec<RunReport>>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    Succeeded,
    Failed,
    Timeout,
    SkippedOverlap,
}

impl AppReport {
    /// An exit or a run the control plane has not seen. Connection counts,
    /// activity times and usage numbers are not; neither is a run leaving
    /// the list once it was accepted.
    pub fn notable_change(&self, new: &Self) -> bool {
        let runs = match (&self.runs, &new.runs) {
            (Some(old), Some(new)) => new.iter().any(|run| !old.contains(run)),
            (None, None) => false,
            _ => true,
        };
        runs || self.last_exit != new.last_exit || self.exit_code != new.exit_code
    }
}

/// One run of a cron instance.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunReport {
    #[serde(with = "time::serde::rfc3339")]
    pub scheduled_for: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    pub state: RunState,
    pub exit_code: Option<u32>,
}

/// Report addition of a `postgres` instance.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostgresReport {
    pub size_bytes: u64,
    pub connections: u32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_active_at: Option<OffsetDateTime>,
    pub last_archived_wal: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_archived_wal_at: Option<OffsetDateTime>,
    pub archive_failing: bool,
    pub over_quota: bool,
    /// The volume holds 75 % of its quota or more (cleared under 70 %): the
    /// tenant is warned before writes stop (YouTube P0 #45).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disk_high: bool,
    /// The file system of the volumes has less room than its reserve: the database is read-only
    /// (`over_quota` too) until there is one and a half times the reserve (fleet-protocol.md "A
    /// disk that is almost full stops writes before Postgres does").
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disk_full: bool,
    /// A setting changed in the configuration that takes effect only when
    /// the server starts next (it is never restarted for it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_restart: bool,
    /// `max_connections` of the running server (read at its start, so a new value waits for the
    /// next one): the control plane promises no more connections than this (database.md
    /// "Self-hosted servers", *Connections and settings*). Absent until the first tick.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    pub backups: Vec<BackupReport>,
    /// The instance cgroup's `oom_kill` count since the instance was created
    /// (fleet-protocol "Out-of-memory kills").
    #[serde(default)]
    pub oom_kills: u64,
    /// The activity snapshot taken before the last kill.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_oom: Option<OomReport>,
    /// Consecutive failures of deleting backups past the retention (0 after
    /// a success), the last one's time and its error (fleet-protocol
    /// "Retention", YouTube P0 #33).
    #[serde(default)]
    pub retention_failures: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub retention_failed_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub retention_error: Option<String>,
    /// The last base backup found no room in the storage, not with fewer backups kept either;
    /// until one ends well.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backup_no_room: bool,
    /// Up to this moment the last base backup held all there is: the database slept, and nothing
    /// had been written since. Said when it leaves its turn for the next one out, and when an agent
    /// finds it asleep. A backup after it is newer.
    #[serde(default, with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub backup_unchanged_at: Option<OffsetDateTime>,
    /// More than [`CRASH_LOOP_EXITS`] unexpected exits in the last 10 min
    /// (fleet-protocol "Crash loops", YouTube P0 #39).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crash_loop: bool,
    /// Unexpected exits of the last 10 minutes, oldest first (at most 10).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_exits: Vec<ExitRecord>,
    /// The Data API in this database (fleet-protocol "Data API in a project's database"): from
    /// the first spec that had `data_api` on, so an older control plane never sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_api: Option<DataApiReport>,
    /// When the server is started again (the restart backoff); `None`
    /// while it runs.
    #[serde(default, with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub restart_at: Option<OffsetDateTime>,
    /// Every commit acknowledged before this moment (server clock) is in
    /// storage, through the WAL tail push or the archive; with the newest of
    /// those commits (fleet-protocol "Report additions", iteration 9). Pitr
    /// databases that ship the WAL being written; unset until the server has
    /// committed once since it started.
    #[serde(default, with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub wal_tail_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub wal_tail_commit_at: Option<OffsetDateTime>,
    /// The transaction id of that commit (decimal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_tail_commit_xid: Option<String>,
    /// A restore verification copy's result (iteration 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationReport>,
    /// A backup download copy's result (fleet-protocol "Backup download").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dump: Option<DumpReport>,
    /// CPU used since the previous sample (millicores) and memory in use, of
    /// the instance's cgroup (insights.md "Metrics", OB-01). Not a reason
    /// for a report of their own: they travel with the periodic one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// The apps' databases, for an instance of the kind `apps` only: those of the spec, and those
    /// that the server has without it. One of the spec that is missing here has not been made yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps: Option<Vec<AppDatabaseReport>>,
}

impl PostgresReport {
    /// Whether `new` differs in more than the usage numbers.
    pub fn notable_change(&self, new: &Self) -> bool {
        let strip = |r: &Self| {
            let mut r = Self { cpu_millis: None, memory_bytes: None, ..r.clone() };
            r.apps.iter_mut().flatten().for_each(|a| a.bytes_used = None);
            r
        };
        strip(self) != strip(new)
    }
}

/// One app's database in an instance of the kind `apps`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppDatabaseReport {
    pub name: String,
    /// `ready`, `locked` (nobody gets in, everything stays) or `failed` (tried again).
    pub state: String,
    pub bytes_used: Option<u64>,
    /// It is as large as it may be (`limit_bytes`) and takes no writes. Of an instance without room
    /// the instance says so (`over_quota`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub over_limit: bool,
    /// One sentence without values, for `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A backup download copy's `pg_dump` and upload (fleet-protocol "Backup
/// download").
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DumpReport {
    /// `passed` or `failed`.
    pub result: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub restore_ms: u64,
    pub dump_ms: u64,
    pub size_bytes: Option<u64>,
    /// At most [`VERIFY_ERROR_MAX`] bytes; never the upload URL.
    pub error: Option<String>,
}

/// The checks of a restore verification copy (fleet-protocol "Restore
/// verification", iteration 8).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationReport {
    /// `passed` or `failed`.
    pub result: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub restore_ms: u64,
    pub check_ms: u64,
    pub size_bytes: Option<u64>,
    pub tables: Option<u64>,
    pub checksum_failures: Option<u64>,
    /// At most [`VERIFY_TABLES_MAX`].
    pub rows: Vec<TableRows>,
    /// At most [`VERIFY_ERROR_MAX`] bytes.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TableRows {
    /// `schema.name`, at most [`VERIFY_TABLE_NAME_MAX`] bytes.
    pub table: String,
    pub rows: u64,
}

pub const VERIFY_TABLES_MAX: usize = 5;
pub const VERIFY_TABLE_NAME_MAX: usize = 130;
pub const VERIFY_ERROR_MAX: usize = 500;

/// Exits in the window above which the server is in a crash loop.
pub const CRASH_LOOP_EXITS: usize = 3;

/// `postgres.data_api` of a report.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataApiReport {
    /// `on`, `off` or `failed` (failed: the database runs, the API is off, both logins `NOLOGIN`).
    pub state: String,
    /// One sentence without values, or `None`.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitRecord {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// `oom_killed`, `signal` or `error`.
    pub reason: String,
}

/// Characters of a retention error the control plane accepts.
pub const RETENTION_ERROR_MAX: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OomReport {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// At most [`OOM_ACTIVITY_MAX`] entries; never query text.
    pub activity: Vec<OomActivity>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OomActivity {
    pub queryid: Option<i64>,
    pub duration_ms: i64,
    pub usename: String,
}

/// Entries of [`OomReport::activity`] the control plane accepts.
pub const OOM_ACTIVITY_MAX: usize = 10;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupReport {
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub size_bytes: u64,
    /// CPU architecture that took the backup (`x86_64`, `aarch64`), when
    /// recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeReport {
    pub id: String,
    pub driver: String,
    pub bytes_used: u64,
    pub quota_bytes: Option<u64>,
    pub instance_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct OperationReport {
    pub id: String,
    pub state: OperationState,
    pub message: Option<String>,
    pub result: serde_json::Value,
}

/// How far an operation on the disks of an app is (app-backups.md "Server agent").
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DisksReport {
    pub operation_id: String,
    #[serde(flatten)]
    pub point: crate::disks::pace::Point,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WireguardReport {
    pub public_key: String,
    pub peers_up: u32,
}

/// An image of the desired state's `prefetch`. One that is on its way, or waits for its turn, is
/// not in the report.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrefetchReport {
    pub image: String,
    pub state: PrefetchState,
    /// With `failed`: how often in a row, and what the last try said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrefetchState {
    Held,
    /// Tried again after a pause.
    Failed,
    /// The disk is too full for what nobody needs yet.
    NotNow,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CannotSandbox {
    /// This kernel cannot hold a container to a number of connections.
    NoConnectionLimit,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Report {
    pub observed_generation: u64,
    pub agent_version: String,
    /// What the server has, as measured when this agent started.
    pub capacity: Capacity,
    /// Why it can have no sandbox though the agent and gVisor are there. Not sent when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cannot_sandbox: Option<CannotSandbox>,
    pub usage: Usage,
    pub instances: Vec<InstanceReport>,
    pub operations: Vec<OperationReport>,
    pub wireguard: WireguardReport,
    pub volumes: Vec<VolumeReport>,
    /// While the desired state has a `prefetch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefetch: Option<Vec<PrefetchReport>>,
    /// The operations on the disks of apps that are being done.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<DisksReport>,
    /// Ids of log chunks uploaded since the last accepted report.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_chunks: Vec<String>,
}

/// `POST /agent/v1/logs/chunks`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogChunkRequest {
    pub instance_id: String,
    pub first_ts: String,
    pub last_ts: String,
    pub lines: u64,
    pub bytes: u64,
    pub dropped_lines: u64,
}

/// Where a chunk goes. `upload_url` is a presigned URL: a credential, never
/// logged.
#[derive(Clone, Deserialize)]
pub struct LogChunkGrant {
    pub chunk_id: String,
    pub upload_url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl std::fmt::Debug for LogChunkGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogChunkGrant").field("chunk_id", &self.chunk_id).finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ReportResponse {
    #[serde(default)]
    pub server_time: Option<String>,
    #[serde(default)]
    pub report_interval_seconds: Option<u64>,
}

/// RFC 9457 problem document; only `code` drives agent behaviour.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Problem {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_usage_alone_is_not_a_notable_change() {
        let old = PostgresReport { cpu_millis: Some(10), memory_bytes: Some(1 << 20), ..PostgresReport::default() };
        let usage = PostgresReport { cpu_millis: Some(250), memory_bytes: Some(2 << 20), ..old.clone() };
        assert!(!old.notable_change(&usage));
        let other = PostgresReport { oom_kills: 1, ..usage.clone() };
        assert!(old.notable_change(&other));
        let json = serde_json::to_value(PostgresReport::default()).unwrap_or_default();
        assert!(json.get("cpu_millis").is_none(), "omitted while unknown: {json}");
    }

    #[test]
    fn what_a_sandbox_uses_is_no_reason_for_a_report_and_an_end_is() {
        let command = |id: &str| EndedCommand { id: id.into(), exit_code: Some(0), problem: None };
        let old = SandboxReport { memory_bytes: 1, commands: vec![command("a")], ..Default::default() };
        let used = SandboxReport { memory_bytes: 9, cpu_millis: 9, disk_bytes: 9, commands: vec![], ..old.clone() };
        assert!(!old.notable_change(&used), "nor that a command has left the list");
        for new in [
            SandboxReport { end: Some(SandboxEnd::TimeOver), ..used.clone() },
            SandboxReport { disk_full: true, ..used.clone() },
            SandboxReport { commands: vec![command("a"), command("b")], ..used.clone() },
        ] {
            assert!(old.notable_change(&new), "{new:?}");
        }
        let json = serde_json::to_value(SandboxReport { end: Some(SandboxEnd::OutOfMemory), ..old });
        let json = json.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((json["end"].as_str(), json["commands"][0]["problem"].is_null()), (Some("out_of_memory"), true));
        assert!(serde_json::to_value(SandboxReport::default()).is_ok_and(|json| json["end"].is_null()));
    }

    #[test]
    fn an_apps_size_is_no_reason_for_a_report_and_its_state_is() {
        let json = serde_json::to_value(PostgresReport::default()).unwrap_or_default();
        assert!(json.get("apps").is_none(), "for the kind apps only: {json}");
        let report = |state: &str, bytes_used: Option<u64>, over_limit: bool| {
            let (name, state) = ("a_7hq2m4xk".into(), state.into());
            let app = AppDatabaseReport { name, state, bytes_used, over_limit, message: None };
            PostgresReport { apps: Some(vec![app]), ..PostgresReport::default() }
        };
        let old = report("ready", None, false);
        assert!(!old.notable_change(&report("ready", Some(8_000_000), false)));
        assert!(old.notable_change(&report("ready", Some(8_000_000), true)), "it takes no writes any more");
        assert!(old.notable_change(&report("locked", None, false)));
        assert!(PostgresReport::default().notable_change(&old));
        let json = serde_json::to_value(&old).unwrap_or_default();
        assert_eq!(json["apps"], serde_json::json!([{ "name": "a_7hq2m4xk", "state": "ready", "bytes_used": null }]));
    }

    #[test]
    fn the_running_max_connections_is_reported_once_known() {
        let json = serde_json::to_value(PostgresReport::default()).unwrap_or_default();
        assert!(json.get("max_connections").is_none(), "{json}");
        let known = PostgresReport { max_connections: Some(75), ..PostgresReport::default() };
        let json = serde_json::to_value(&known).unwrap_or_default();
        assert_eq!(json["max_connections"], 75);
        // A change of it is worth a report: the routes follow it.
        assert!(PostgresReport::default().notable_change(&known));
    }
}
