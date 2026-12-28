//! The `postgres` instance spec (contract: `fleet-protocol.md` "Postgres
//! instances", `database.md`), validated like everything else the control
//! plane sends.
//!
//! Every string that ends up in a configuration file, a SQL statement or a
//! WAL-G setting is checked against a strict grammar here, so the renderers
//! never see anything that needs escaping beyond what they do anyway. The
//! four secret fields are held in [`Secret`], whose `Debug` output is
//! `<redacted>` and which has no `Serialize`: a secret cannot reach a log
//! line or a report by accident.

use std::collections::{BTreeMap, HashSet};

use serde::Deserialize;
use time::OffsetDateTime;

use crate::validate::{
    ImageRef, Ipv4Net, MAX_CPU_MILLIS, MIN_CPU_MILLIS, Resources, ValidationError, cpu_max_millis, parse_uuid,
};

const MIN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMORY_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
const MIN_QUOTA_BYTES: u64 = 64 * 1024 * 1024;
const MAX_QUOTA_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024;
const MAX_SETTINGS: usize = 32;
const MAX_INGRESS: usize = 64;
const MAX_PROJECTS: usize = 256;
const MAX_GRANTS: usize = 256;
const MAX_APPS: usize = 256;
const MAX_APP_CONNECTIONS: u32 = 1000;

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

pub use crate::secret::Secret;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DbKind {
    Project,
    Workspace,
    /// The one Postgres of a workspace's apps (contract `apps.md` "Managed services"): a role and a
    /// database for each app beside `main`, which nobody is sent to.
    Apps,
}

/// The tenant roles of every database.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TenantRole {
    App,
    Migration,
    Readonly,
}

impl TenantRole {
    pub const ALL: [TenantRole; 3] = [TenantRole::App, TenantRole::Migration, TenantRole::Readonly];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Migration => "migration",
            Self::Readonly => "readonly",
        }
    }
}

/// Extensions a tenant may have (DB-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Extension {
    Vector,
    PgStatStatements,
    Pgcrypto,
    Citext,
    PgTrgm,
}

impl Extension {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vector => "vector",
            Self::PgStatStatements => "pg_stat_statements",
            Self::Pgcrypto => "pgcrypto",
            Self::Citext => "citext",
            Self::PgTrgm => "pg_trgm",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "vector" => Self::Vector,
            "pg_stat_statements" => Self::PgStatStatements,
            "pgcrypto" => Self::Pgcrypto,
            "citext" => Self::Citext,
            "pg_trgm" => Self::PgTrgm,
            _ => return None,
        })
    }
}

/// One app's role and database in an instance of the kind `apps`; both have this name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDatabase {
    /// `^a_[a-z0-9]{8}$`
    pub name: String,
    pub verifier: Secret,
    /// How many sessions the role may have at once.
    pub connections: u32,
    /// Created by the agent, for those that the role may not create itself.
    pub extensions: Vec<Extension>,
    /// No login and no sessions; the database stays.
    pub locked: bool,
    /// From this size on it takes no writes, and the others go on. `None`: as large as the volume.
    pub limit_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleSecret {
    pub role: TenantRole,
    pub verifier: Secret,
    /// `BYPASSRLS` (`docs/data-api.md`, "The app's own server is not a visitor"): `app` and
    /// `readonly` of a project database only.
    pub bypass_rls: bool,
    /// The rights of `migration`, which owns everything (`database.md`, "The app's own login"): `app` of a project
    /// database only.
    pub as_owner: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TablePrivilege {
    Select,
    Insert,
    Update,
    Delete,
    Truncate,
    References,
    Trigger,
}

impl TablePrivilege {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Truncate => "TRUNCATE",
            Self::References => "REFERENCES",
            Self::Trigger => "TRIGGER",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableGrant {
    pub schema: String,
    pub table: String,
    pub privileges: Vec<TablePrivilege>,
}

/// One project's login into a Workspace DB (DB-14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectAccess {
    pub role: String,
    pub verifier: Secret,
    pub grants: Vec<TableGrant>,
    /// The verifier of the project's preview login, if it has previews
    /// (`database.md`, "Previews have a Workspace DB login of their own").
    pub preview: Option<Secret>,
}

impl ProjectAccess {
    /// `<role>_preview`: derived, never taken from the spec.
    pub fn preview_role(&self) -> String {
        format!("{}{PREVIEW_SUFFIX}", self.role)
    }

    /// What the preview login may do with the project's tables: read them.
    pub fn preview_grants(&self) -> Vec<TableGrant> {
        self.grants
            .iter()
            .filter(|g| g.privileges.contains(&TablePrivilege::Select))
            .map(|g| TableGrant {
                schema: g.schema.clone(),
                table: g.table.clone(),
                privileges: vec![TablePrivilege::Select],
            })
            .collect()
    }
}

/// Appended to a project role for its preview login.
pub const PREVIEW_SUFFIX: &str = "_preview";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupMode {
    Daily,
    Pitr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupStorage {
    /// `http(s)://host[:port]`, no path.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Ends with `/`, e.g. `databases/<id>/`.
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: Secret,
    pub force_path_style: bool,
}

impl BackupStorage {
    /// The storage on this very server (`oxarium-backend storage`): there each database has a key of
    /// its own, named after it.
    pub fn on_this_server(&self) -> bool {
        self.access_key_id.starts_with("db-")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSpec {
    pub mode: BackupMode,
    pub base_backup_interval_h: u32,
    pub retain_full: u32,
    pub storage: BackupStorage,
    /// Base64 of 32 random bytes (WAL-G libsodium key).
    pub encryption_key: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreTarget {
    Latest,
    /// A time; with a transaction id, recovery stops right after that
    /// transaction's commit and the time only chooses the base backup.
    Time(OffsetDateTime, Option<u32>),
    Backup(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InitSpec {
    New,
    /// `verify`: a throwaway copy that checks a backup restores
    /// (fleet-protocol "Restore verification"); it never archives. `dump`
    /// (also a throwaway copy, `verify` true) uploads a `pg_dump` of it
    /// instead of checking it (fleet-protocol "Backup download").
    Restore {
        from_prefix: String,
        target: RestoreTarget,
        verify: bool,
        dump: Option<DumpSpec>,
    },
}

/// Where a backup download's dump goes.
#[derive(Clone, PartialEq, Eq)]
pub struct DumpSpec {
    /// A presigned `PUT`: a credential, never logged.
    pub upload_url: String,
    /// The most the dump may be (the volume's quota).
    pub max_bytes: u64,
}

impl std::fmt::Debug for DumpSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DumpSpec").field("upload_url", &"<redacted>").field("max_bytes", &self.max_bytes).finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeSpec {
    pub id: String,
    pub quota_bytes: u64,
    /// Plan limits (database.md "Plan limits"): below the quota, the use at
    /// which the database turns read-only, as at its quota. A workspace that
    /// moved to a plan with a smaller disk keeps its volume and its data.
    pub write_limit_bytes: Option<u64>,
}

impl VolumeSpec {
    /// The use from which the database is read-only.
    pub fn write_limit(&self) -> u64 {
        self.write_limit_bytes.map_or(self.quota_bytes, |l| l.min(self.quota_bytes))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostgresSpec {
    pub database_id: String,
    pub db_ref: String,
    pub kind: DbKind,
    pub image: ImageRef,
    pub resources: Resources,
    pub volume: VolumeSpec,
    pub sleep_after_s: Option<u32>,
    /// Validated settings, rendered as Postgres configuration values.
    pub settings: BTreeMap<String, String>,
    pub statement_timeout_ms: u32,
    pub roles: Vec<RoleSecret>,
    pub extensions: Vec<Extension>,
    /// Schemas that a project's code wants to find, which `migration` owns: sorted, without repeats. One that is not
    /// named any more stays, with all that is in it.
    pub schemas: Vec<String>,
    /// `Some` for a Workspace DB.
    pub workspace: Option<Vec<ProjectAccess>>,
    pub ingress_from: Vec<Ipv4Net>,
    /// `None`: no archiving and no backups (allowed, e.g. for tests).
    pub backup: Option<BackupSpec>,
    pub init: InitSpec,
    /// The Data API in this database (`docs/data-api.md`); project databases only. `None`:
    /// off, both logins `NOLOGIN`.
    pub data_api: Option<DataApiSpec>,
    /// `Some` for the kind `apps`, sorted by name. An app's database that is not in here is locked
    /// and kept.
    pub apps: Option<Vec<AppDatabase>>,
}

/// `data_api` of a project database's spec (`fleet-protocol.md`, "Data API in a project's
/// database").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataApiSpec {
    /// Exposed schemas, never a system one; sorted, without repeats.
    pub schemas: Vec<String>,
    /// Tables made by SQL in an exposed schema get row level security at once.
    pub auto_rls: bool,
    /// Changes of tables are noted for whoever listens to them ([`super::changes`]).
    pub realtime: bool,
    pub authenticator: Secret,
    pub service: Secret,
}

/// Schemas that are never exposed, whatever the spec says (`docs/data-api.md` section 2). The
/// agent also refuses any schema that the system owns when it converges.
pub const NEVER_EXPOSED: &[&str] =
    &["auth", "auth_private", "billing", "ledger", "extensions", "information_schema", "_platform"];

/// Exposed schemas per database.
pub const MAX_EXPOSED_SCHEMAS: usize = 16;

impl PostgresSpec {
    /// A restore verification copy (iteration 8).
    pub fn verifying(&self) -> bool {
        matches!(self.init, InitSpec::Restore { verify: true, .. })
    }

    /// A backup download's copy: its dump, if it is one.
    pub fn dumping(&self) -> Option<&DumpSpec> {
        match &self.init {
            InitSpec::Restore { dump: Some(dump), .. } => Some(dump),
            _ => None,
        }
    }

    /// The backup settings to archive and back up with: none for a
    /// verification copy, whose `backup` only serves its restore.
    pub fn archives(&self) -> Option<&BackupSpec> {
        if self.verifying() { None } else { self.backup.as_ref() }
    }

    pub fn verifier(&self, role: TenantRole) -> Option<&Secret> {
        self.roles.iter().find(|r| r.role == role).map(|r| &r.verifier)
    }

    /// Every secret value of the spec (for redaction of tool output).
    pub fn secrets(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.roles.iter().map(|r| r.verifier.expose()).collect();
        if let Some(projects) = &self.workspace {
            out.extend(projects.iter().map(|p| p.verifier.expose()));
            out.extend(projects.iter().filter_map(|p| p.preview.as_ref()).map(Secret::expose));
        }
        if let Some(b) = &self.backup {
            out.push(b.storage.secret_access_key.expose());
            out.push(b.encryption_key.expose());
        }
        if let Some(api) = &self.data_api {
            out.push(api.authenticator.expose());
            out.push(api.service.expose());
        }
        out.extend(self.apps.iter().flatten().map(|a| a.verifier.expose()));
        out.retain(|s| !s.is_empty());
        out
    }
}

// ---------------------------------------------------------------------------
// Raw (serde) shapes

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpec {
    database_id: String,
    #[serde(rename = "ref")]
    db_ref: String,
    kind: String,
    image: String,
    resources: RawResources,
    volume: RawVolume,
    #[serde(default)]
    sleep_after_s: Option<u64>,
    #[serde(default)]
    settings: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    statement_timeout_ms: Option<u64>,
    roles: Vec<RawRole>,
    #[serde(default)]
    extensions: Option<Vec<String>>,
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(default)]
    workspace: Option<RawWorkspace>,
    #[serde(default)]
    ingress_from: Option<Vec<String>>,
    #[serde(default)]
    backup: Option<RawBackup>,
    init: RawInit,
    #[serde(default)]
    data_api: Option<RawDataApi>,
    #[serde(default)]
    apps: Option<Vec<RawApp>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApp {
    name: String,
    verifier: String,
    connections: u64,
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default)]
    locked: bool,
    #[serde(default)]
    limit_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDataApi {
    schemas: Vec<String>,
    auto_rls: bool,
    #[serde(default)]
    realtime: bool,
    authenticator_verifier: String,
    service_verifier: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResources {
    cpu_millis: u64,
    memory_bytes: u64,
    #[serde(default)]
    cpu_max_millis: Option<u64>,
    #[serde(default)]
    memory_max_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVolume {
    id: String,
    quota_bytes: u64,
    #[serde(default)]
    write_limit_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRole {
    name: String,
    verifier: String,
    #[serde(default)]
    bypass_rls: bool,
    #[serde(default)]
    as_owner: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWorkspace {
    projects: Vec<RawProject>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProject {
    role: String,
    verifier: String,
    #[serde(default)]
    grants: Vec<RawGrant>,
    #[serde(default)]
    preview_verifier: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    schema: String,
    table: String,
    privileges: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBackup {
    mode: String,
    base_backup_interval_h: u64,
    retain_full: u64,
    storage: RawStorage,
    encryption_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawStorage {
    endpoint: String,
    region: String,
    bucket: String,
    prefix: String,
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    force_path_style: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInit {
    mode: String,
    #[serde(default)]
    from_prefix: Option<String>,
    #[serde(default)]
    target: Option<serde_json::Value>,
    #[serde(default)]
    dump: Option<RawDump>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDump {
    upload_url: String,
    max_bytes: u64,
}

// ---------------------------------------------------------------------------
// Grammar helpers

fn all_bytes(s: &str, f: impl Fn(u8) -> bool) -> bool {
    s.bytes().all(f)
}

/// `^[a-z][a-z0-9]{13}$`
pub fn valid_ref(s: &str) -> bool {
    s.len() == 14
        && s.as_bytes()[0].is_ascii_lowercase()
        && all_bytes(s, |b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// `^project_[a-z0-9]{1,54}$`
pub fn valid_project_role(s: &str) -> bool {
    s.strip_prefix("project_")
        .is_some_and(|r| (1..=54).contains(&r.len()) && all_bytes(r, |b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// `^a_[a-z0-9]{8}$`: an app's role and its database.
pub fn valid_app_name(s: &str) -> bool {
    s.strip_prefix("a_").is_some_and(|r| r.len() == 8 && all_bytes(r, |b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// SQL identifier a tenant may have created: `^[A-Za-z_][A-Za-z0-9_$]{0,62}$`.
fn valid_identifier(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && all_bytes(s, |c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$')
}

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

/// `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, base64 parts.
pub fn valid_verifier(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("SCRAM-SHA-256$") else { return false };
    let Some((head, keys)) = rest.split_once('$') else { return false };
    let Some((iterations, salt)) = head.split_once(':') else { return false };
    let Some((stored, server)) = keys.split_once(':') else { return false };
    let iterations_ok = (1..=7).contains(&iterations.len())
        && all_bytes(iterations, |b| b.is_ascii_digit())
        && iterations.parse::<u32>().is_ok_and(|i| (1000..=1_000_000).contains(&i));
    let part = |p: &str| (4..=256).contains(&p.len()) && all_bytes(p, is_b64);
    s.len() <= 512 && iterations_ok && part(salt) && part(stored) && part(server)
}

/// `http(s)://host[:port]` with a DNS name or IPv4 host; no path, no user.
fn valid_endpoint(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) else { return false };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let port_ok = port.is_none_or(|p| (1..=5).contains(&p.len()) && p.parse::<u16>().is_ok_and(|p| p > 0));
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && all_bytes(l, |b| b.is_ascii_alphanumeric() || b == b'-')
        });
    s.len() <= 300 && port_ok && host_ok
}

/// S3 bucket names: `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`.
fn valid_bucket(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && all_bytes(s, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

/// Object key prefix: `[A-Za-z0-9_.-]` segments separated by `/`, ending
/// with `/`, no empty, `.` or `..` segments.
pub fn valid_prefix(s: &str) -> bool {
    let Some(body) = s.strip_suffix('/') else { return false };
    (2..=512).contains(&s.len())
        && body.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && all_bytes(seg, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        })
}

fn valid_region(s: &str) -> bool {
    (1..=64).contains(&s.len()) && all_bytes(s, |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_access_key_id(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && all_bytes(s, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'/' | b'=' | b'.' | b'-'))
}

fn valid_secret_text(s: &str) -> bool {
    (1..=256).contains(&s.len()) && all_bytes(s, |b| b.is_ascii_graphic())
}

/// WAL-G backup names: `base_<24 hex>` with an optional delta suffix.
pub fn valid_backup_name(s: &str) -> bool {
    let hex24 = |p: &str| p.len() == 24 && all_bytes(p, |b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    let Some(rest) = s.strip_prefix("base_") else { return false };
    match rest.split_once("_D_") {
        Some((a, b)) => hex24(a) && hex24(b),
        None => hex24(rest),
    }
}

// ---------------------------------------------------------------------------
// Settings (allow-list; anything else could change how the agent manages
// the server, e.g. `archive_command` or `listen_addresses`)

#[derive(Clone, Copy)]
enum SettingKind {
    /// Size with an optional unit (`kB`, `MB`, `GB`, `TB`).
    Memory,
    Integer {
        min: i64,
        max: i64,
    },
    Real {
        min: f64,
        max: f64,
    },
    /// Duration with an optional unit (`ms`, `s`, `min`, `h`, `d`); `-1`
    /// allowed where Postgres uses it to disable.
    Duration {
        allow_disable: bool,
    },
    Bool,
}

const SETTINGS: &[(&str, SettingKind)] = &[
    ("shared_buffers", SettingKind::Memory),
    ("work_mem", SettingKind::Memory),
    ("maintenance_work_mem", SettingKind::Memory),
    ("effective_cache_size", SettingKind::Memory),
    ("temp_buffers", SettingKind::Memory),
    ("wal_buffers", SettingKind::Memory),
    ("max_wal_size", SettingKind::Memory),
    ("min_wal_size", SettingKind::Memory),
    ("max_connections", SettingKind::Integer { min: 2, max: 10_000 }),
    ("max_worker_processes", SettingKind::Integer { min: 0, max: 256 }),
    ("max_parallel_workers", SettingKind::Integer { min: 0, max: 256 }),
    ("max_parallel_workers_per_gather", SettingKind::Integer { min: 0, max: 64 }),
    ("max_parallel_maintenance_workers", SettingKind::Integer { min: 0, max: 64 }),
    ("default_statistics_target", SettingKind::Integer { min: 1, max: 10_000 }),
    ("effective_io_concurrency", SettingKind::Integer { min: 0, max: 1000 }),
    ("max_locks_per_transaction", SettingKind::Integer { min: 10, max: 10_000 }),
    // Reloadable in Postgres 18 up to `autovacuum_worker_slots` (16).
    ("autovacuum_max_workers", SettingKind::Integer { min: 1, max: 16 }),
    ("random_page_cost", SettingKind::Real { min: 0.0, max: 1000.0 }),
    ("seq_page_cost", SettingKind::Real { min: 0.0, max: 1000.0 }),
    ("checkpoint_completion_target", SettingKind::Real { min: 0.0, max: 1.0 }),
    ("checkpoint_timeout", SettingKind::Duration { allow_disable: false }),
    ("autovacuum_naptime", SettingKind::Duration { allow_disable: false }),
    ("idle_in_transaction_session_timeout", SettingKind::Duration { allow_disable: false }),
    ("log_min_duration_statement", SettingKind::Duration { allow_disable: true }),
    ("jit", SettingKind::Bool),
];

/// The least `min_wal_size` and `max_wal_size`, in MB: Postgres does not start
/// when either is under twice the WAL segment, and the largest segment a
/// cluster is made with is 16 MiB ([`super::files::new_wal_segment_mib`]).
pub const WAL_SIZE_MIN_MB: u64 = 32;

/// A size setting in MB, for the settings Postgres counts in MB (a number
/// without a unit is MB); `None` when it does not parse.
fn size_mb(text: &str) -> Option<u64> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let n: u64 = text[..digits].parse().ok()?;
    match &text[digits..] {
        "" | "MB" => Some(n),
        "kB" => Some(n / 1024),
        "GB" => n.checked_mul(1024),
        "TB" => n.checked_mul(1024 * 1024),
        _ => None,
    }
}

fn number_with_unit(s: &str, units: &[&str]) -> bool {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    (1..=10).contains(&digits) && (s.len() == digits || units.contains(&&s[digits..]))
}

fn setting_value(name: &str, kind: SettingKind, value: &serde_json::Value) -> Result<String, ValidationError> {
    let bad = || invalid(format!("settings.{name} has an invalid value"));
    let text = match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => if *b { "on" } else { "off" }.to_owned(),
        _ => return Err(bad()),
    };
    let ok = match kind {
        SettingKind::Memory => number_with_unit(&text, &["kB", "MB", "GB", "TB"]),
        SettingKind::Integer { min, max } => {
            text.len() <= 12 && text.parse::<i64>().is_ok_and(|v| (min..=max).contains(&v))
        }
        SettingKind::Real { min, max } => {
            text.len() <= 16
                && all_bytes(&text, |b| b.is_ascii_digit() || b == b'.')
                && text.parse::<f64>().is_ok_and(|v| v.is_finite() && v >= min && v <= max)
        }
        SettingKind::Duration { allow_disable } => {
            (allow_disable && text == "-1") || number_with_unit(&text, &["ms", "s", "min", "h", "d"])
        }
        SettingKind::Bool => matches!(text.as_str(), "on" | "off" | "true" | "false"),
    };
    if ok { Ok(text) } else { Err(bad()) }
}

fn parse_settings(raw: BTreeMap<String, serde_json::Value>) -> Result<BTreeMap<String, String>, ValidationError> {
    if raw.len() > MAX_SETTINGS {
        return Err(invalid(format!("settings has more than {MAX_SETTINGS} entries")));
    }
    let mut out = BTreeMap::new();
    for (name, value) in raw {
        let Some((canonical, kind)) = SETTINGS.iter().find(|(n, _)| *n == name) else {
            return Err(invalid(format!(
                "settings.{} is not a supported setting",
                name.chars().take(64).collect::<String>()
            )));
        };
        let text = setting_value(canonical, *kind, &value)?;
        if matches!(*canonical, "min_wal_size" | "max_wal_size") && size_mb(&text).is_none_or(|mb| mb < WAL_SIZE_MIN_MB)
        {
            return Err(invalid(format!("settings.{canonical} is at least {WAL_SIZE_MIN_MB}MB")));
        }
        out.insert((*canonical).to_owned(), text);
    }
    Ok(out)
}

fn parse_target(value: Option<serde_json::Value>) -> Result<RestoreTarget, ValidationError> {
    match value {
        None => Err(invalid("init.target is required for a restore")),
        Some(serde_json::Value::String(s)) if s == "latest" => Ok(RestoreTarget::Latest),
        Some(serde_json::Value::Object(map))
            if map.len() == 2 && map.contains_key("time") && map.contains_key("xid") =>
        {
            let time =
                map.get("time").and_then(|v| v.as_str()).ok_or_else(|| invalid("init.target.time must be a string"))?;
            let time = OffsetDateTime::parse(time, &time::format_description::well_known::Rfc3339)
                .map_err(|_| invalid("init.target.time must be an RFC 3339 time"))?;
            let xid = map
                .get("xid")
                .and_then(|v| v.as_str())
                .and_then(|x| x.parse::<u32>().ok())
                .filter(|x| *x >= 3)
                .ok_or_else(|| invalid("init.target.xid must be a transaction id (decimal)"))?;
            Ok(RestoreTarget::Time(time, Some(xid)))
        }
        Some(serde_json::Value::Object(map)) if map.len() == 1 => {
            if let Some(t) = map.get("time").and_then(|v| v.as_str()) {
                let time = OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
                    .map_err(|_| invalid("init.target.time must be an RFC 3339 time"))?;
                return Ok(RestoreTarget::Time(time, None));
            }
            if let Some(b) = map.get("backup").and_then(|v| v.as_str()) {
                if !valid_backup_name(b) {
                    return Err(invalid("init.target.backup is not a backup name"));
                }
                return Ok(RestoreTarget::Backup(b.to_owned()));
            }
            Err(invalid("init.target must be \"latest\", {\"time\": …} or {\"backup\": …}"))
        }
        Some(_) => Err(invalid("init.target must be \"latest\", {\"time\": …} or {\"backup\": …}")),
    }
}

/// `at`: what the messages call it. They never include secret values.
pub(crate) fn parse_storage(at: &str, s: RawStorage) -> Result<BackupStorage, ValidationError> {
    let wrong = |what: &str| Err(invalid(format!("{at}.{what}")));
    if !valid_endpoint(&s.endpoint) {
        return wrong("endpoint must be http(s)://host[:port]");
    }
    if !valid_region(&s.region) {
        return wrong("region is invalid");
    }
    if !valid_bucket(&s.bucket) {
        return wrong("bucket is not a valid bucket name");
    }
    if !valid_prefix(&s.prefix) {
        return wrong("prefix must be path segments ending with '/'");
    }
    if !valid_access_key_id(&s.access_key_id) {
        return wrong("access_key_id is invalid");
    }
    if !valid_secret_text(&s.secret_access_key) {
        return wrong("secret_access_key is invalid");
    }
    Ok(BackupStorage {
        endpoint: s.endpoint.trim_end_matches('/').to_owned(),
        region: s.region,
        bucket: s.bucket,
        prefix: s.prefix,
        access_key_id: s.access_key_id,
        secret_access_key: Secret::new(s.secret_access_key),
        force_path_style: s.force_path_style,
    })
}

/// Base64 of 32 bytes.
pub(crate) fn valid_encryption_key(s: &str) -> bool {
    s.len() <= 64 && data_encoding::BASE64.decode(s.as_bytes()).is_ok_and(|key| key.len() == 32)
}

fn parse_backup(raw: RawBackup) -> Result<BackupSpec, ValidationError> {
    let mode = match raw.mode.as_str() {
        "daily" => BackupMode::Daily,
        "pitr" => BackupMode::Pitr,
        _ => return Err(invalid("backup.mode must be daily or pitr")),
    };
    let base_backup_interval_h = u32::try_from(raw.base_backup_interval_h)
        .ok()
        .filter(|h| (1..=168).contains(h))
        .ok_or_else(|| invalid("backup.base_backup_interval_h must be between 1 and 168"))?;
    let retain_full = u32::try_from(raw.retain_full)
        .ok()
        .filter(|r| (1..=100).contains(r))
        .ok_or_else(|| invalid("backup.retain_full must be between 1 and 100"))?;
    let storage = parse_storage("backup.storage", raw.storage)?;
    if !valid_encryption_key(&raw.encryption_key) {
        return Err(invalid("backup.encryption_key must be base64 of 32 bytes"));
    }
    let encryption_key = Secret::new(raw.encryption_key);
    Ok(BackupSpec { mode, base_backup_interval_h, retain_full, storage, encryption_key })
}

fn parse_workspace(raw: RawWorkspace) -> Result<Vec<ProjectAccess>, ValidationError> {
    if raw.projects.len() > MAX_PROJECTS {
        return Err(invalid(format!("workspace.projects has more than {MAX_PROJECTS} entries")));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.projects.len());
    for (i, p) in raw.projects.into_iter().enumerate() {
        if !valid_project_role(&p.role) {
            return Err(invalid(format!("workspace.projects[{i}].role must match ^project_[a-z0-9]{{1,54}}$")));
        }
        if !seen.insert(p.role.clone()) {
            return Err(invalid(format!("workspace.projects[{i}].role is listed twice")));
        }
        if !valid_verifier(&p.verifier) {
            return Err(invalid(format!("workspace.projects[{i}].verifier is not a SCRAM-SHA-256 verifier")));
        }
        if let Some(v) = &p.preview_verifier {
            if !valid_verifier(v) {
                return Err(invalid(format!(
                    "workspace.projects[{i}].preview_verifier is not a SCRAM-SHA-256 verifier"
                )));
            }
            // Postgres names have at most 63 bytes.
            if p.role.len() + PREVIEW_SUFFIX.len() > 63 {
                return Err(invalid(format!("workspace.projects[{i}].role is too long to have a preview login")));
            }
        }
        if p.grants.len() > MAX_GRANTS {
            return Err(invalid(format!("workspace.projects[{i}].grants has more than {MAX_GRANTS} entries")));
        }
        let mut grants = Vec::with_capacity(p.grants.len());
        for (j, g) in p.grants.into_iter().enumerate() {
            let at = format!("workspace.projects[{i}].grants[{j}]");
            if !valid_identifier(&g.schema) || !valid_identifier(&g.table) {
                return Err(invalid(format!("{at}: schema and table must be plain identifiers")));
            }
            let lower = g.schema.to_ascii_lowercase();
            if lower.starts_with("pg_") || matches!(lower.as_str(), "information_schema" | "_platform" | "extensions") {
                return Err(invalid(format!("{at}: grants on schema {} are not allowed", g.schema)));
            }
            if g.privileges.is_empty() || g.privileges.len() > 7 {
                return Err(invalid(format!("{at}: privileges must list 1–7 privileges")));
            }
            let mut privileges = Vec::new();
            for p in &g.privileges {
                let privilege = match p.as_str() {
                    "select" => TablePrivilege::Select,
                    "insert" => TablePrivilege::Insert,
                    "update" => TablePrivilege::Update,
                    "delete" => TablePrivilege::Delete,
                    "truncate" => TablePrivilege::Truncate,
                    "references" => TablePrivilege::References,
                    "trigger" => TablePrivilege::Trigger,
                    _ => return Err(invalid(format!("{at}: unknown privilege"))),
                };
                if !privileges.contains(&privilege) {
                    privileges.push(privilege);
                }
            }
            privileges.sort();
            grants.push(TableGrant { schema: g.schema, table: g.table, privileges });
        }
        out.push(ProjectAccess {
            role: p.role,
            verifier: Secret::new(p.verifier),
            grants,
            preview: p.preview_verifier.map(Secret::new),
        });
    }
    Ok(out)
}

/// Sorted, without repeats. Those of the platform and of Postgres have other owners.
fn parse_schemas(mut names: Vec<String>, kind: DbKind) -> Result<Vec<String>, ValidationError> {
    const MOST: usize = 16;
    const OURS: [&str; 7] =
        ["auth", "auth_private", "extensions", "information_schema", "public", "realtime", "storage"];
    if names.len() > MOST || (kind != DbKind::Project && !names.is_empty()) {
        return Err(invalid(format!("schemas has at most {MOST} names, of a project database")));
    }
    for (i, name) in names.iter().enumerate() {
        let plain = name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        let begins = name.starts_with(|c: char| c.is_ascii_lowercase()) && !name.starts_with("pg_");
        if !plain || !begins || name.len() > 63 || OURS.contains(&name.as_str()) {
            return Err(invalid(format!("schemas[{i}] is not the name of a schema that a project can have")));
        }
    }
    names.sort_unstable();
    names.dedup();
    Ok(names)
}

/// Sorted, without repeats.
fn parse_extensions(names: Vec<String>) -> Result<Vec<Extension>, ValidationError> {
    let mut extensions = Vec::new();
    for name in names {
        let ext = Extension::parse(&name).ok_or_else(|| {
            invalid(format!("extension {:?} is not allowed", name.chars().take(64).collect::<String>()))
        })?;
        if !extensions.contains(&ext) {
            extensions.push(ext);
        }
    }
    extensions.sort();
    Ok(extensions)
}

fn parse_apps(raw: Vec<RawApp>) -> Result<Vec<AppDatabase>, ValidationError> {
    if raw.len() > MAX_APPS {
        return Err(invalid(format!("apps has more than {MAX_APPS} entries")));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for (i, a) in raw.into_iter().enumerate() {
        if !valid_app_name(&a.name) {
            return Err(invalid(format!("apps[{i}].name must match ^a_[a-z0-9]{{8}}$")));
        }
        if !seen.insert(a.name.clone()) {
            return Err(invalid(format!("apps[{i}].name is listed twice")));
        }
        if !valid_verifier(&a.verifier) {
            return Err(invalid(format!("apps[{i}].verifier is not a SCRAM-SHA-256 verifier")));
        }
        let connections = u32::try_from(a.connections)
            .ok()
            .filter(|c| (1..=MAX_APP_CONNECTIONS).contains(c))
            .ok_or_else(|| invalid(format!("apps[{i}].connections must be between 1 and {MAX_APP_CONNECTIONS}")))?;
        let extensions = parse_extensions(a.extensions).map_err(|e| invalid(format!("apps[{i}]: {e}")))?;
        // It counts for the whole server: one app would read how much the others ask.
        if extensions.contains(&Extension::PgStatStatements) {
            return Err(invalid(format!("apps[{i}]: pg_stat_statements is not for one app of several")));
        }
        if a.limit_bytes.is_some_and(|l| !(MIN_QUOTA_BYTES..=MAX_QUOTA_BYTES).contains(&l)) {
            return Err(invalid(format!("apps[{i}].limit_bytes must be between 64 MiB and 64 TiB")));
        }
        out.push(AppDatabase {
            name: a.name,
            verifier: Secret::new(a.verifier),
            connections,
            extensions,
            locked: a.locked,
            limit_bytes: a.limit_bytes,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// A schema name the Data API may expose: a plain lower-case name (as PostgREST takes it from
/// `Accept-Profile`) that is not a system schema.
pub fn exposable_schema(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && all_bytes(name, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with("pg_")
        && !NEVER_EXPOSED.contains(&name)
}

fn parse_data_api(raw: RawDataApi) -> Result<DataApiSpec, ValidationError> {
    if raw.schemas.is_empty() || raw.schemas.len() > MAX_EXPOSED_SCHEMAS {
        return Err(invalid(format!("data_api.schemas must list 1–{MAX_EXPOSED_SCHEMAS} schemas")));
    }
    let mut schemas = Vec::with_capacity(raw.schemas.len());
    for (i, name) in raw.schemas.into_iter().enumerate() {
        if !exposable_schema(&name) {
            return Err(invalid(format!("data_api.schemas[{i}] is not a schema the Data API may expose")));
        }
        if !schemas.contains(&name) {
            schemas.push(name);
        }
    }
    schemas.sort();
    for (field, v) in
        [("authenticator_verifier", &raw.authenticator_verifier), ("service_verifier", &raw.service_verifier)]
    {
        if !valid_verifier(v) {
            return Err(invalid(format!("data_api.{field} is not a SCRAM-SHA-256 verifier")));
        }
    }
    if raw.authenticator_verifier == raw.service_verifier {
        return Err(invalid("data_api: the two logins must have different passwords"));
    }
    Ok(DataApiSpec {
        schemas,
        auto_rls: raw.auto_rls,
        realtime: raw.realtime,
        authenticator: Secret::new(raw.authenticator_verifier),
        service: Secret::new(raw.service_verifier),
    })
}

pub fn parse_postgres_spec(value: &serde_json::Value) -> Result<PostgresSpec, ValidationError> {
    let raw: RawSpec = serde_json::from_value(value.clone()).map_err(|e| {
        // serde's messages quote unknown field names but never values.
        invalid(format!("spec: {e}"))
    })?;
    let database_id = parse_uuid(&raw.database_id).map_err(|e| invalid(format!("database_id: {e}")))?;
    if !valid_ref(&raw.db_ref) {
        return Err(invalid("ref must match ^[a-z][a-z0-9]{13}$"));
    }
    let kind = match raw.kind.as_str() {
        "project" => DbKind::Project,
        "workspace" => DbKind::Workspace,
        "apps" => DbKind::Apps,
        _ => return Err(invalid("kind must be project, workspace or apps")),
    };
    let image: ImageRef = raw.image.parse()?;
    let cpu_millis = u32::try_from(raw.resources.cpu_millis)
        .ok()
        .filter(|c| (MIN_CPU_MILLIS..=MAX_CPU_MILLIS).contains(c))
        .ok_or_else(|| {
            invalid(format!("resources.cpu_millis must be between {MIN_CPU_MILLIS} and {MAX_CPU_MILLIS}"))
        })?;
    let cpu_max_millis = cpu_max_millis(raw.resources.cpu_max_millis).map_err(invalid)?;
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&raw.resources.memory_bytes) {
        return Err(invalid("resources.memory_bytes must be between 64 MiB and 1 TiB"));
    }
    // The limit is at least the guarantee.
    if raw.resources.memory_max_bytes.is_some_and(|m| !(raw.resources.memory_bytes..=MAX_MEMORY_BYTES).contains(&m)) {
        return Err(invalid("resources.memory_max_bytes must be between resources.memory_bytes and 1 TiB"));
    }
    let volume_id = parse_uuid(&raw.volume.id).map_err(|e| invalid(format!("volume.id: {e}")))?;
    if !(MIN_QUOTA_BYTES..=MAX_QUOTA_BYTES).contains(&raw.volume.quota_bytes) {
        return Err(invalid("volume.quota_bytes must be between 64 MiB and 64 TiB"));
    }
    if raw.volume.write_limit_bytes.is_some_and(|l| !(MIN_QUOTA_BYTES..=raw.volume.quota_bytes).contains(&l)) {
        return Err(invalid("volume.write_limit_bytes must be between 64 MiB and volume.quota_bytes"));
    }
    let sleep_after_s = match raw.sleep_after_s {
        None => None,
        Some(s) => Some(
            u32::try_from(s)
                .ok()
                .filter(|s| (10..=604_800).contains(s))
                .ok_or_else(|| invalid("sleep_after_s must be null or between 10 and 604800"))?,
        ),
    };
    let settings = parse_settings(raw.settings.unwrap_or_default())?;
    let statement_timeout_ms = match raw.statement_timeout_ms {
        None => 30_000,
        Some(ms) => u32::try_from(ms)
            .ok()
            .filter(|ms| (1..=86_400_000).contains(ms))
            .ok_or_else(|| invalid("statement_timeout_ms must be between 1 and 86400000"))?,
    };

    let mut roles = Vec::with_capacity(3);
    for (i, r) in raw.roles.into_iter().enumerate() {
        let role = match r.name.as_str() {
            "app" => TenantRole::App,
            "migration" => TenantRole::Migration,
            "readonly" => TenantRole::Readonly,
            _ => return Err(invalid(format!("roles[{i}].name must be app, migration or readonly"))),
        };
        if roles.iter().any(|x: &RoleSecret| x.role == role) {
            return Err(invalid(format!("roles[{i}]: {} is listed twice", role.as_str())));
        }
        if !valid_verifier(&r.verifier) {
            return Err(invalid(format!("roles[{i}].verifier is not a SCRAM-SHA-256 verifier")));
        }
        if r.bypass_rls && (role == TenantRole::Migration || kind != DbKind::Project) {
            return Err(invalid(format!("roles[{i}].bypass_rls is only for app and readonly of a project database")));
        }
        if r.as_owner && (role != TenantRole::App || kind != DbKind::Project) {
            return Err(invalid(format!("roles[{i}].as_owner is only for app of a project database")));
        }
        roles.push(RoleSecret {
            role,
            verifier: Secret::new(r.verifier),
            bypass_rls: r.bypass_rls,
            as_owner: r.as_owner,
        });
    }
    if roles.len() != 3 {
        return Err(invalid("roles must list app, migration and readonly"));
    }
    roles.sort_by_key(|r| r.role);

    let extensions = parse_extensions(raw.extensions.unwrap_or_default())?;
    let schemas = parse_schemas(raw.schemas, kind)?;

    let workspace = match (kind, raw.workspace) {
        (DbKind::Workspace, Some(w)) => Some(parse_workspace(w)?),
        (DbKind::Workspace, None) => Some(Vec::new()),
        (DbKind::Project | DbKind::Apps, None) => None,
        (DbKind::Project | DbKind::Apps, Some(_)) => {
            return Err(invalid("workspace must be null for a project or apps database"));
        }
    };
    let apps = match (kind, raw.apps) {
        (DbKind::Apps, Some(apps)) => Some(parse_apps(apps)?),
        // Not the same as an empty list, which locks every app out.
        (DbKind::Apps, None) => return Err(invalid("apps is required for the kind apps")),
        (DbKind::Project | DbKind::Workspace, None) => None,
        (DbKind::Project | DbKind::Workspace, Some(_)) => return Err(invalid("apps is only for the kind apps")),
    };

    let raw_ingress = raw.ingress_from.unwrap_or_default();
    if raw_ingress.len() > MAX_INGRESS {
        return Err(invalid(format!("ingress_from has more than {MAX_INGRESS} entries")));
    }
    let mut ingress_from = Vec::with_capacity(raw_ingress.len());
    for (i, c) in raw_ingress.iter().enumerate() {
        let net: Ipv4Net = c.parse().map_err(|e| invalid(format!("ingress_from[{i}]: {e}")))?;
        if !crate::validate::is_private_range(&net) {
            return Err(invalid(format!("ingress_from[{i}] {net} is not a private range")));
        }
        if !ingress_from.contains(&net) {
            ingress_from.push(net);
        }
    }

    let data_api = match (kind, raw.data_api) {
        (_, None) => None,
        (DbKind::Project, Some(api)) => Some(parse_data_api(api)?),
        (DbKind::Workspace | DbKind::Apps, Some(_)) => {
            return Err(invalid("data_api is only for a project database"));
        }
    };

    let backup = raw.backup.map(parse_backup).transpose()?;
    let init = match raw.init.mode.as_str() {
        "new" if raw.init.from_prefix.is_none() && raw.init.target.is_none() => InitSpec::New,
        "new" => return Err(invalid("init: from_prefix and target are only for mode restore")),
        mode @ ("restore" | "verify" | "dump") => {
            let from_prefix = raw.init.from_prefix.ok_or_else(|| invalid("init.from_prefix is required"))?;
            if !valid_prefix(&from_prefix) {
                return Err(invalid("init.from_prefix must be path segments ending with '/'"));
            }
            // A restored database keeps its `init` for life, its backups may end; a copy is a
            // restore that is still to come.
            if backup.is_none() && mode != "restore" {
                return Err(invalid(format!("init.mode {mode} needs the backup storage settings")));
            }
            let dump = match (mode, raw.init.dump) {
                // It is made of `main`, where an app has nothing.
                ("dump", Some(_)) if kind == DbKind::Apps => {
                    return Err(invalid("init.mode dump is not for the kind apps"));
                }
                ("dump", Some(d)) => {
                    let url = d.upload_url.trim();
                    if !(url.starts_with("https://") || url.starts_with("http://")) || url.len() > 4096 {
                        return Err(invalid("init.dump.upload_url must be an http(s) URL"));
                    }
                    if d.max_bytes == 0 {
                        return Err(invalid("init.dump.max_bytes must be positive"));
                    }
                    Some(DumpSpec { upload_url: url.to_owned(), max_bytes: d.max_bytes })
                }
                ("dump", None) => return Err(invalid("init.mode dump needs init.dump")),
                (_, Some(_)) => return Err(invalid("init.dump is only for mode dump")),
                (_, None) => None,
            };
            let target = parse_target(raw.init.target)?;
            if dump.is_some() && !matches!(target, RestoreTarget::Backup(_) | RestoreTarget::Latest) {
                return Err(invalid("init.mode dump restores a backup, not a point in time"));
            }
            InitSpec::Restore { from_prefix, target, verify: mode != "restore", dump }
        }
        _ => return Err(invalid("init.mode must be new, restore, verify or dump")),
    };

    Ok(PostgresSpec {
        database_id,
        db_ref: raw.db_ref,
        kind,
        image,
        resources: Resources {
            cpu_millis,
            memory_bytes: raw.resources.memory_bytes,
            cpu_max_millis,
            memory_max_bytes: raw.resources.memory_max_bytes,
        },
        volume: VolumeSpec {
            id: volume_id,
            quota_bytes: raw.volume.quota_bytes,
            write_limit_bytes: raw.volume.write_limit_bytes,
        },
        sleep_after_s,
        settings,
        statement_timeout_ms,
        roles,
        extensions,
        schemas,
        workspace,
        ingress_from,
        backup,
        init,
        data_api,
        apps,
    })
}

#[cfg(test)]
pub mod tests {
    use serde_json::json;

    use super::*;

    pub const VERIFIER: &str = "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$c3RvcmVka2V5c3RvcmVka2V5c3RvcmVka2V5MTIzNA==:c2VydmVya2V5c2VydmVya2V5c2VydmVya2V5MTIzNA==";
    pub const S3_SECRET: &str = "s3-secret-DO-NOT-LEAK-1234567890";
    pub const ENC_KEY: &str = "S0VZLUtFWS1LRVktS0VZLUtFWS1LRVktS0VZLUtFWTE=";

    pub fn sample() -> serde_json::Value {
        json!({
            "database_id": "0193aaaa-bbbb-7ccc-8ddd-000000000001",
            "ref": "k3x9p2m7q4r8tz",
            "kind": "project",
            "image": "oxarium-registry:5000/oxarium-postgres:18.7-1",
            "resources": { "cpu_millis": 500, "memory_bytes": 268435456 },
            "volume": { "id": "0193aaaa-bbbb-7ccc-8ddd-0000000000f1", "quota_bytes": 1073741824,
                        "write_limit_bytes": null },
            "sleep_after_s": 600,
            "settings": { "shared_buffers": "32MB", "max_connections": 20, "work_mem": "2MB" },
            "statement_timeout_ms": 30000,
            "roles": [ { "name": "app", "verifier": VERIFIER }, { "name": "migration", "verifier": VERIFIER },
                       { "name": "readonly", "verifier": VERIFIER } ],
            "extensions": ["pg_stat_statements", "vector"],
            "workspace": null,
            "ingress_from": ["10.90.0.3/32"],
            "backup": {
                "mode": "pitr", "base_backup_interval_h": 24, "retain_full": 7,
                "storage": { "endpoint": "http://oxarium-s3:8333", "region": "us-east-1", "bucket": "oxarium-backups",
                             "prefix": "databases/0193aaaa-bbbb-7ccc-8ddd-000000000001/", "access_key_id": "dev-key",
                             "secret_access_key": S3_SECRET, "force_path_style": true },
                "encryption_key": ENC_KEY
            },
            "init": { "mode": "new" }
        })
    }

    fn with(mut v: serde_json::Value, pointer: &str, value: serde_json::Value) -> serde_json::Value {
        if let Some(slot) = v.pointer_mut(pointer) {
            *slot = value;
        }
        v
    }

    #[test]
    fn contract_example_parses() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.db_ref, "k3x9p2m7q4r8tz");
        assert_eq!(spec.roles.len(), 3);
        assert_eq!(spec.extensions, vec![Extension::Vector, Extension::PgStatStatements]);
        assert_eq!(spec.settings.get("max_connections").map(String::as_str), Some("20"));
        assert_eq!(spec.sleep_after_s, Some(600));
        assert_eq!(spec.init, InitSpec::New);
        assert_eq!(spec.secrets().len(), 5);
    }

    /// An instance of the kind `apps` with `apps`.
    pub fn apps_sample(apps: serde_json::Value) -> serde_json::Value {
        let mut v = with(sample(), "/kind", json!("apps"));
        v["apps"] = apps;
        v
    }

    #[test]
    fn the_apps_of_a_workspace_share_one_instance() {
        let app = |name: &str| json!({ "name": name, "verifier": VERIFIER, "connections": 30 });
        let mut second = app("a_00000001");
        second["extensions"] = json!(["vector", "citext", "vector"]);
        second["locked"] = json!(true);
        second["limit_bytes"] = json!(67_108_864);
        let spec = parse_postgres_spec(&apps_sample(json!([app("a_7hq2m4xk"), second.clone()])))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.kind, DbKind::Apps);
        let Some(apps) = spec.apps.as_deref() else { panic!("no apps") };
        assert_eq!(apps.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["a_00000001", "a_7hq2m4xk"], "sorted");
        assert_eq!((apps[0].connections, apps[0].locked, apps[0].limit_bytes), (30, true, Some(67_108_864)));
        assert_eq!(apps[0].extensions, [Extension::Vector, Extension::Citext]);
        let left_out = (apps[1].locked, apps[1].extensions.len(), apps[1].limit_bytes);
        assert_eq!(left_out, (false, 0, None), "all three may be left out");
        assert_eq!(spec.secrets().iter().filter(|s| **s == VERIFIER).count(), 5, "three roles and two apps");
        assert!(!format!("{spec:?}").contains(VERIFIER));

        // Nothing is locked because a field was left out.
        assert!(parse_postgres_spec(&with(sample(), "/kind", json!("apps"))).is_err());
        assert_eq!(parse_postgres_spec(&apps_sample(json!([]))).map(|s| s.apps), Ok(Some(Vec::new())));

        let changed = |field: &str, value: serde_json::Value| {
            let mut a = app("a_7hq2m4xk");
            a[field] = value;
            json!([a])
        };
        let many: Vec<_> = (0..257).map(|i| app(&format!("a_{i:08}"))).collect();
        for bad in [
            json!([app("a_7hq2m4xk"), app("a_7hq2m4xk")]),
            json!([app("app")]),
            json!([app("a_7HQ2m4xk")]),
            json!([app("a_7hq2m4x")]),
            json!([app("a_7hq2m4xk1")]),
            json!([app("a_7hq2m4x\"")]),
            json!(many),
            changed("verifier", json!("md5abcdef")),
            changed("connections", json!(0)),
            changed("connections", json!(1001)),
            changed("connections", json!(-1)),
            changed("limit_bytes", json!(1_048_576)),
            changed("limit_bytes", json!(-1)),
            changed("extensions", json!(["postgres_fdw"])),
            changed("extensions", json!(["pg_stat_statements"])),
            changed("database", json!("main")),
        ] {
            let Err(err) = parse_postgres_spec(&apps_sample(bad.clone())) else { panic!("{bad} was taken") };
            assert!(!err.0.contains("SCRAM-SHA-256$"), "{err}");
        }
    }

    #[test]
    fn what_other_databases_have_is_not_for_the_apps_one() {
        let apps = || apps_sample(json!([]));
        let mut in_a_project = sample();
        in_a_project["apps"] = json!([]);
        let mut api = apps();
        api["data_api"] = json!({ "schemas": ["public"], "auto_rls": true, "authenticator_verifier": VERIFIER,
                                  "service_verifier": VERIFIER.replace("c2Fsd", "dGxhc") });
        let mut bypass = apps();
        bypass["roles"][0]["bypass_rls"] = json!(true);
        let init = |mode: &str| json!({ "mode": mode, "from_prefix": "databases/x/", "target": "latest" });
        let mut dump = init("dump");
        dump["dump"] = json!({ "upload_url": "https://bucket.example/x", "max_bytes": 1024 });
        for (bad, why) in [
            (in_a_project, "apps in a project's database"),
            (api, "the Data API"),
            (bypass, "BYPASSRLS"),
            (with(apps(), "/workspace", json!({ "projects": [] })), "projects"),
            (with(apps(), "/init", dump), "a dump of main, which is empty"),
        ] {
            assert!(parse_postgres_spec(&bad).is_err(), "{why}");
        }
        for mode in ["restore", "verify"] {
            assert!(parse_postgres_spec(&with(apps(), "/init", init(mode))).is_ok(), "{mode}");
        }
    }

    #[test]
    fn the_memory_limit_is_at_least_the_guarantee() {
        let limit = |max: Option<serde_json::Value>| {
            let mut v = sample();
            if let Some(max) = max {
                v["resources"]["memory_max_bytes"] = max;
            }
            parse_postgres_spec(&v).map(|s| (s.resources.memory_max_bytes, s.resources.memory_limit()))
        };
        assert_eq!(limit(None).ok(), Some((None, 268_435_456)), "absent: the limit is memory_bytes");
        assert_eq!(limit(Some(json!(2_147_483_648u64))).ok(), Some((Some(2_147_483_648), 2_147_483_648)));
        assert_eq!(limit(Some(json!(268_435_456u64))).ok(), Some((Some(268_435_456), 268_435_456)));
        assert!(limit(Some(json!(134_217_728u64))).is_err(), "below the guarantee");
        assert!(limit(Some(json!(u64::MAX))).is_err(), "above 1 TiB");
    }

    #[test]
    fn paid_tier_settings_are_accepted() {
        let v = with(
            sample(),
            "/settings",
            json!({ "shared_buffers": "256MB", "effective_cache_size": "614MB", "maintenance_work_mem": "64MB",
                    "max_wal_size": "1GB", "autovacuum_max_workers": 3, "autovacuum_naptime": "30s",
                    "max_connections": 42, "work_mem": "4MB" }),
        );
        let spec = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.settings.get("autovacuum_naptime").map(String::as_str), Some("30s"));
        assert_eq!(spec.settings.get("autovacuum_max_workers").map(String::as_str), Some("3"));
        let bad = with(sample(), "/settings", json!({ "autovacuum_max_workers": 64 }));
        assert!(parse_postgres_spec(&bad).is_err());
    }

    #[test]
    fn wal_sizes_leave_room_for_two_segments() {
        let wal = |name: &str, value: serde_json::Value| {
            parse_postgres_spec(&with(sample(), "/settings", json!({ name: value }))).is_ok()
        };
        for ok in [json!("32MB"), json!(32), json!("32768kB"), json!("1GB"), json!("2TB")] {
            assert!(wal("min_wal_size", ok.clone()) && wal("max_wal_size", ok.clone()), "{ok}");
        }
        for bad in [json!("31MB"), json!(8), json!("32767kB"), json!("4MB"), json!("0GB")] {
            assert!(!wal("min_wal_size", bad.clone()) && !wal("max_wal_size", bad.clone()), "{bad}");
        }
    }

    #[test]
    fn debug_output_never_contains_secrets() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        let text = format!("{spec:?}");
        for secret in [VERIFIER, S3_SECRET, ENC_KEY] {
            assert!(!text.contains(secret), "secret in Debug output");
        }
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn errors_never_contain_secrets() {
        let bad = with(sample(), "/backup/storage/secret_access_key", json!("has space secret"));
        let err = parse_postgres_spec(&bad).err().map(|e| e.0).unwrap_or_default();
        assert!(err.contains("secret_access_key") && !err.contains("has space"));
        let bad = with(sample(), "/roles/0/verifier", json!("SCRAM-SHA-256$1:x$y:z-leak"));
        let err = parse_postgres_spec(&bad).err().map(|e| e.0).unwrap_or_default();
        assert!(!err.contains("leak"));
    }

    #[test]
    fn rejects_dangerous_or_malformed_fields() {
        let cases = [
            ("/settings", json!({ "archive_command": "/bin/sh -c id" })),
            ("/settings", json!({ "shared_buffers": "32MB'; x" })),
            ("/settings", json!({ "max_connections": 1_000_000 })),
            ("/ref", json!("Bad-Ref")),
            ("/kind", json!("other")),
            ("/extensions", json!(["plpython3u"])),
            ("/ingress_from", json!(["8.8.8.8/32"])),
            ("/roles", json!([{ "name": "app", "verifier": VERIFIER }])),
            ("/roles/0/name", json!("postgres")),
            ("/roles/0/verifier", json!("md5abcdef")),
            ("/backup/storage/endpoint", json!("http://host/path")),
            ("/backup/storage/endpoint", json!("file:///etc/passwd")),
            ("/backup/storage/bucket", json!("Bucket_With_Caps")),
            ("/backup/storage/prefix", json!("../escape/")),
            ("/backup/storage/prefix", json!("databases/x")),
            ("/backup/encryption_key", json!("c2hvcnQ=")),
            ("/volume/quota_bytes", json!(1)),
            ("/volume/write_limit_bytes", json!(1)),
            ("/volume/write_limit_bytes", json!(2_147_483_648u64)),
            ("/sleep_after_s", json!(1)),
            ("/workspace", json!({ "projects": [] })),
            ("/init", json!({ "mode": "restore", "from_prefix": "databases/x/" })),
            ("/init", json!({ "mode": "restore", "from_prefix": "databases/x/", "target": { "backup": "x" } })),
            ("/init", json!({ "mode": "restore", "from_prefix": "databases/x/", "target": { "time": "yesterday" } })),
            (
                "/init",
                json!({ "mode": "restore", "from_prefix": "databases/x/",
                        "target": { "time": "2026-12-14T14:34:32Z", "xid": "x; drop" } }),
            ),
            (
                "/init",
                json!({ "mode": "restore", "from_prefix": "databases/x/", "target": { "time": "2026-12-14T14:34:32Z", "xid": 760 } }),
            ),
        ];
        for (pointer, value) in cases {
            let doc = with(sample(), pointer, value.clone());
            assert!(parse_postgres_spec(&doc).is_err(), "{pointer} = {value} was accepted");
        }
        let mut unknown = sample();
        if let Some(o) = unknown.as_object_mut() {
            o.insert("command".into(), json!(["/bin/sh"]));
        }
        assert!(parse_postgres_spec(&unknown).is_err());
    }

    #[test]
    fn a_verification_copy_restores_but_never_archives() {
        let doc =
            with(sample(), "/init", json!({ "mode": "verify", "from_prefix": "databases/x/", "target": "latest" }));
        let spec = parse_postgres_spec(&doc).unwrap_or_else(|e| panic!("{e}"));
        assert!(spec.verifying());
        assert!(spec.backup.is_some(), "the restore needs the storage");
        assert!(spec.archives().is_none());
        let conf = crate::postgres::files::postgresql_conf(&spec, std::net::Ipv4Addr::new(10, 0, 0, 2), 0);
        assert!(conf.contains("archive_command = '/bin/true'"), "{conf}");
        let normal = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        assert!(!normal.verifying());
        assert_eq!(normal.archives().is_some(), normal.backup.is_some());
        let unknown = with(sample(), "/init", json!({ "mode": "verify" }));
        assert!(parse_postgres_spec(&unknown).is_err(), "from_prefix is required");
    }

    #[test]
    fn a_restored_database_goes_on_when_its_backups_end() {
        let ended = |mode: &str| {
            let init = json!({ "mode": mode, "from_prefix": "databases/x/", "target": "latest" });
            parse_postgres_spec(&with(with(sample(), "/init", init), "/backup", serde_json::Value::Null))
        };
        let spec = ended("restore").unwrap_or_else(|e| panic!("{e}"));
        assert!(!spec.verifying() && spec.archives().is_none());
        assert!(ended("verify").is_err(), "a copy is a restore that is still to come");
    }

    #[test]
    fn a_write_limit_under_the_quota_makes_the_database_read_only_earlier() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((spec.volume.write_limit_bytes, spec.volume.write_limit()), (None, 1_073_741_824));
        let limited = with(sample(), "/volume/write_limit_bytes", json!(536_870_912));
        let spec = parse_postgres_spec(&limited).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.volume.write_limit(), 536_870_912);
        // Not a reason to restart Postgres.
        assert_eq!(
            crate::postgres::instance::restart_hash(&spec),
            crate::postgres::instance::restart_hash(&parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}")))
        );
    }

    #[test]
    fn a_download_copy_dumps_a_backup_and_never_archives() {
        let url = "https://bucket.example/dumps/x.dump?X-Amz-Signature=secret";
        let dump = |target: serde_json::Value, dump: serde_json::Value| {
            with(
                sample(),
                "/init",
                json!({ "mode": "dump", "from_prefix": "databases/x/", "target": target, "dump": dump }),
            )
        };
        let spec = parse_postgres_spec(&dump(
            json!({ "backup": "base_000000010000000000000002" }),
            json!({ "upload_url": url, "max_bytes": 1024 }),
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(spec.verifying(), "a throwaway copy");
        assert!(spec.archives().is_none());
        assert_eq!(spec.dumping(), Some(&DumpSpec { upload_url: url.into(), max_bytes: 1024 }));
        assert!(!format!("{:?}", spec.init).contains("secret"), "the URL is a credential");

        for (bad, why) in [
            (
                dump(json!({ "time": "2026-12-14T14:34:32Z" }), json!({ "upload_url": url, "max_bytes": 1 })),
                "a point in time",
            ),
            (dump(json!("latest"), json!({ "upload_url": "ftp://x", "max_bytes": 1 })), "not http"),
            (dump(json!("latest"), json!({ "upload_url": url, "max_bytes": 0 })), "no room"),
            (
                with(sample(), "/init", json!({ "mode": "dump", "from_prefix": "databases/x/", "target": "latest" })),
                "no dump",
            ),
            (
                with(
                    sample(),
                    "/init",
                    json!({ "mode": "verify", "from_prefix": "databases/x/", "target": "latest",
                            "dump": { "upload_url": url, "max_bytes": 1 } }),
                ),
                "dump on verify",
            ),
        ] {
            assert!(parse_postgres_spec(&bad).is_err(), "{why}");
        }
    }

    #[test]
    fn restore_targets_and_workspace() {
        for (target, expected) in [
            (json!("latest"), RestoreTarget::Latest),
            (
                json!({ "time": "2026-12-14T14:34:32.490771Z", "xid": "760" }),
                RestoreTarget::Time(
                    OffsetDateTime::parse(
                        "2026-12-14T14:34:32.490771Z",
                        &time::format_description::well_known::Rfc3339,
                    )
                    .unwrap_or_else(|e| panic!("{e}")),
                    Some(760),
                ),
            ),
            (
                json!({ "backup": "base_000000010000000000000002" }),
                RestoreTarget::Backup("base_000000010000000000000002".into()),
            ),
        ] {
            let doc = with(
                sample(),
                "/init",
                json!({ "mode": "restore", "from_prefix": "databases/other/", "target": target }),
            );
            let spec = parse_postgres_spec(&doc).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                spec.init,
                InitSpec::Restore {
                    from_prefix: "databases/other/".into(),
                    target: expected,
                    verify: false,
                    dump: None
                }
            );
        }
        let doc = with(
            sample(),
            "/init",
            json!({ "mode": "restore", "from_prefix": "d/", "target": { "time": "2026-12-11T10:00:00Z" } }),
        );
        assert!(matches!(
            parse_postgres_spec(&doc).map(|s| s.init),
            Ok(InitSpec::Restore { target: RestoreTarget::Time(_, None), .. })
        ));

        let ws = with(sample(), "/kind", json!("workspace"));
        let ws = with(
            ws,
            "/workspace",
            json!({ "projects": [ { "role": "project_ab12cd34ef56gh", "verifier": VERIFIER,
                "grants": [ { "schema": "shared", "table": "orders", "privileges": ["select", "insert", "select"] } ] } ] }),
        );
        let spec = parse_postgres_spec(&ws).unwrap_or_else(|e| panic!("{e}"));
        let projects = spec.workspace.unwrap_or_default();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].grants[0].privileges, vec![TablePrivilege::Select, TablePrivilege::Insert]);
        let bad = with(
            with(sample(), "/kind", json!("workspace")),
            "/workspace",
            json!({ "projects": [ { "role": "project_x", "verifier": VERIFIER,
                "grants": [ { "schema": "pg_catalog", "table": "pg_authid", "privileges": ["select"] } ] } ] }),
        );
        assert!(parse_postgres_spec(&bad).is_err());
    }

    #[test]
    fn data_api_field() {
        let other = VERIFIER.replace("c2FsdHNhbHRzYWx0c2FsdA==", "dGxhc3RsYXN0bGFzdGxhcw==");
        let api = |field: serde_json::Value| {
            let mut v = sample();
            v["data_api"] = field;
            parse_postgres_spec(&v)
        };
        let field = |schemas: serde_json::Value, second: &str| {
            json!({ "schemas": schemas, "auto_rls": true, "authenticator_verifier": VERIFIER,
                    "service_verifier": second })
        };
        assert_eq!(api(json!(null)).map(|s| s.data_api), Ok(None));
        let spec = api(field(json!(["public", "api", "public"]), &other)).unwrap_or_else(|e| panic!("{e}"));
        let Some(got) = spec.data_api.as_ref() else { panic!("no data_api") };
        assert_eq!(got.schemas, ["api", "public"]);
        assert!(got.auto_rls && !got.realtime);
        assert!(spec.secrets().contains(&other.as_str()));
        let mut listened = field(json!(["public"]), &other);
        listened["realtime"] = json!(true);
        assert!(api(listened).unwrap_or_else(|e| panic!("{e}")).data_api.is_some_and(|api| api.realtime));
        let many: Vec<String> = (0..17).map(|i| format!("s{i}")).collect();
        for (schemas, second) in [
            (json!([]), other.as_str()),
            (json!(many), other.as_str()),
            (json!(["auth"]), other.as_str()),
            (json!(["pg_toast"]), other.as_str()),
            (json!(["Public"]), other.as_str()),
            (json!(["a\"b"]), other.as_str()),
            (json!(["_platform"]), other.as_str()),
            (json!(["public"]), VERIFIER),
            (json!(["public"]), "md5abc"),
        ] {
            let Err(err) = api(field(schemas.clone(), second)) else { panic!("{schemas} was taken") };
            let err = err.to_string();
            assert!(!err.contains("SCRAM-SHA-256$"), "{err}");
        }
        let mut extra = field(json!(["public"]), &other);
        extra["extra"] = json!(1);
        assert!(api(extra).is_err(), "unknown fields are refused");
        let mut workspace = sample();
        workspace["kind"] = json!("workspace");
        workspace["data_api"] = field(json!(["public"]), &other);
        assert!(parse_postgres_spec(&workspace).is_err());
    }

    #[test]
    fn bypass_rls_is_for_the_apps_server_and_the_table_view_only() {
        let mut v = sample();
        v["roles"][0]["bypass_rls"] = json!(true);
        v["roles"][2]["bypass_rls"] = json!(true);
        let spec = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
        let bypassing: Vec<&str> = spec.roles.iter().filter(|r| r.bypass_rls).map(|r| r.role.as_str()).collect();
        assert_eq!(bypassing, ["app", "readonly"]);
        let mut v = sample();
        v["roles"][1]["bypass_rls"] = json!(true);
        assert!(parse_postgres_spec(&v).is_err(), "never migration");
        let mut v = sample();
        v["roles"][0]["bypass_rls"] = json!("yes");
        assert!(parse_postgres_spec(&v).is_err());
        assert!(parse_postgres_spec(&sample()).is_ok_and(|s| s.roles.iter().all(|r| !r.bypass_rls)));
    }

    #[test]
    fn schemas_are_a_projects_own() {
        assert!(parse_postgres_spec(&sample()).is_ok_and(|s| s.schemas.is_empty()));
        let with = |names: serde_json::Value| {
            let mut v = sample();
            v["schemas"] = names;
            parse_postgres_spec(&v)
        };
        let spec = with(json!(["queue", "cache", "cable_2", "queue"])).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.schemas, ["cable_2", "cache", "queue"]);
        assert!(with(json!(["billing", "ledger"])).is_ok(), "those are the platform's in databases of its own only");
        for name in ["", "public", "auth", "storage", "_platform", "pg_toast", "Cache", "2nd", "a-b", "a\"b", "a b"] {
            assert!(with(json!([name])).is_err(), "{name}");
        }
        assert!(with(json!((0..17).map(|n| format!("s{n}")).collect::<Vec<_>>())).is_err());
    }

    #[test]
    fn as_owner_is_for_the_apps_login_of_a_project_only() {
        let role = |i: usize, value: serde_json::Value| {
            let mut v = sample();
            v["roles"][i]["as_owner"] = value;
            v
        };
        let spec = parse_postgres_spec(&role(0, json!(true))).unwrap_or_else(|e| panic!("{e}"));
        let owning: Vec<&str> = spec.roles.iter().filter(|r| r.as_owner).map(|r| r.role.as_str()).collect();
        assert_eq!(owning, ["app"]);
        for (what, v) in
            [("migration", role(1, json!(true))), ("readonly", role(2, json!(true))), ("a word", role(0, json!("yes")))]
        {
            assert!(parse_postgres_spec(&v).is_err(), "{what}");
        }
        assert!(parse_postgres_spec(&sample()).is_ok_and(|s| s.roles.iter().all(|r| !r.as_owner)));
        let mut workspace = with(role(0, json!(true)), "/kind", json!("workspace"));
        workspace["workspace"] = json!({ "projects": [] });
        assert!(parse_postgres_spec(&workspace).is_err());
    }

    #[test]
    fn grammar_helpers() {
        assert!(valid_backup_name("base_000000010000000000000002"));
        assert!(valid_backup_name("base_000000010000000000000004_D_000000010000000000000002"));
        assert!(!valid_backup_name("base_00000001000000000000000g"));
        assert!(valid_prefix("databases/0193/"));
        assert!(!valid_prefix("/abs/"));
        assert!(!valid_prefix("a//b/"));
        assert!(valid_endpoint("https://s3.ap-southeast-3.amazonaws.com"));
        assert!(valid_endpoint("http://10.0.0.5:9000/"));
        assert!(!valid_endpoint("http://user@host"));
        assert!(valid_verifier(VERIFIER));
    }
}
