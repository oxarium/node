//! Files the agent writes into a Postgres volume, and the volume layout.
//!
//! The volume's `pg/` directory is mounted at `/var/lib/postgresql`:
//!
//! | Path | Owner, mode | Content |
//! | --- | --- | --- |
//! | `data/` | postgres, 0700 | `PGDATA` |
//! | `run/` | postgres, 0700 | the Unix socket (superuser access only) |
//! | `state/` | postgres, 0700 | markers of the entry script (`initialized`, …) |
//! | `secrets/` | postgres, 0700 | WAL-G configuration (0600; S3 key and encryption key) |
//! | `conf/` | root, 0755 | `postgresql.conf`, `pg_hba.conf`, `pg_ident.conf`, `bootstrap.env`, `restore.conf` |
//!
//! `conf/` is root-owned so a compromised server process cannot rewrite
//! its own access rules. Everything is rendered from the validated spec;
//! nothing is ever read back from the volume into a decision that matters
//! for security (only the entry script's markers).

use std::fmt::Write as _;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use super::dump::ROLE as DUMPS;
use super::spec::{BackupMode, BackupSpec, BackupStorage, DbKind, InitSpec, PostgresSpec, RestoreTarget};
use super::verify::READER;
use crate::state::write_atomic_owned;
use crate::validate::Ipv4Net;

/// uid/gid of `postgres` in the official image (Debian).
pub const PG_UID: u32 = 999;
pub const PG_GID: u32 = 999;

pub const MOUNT: &str = "/var/lib/postgresql";
pub const PGDATA: &str = "/var/lib/postgresql/data";
pub const SOCKET_DIR: &str = "/var/lib/postgresql/run";
pub const WALG: &str = "/usr/local/bin/wal-g";
pub const WALG_CONFIG: &str = "/var/lib/postgresql/secrets/walg.json";
pub const WALG_RESTORE_CONFIG: &str = "/var/lib/postgresql/secrets/walg-restore.json";
pub const BASE_CONF: &str = "/usr/local/share/oxarium/postgresql.base.conf";
pub const ENTRYPOINT: &str = "/usr/local/bin/oxarium-pg-entry";

/// Host-side paths of one volume.
#[derive(Clone, Debug)]
pub struct Layout {
    /// Mounted at [`MOUNT`].
    pub root: PathBuf,
}

/// What `postmaster.pid` says about a server that was started at `since`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostmasterStatus {
    /// No lock file of this start yet, or its status line says `starting`.
    Starting,
    /// `ready` or `standby`: connections are accepted.
    Accepting,
}

/// Reads the status line of `postmaster.pid`. A file older than `since`
/// is the leftover of an earlier run (a crash) and counts as `Starting`.
pub fn postmaster_status(path: &Path, since: std::time::SystemTime) -> PostmasterStatus {
    let fresh = std::fs::metadata(path).and_then(|m| m.modified()).is_ok_and(|m| m >= since);
    if !fresh {
        return PostmasterStatus::Starting;
    }
    match std::fs::read_to_string(path) {
        Ok(text) => match text.lines().nth(7).map(str::trim) {
            Some("ready" | "standby") => PostmasterStatus::Accepting,
            _ => PostmasterStatus::Starting,
        },
        Err(_) => PostmasterStatus::Starting,
    }
}

impl Layout {
    pub fn new(volume_dir: &Path) -> Self {
        Self { root: volume_dir.join("pg") }
    }

    pub fn socket(&self) -> PathBuf {
        self.root.join("run/.s.PGSQL.5432")
    }

    /// The postmaster's lock file; its eighth line is the server status.
    pub fn postmaster_pid(&self) -> PathBuf {
        self.root.join("data/postmaster.pid")
    }

    pub fn conf(&self, name: &str) -> PathBuf {
        self.root.join("conf").join(name)
    }

    pub fn state(&self, name: &str) -> PathBuf {
        self.root.join("state").join(name)
    }

    pub fn secret(&self, name: &str) -> PathBuf {
        self.root.join("secrets").join(name)
    }

    /// Creates the directories with their owners and modes (idempotent).
    pub fn prepare(&self) -> io::Result<()> {
        mkdir(&self.root, 0o755, None)?;
        mkdir(&self.root.join("conf"), 0o755, None)?;
        for d in ["data", "run", "state", "secrets"] {
            mkdir(&self.root.join(d), 0o700, Some((PG_UID, PG_GID)))?;
        }
        Ok(())
    }

    /// Marker written by the entry script once `PGDATA` is complete.
    pub fn initialized(&self) -> bool {
        self.state("initialized").exists()
    }

    /// Why the entry script gave up (first line, bounded).
    pub fn init_failure(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.state("init-failed")).ok()?;
        let line: String = text.lines().next().unwrap_or_default().chars().take(200).collect();
        (!line.is_empty()).then_some(line)
    }

    /// Writes a file only when its content changed; returns whether it did.
    pub fn write(&self, path: &Path, content: &str, mode: u32, owner: Option<(u32, u32)>) -> io::Result<bool> {
        if std::fs::read(path).is_ok_and(|current| current == content.as_bytes()) {
            return Ok(false);
        }
        // Owner set before the rename: a crash never leaves a file the
        // agent would consider current but Postgres cannot read.
        write_atomic_owned(path, content.as_bytes(), mode, owner)?;
        Ok(true)
    }

    pub fn remove(&self, path: &Path) -> io::Result<bool> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn mkdir(path: &Path, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_dir() {
                return Err(io::Error::other(format!("{} is not a directory", path.display())));
            }
        }
        Err(e) => return Err(e),
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

/// Platform tuning on top of the image's base configuration, for every
/// tier (`settings` from the spec come later in the file and win).
///
/// It lives here rather than in the image so that a new agent brings it to
/// running databases with a reload: all of it is reloadable except the
/// connection reservations ([`RESERVED_CONNECTIONS`]), which Postgres keeps
/// at their old values (reported as `pending_restart`) until the
/// database's next start, a wake included.
pub const PLATFORM_CONF: &str = "\
random_page_cost = 1.1
default_toast_compression = 'lz4'
hash_mem_multiplier = 1.0
autovacuum_work_mem = '16MB'
autovacuum_vacuum_scale_factor = 0.05
autovacuum_analyze_scale_factor = 0.025
autovacuum_vacuum_insert_scale_factor = 0.05
log_lock_waits = on
wal_init_zero = off
log_autovacuum_min_duration = '10s'
log_temp_files = '4MB'
tcp_keepalives_idle = 60
tcp_keepalives_interval = 10
tcp_keepalives_count = 6
";

/// Two slots for the superuser (the agent, WAL-G) and one for roles with
/// `pg_use_reserved_connections` (the platform role): a tenant that uses
/// every connection cannot lock the platform out. Restart-only.
pub const RESERVED_CONNECTIONS: &str = "superuser_reserved_connections = 2\nreserved_connections = 1\n";

/// Warm cache after a start (YouTube #36, database.md): autoprewarm saves
/// the list of cached blocks (`autoprewarm.blocks` in the data directory)
/// every 5 minutes and at shutdown, and after the next start (a wake, a
/// restart, a move) reloads it in the background, at most `shared_buffers`.
/// One background worker while the database runs; with too few
/// `max_worker_processes` Postgres starts without it. Restart-only: it
/// arrives at the database's next start. The image keeps `pg_prewarm.so`
/// (only the extension's control file is removed, so tenants cannot create
/// it). Overrides the image's `shared_preload_libraries`, which must stay
/// in this list.
pub const PREWARM_CONF: &str = "\
shared_preload_libraries = 'pg_stat_statements,pg_prewarm'
pg_prewarm.autoprewarm = on
pg_prewarm.autoprewarm_interval = '300s'
";

/// Smallest `max_connections` that still leaves tenants slots next to the
/// reservations (below it the image's defaults stay).
const MIN_CONNECTIONS_FOR_RESERVATIONS: u32 = 8;

/// What one process of an app may write beside its tables, in MiB (`temp_file_limit`, which only a
/// superuser can raise): a sort, a hash, an index that is being built. Past it the statement fails,
/// and the disk stays for the others. A 40th of the room, 5 GiB at most; on a small disk up to 1 GiB,
/// because an index of that size needs as much.
fn app_temp_file_mib(room_bytes: u64) -> u64 {
    let least = (room_bytes / 16).min(1 << 30);
    (room_bytes / 40).min(5 << 30).max(least) >> 20
}

/// `postgresql.conf`. Everything is reloadable; parameters that only take
/// effect at server start (`max_connections`, `shared_buffers`, …) wait for
/// the next start instead of forcing one. `disk_bytes`: the size of the file system that the volume
/// is on, 0 when nobody knows.
pub fn postgresql_conf(spec: &PostgresSpec, address: Ipv4Addr, disk_bytes: u64) -> String {
    let mut out = String::with_capacity(1536);
    out.push_str("# Managed by oxarium-node. Changes are overwritten.\n");
    let _ = writeln!(out, "include '{BASE_CONF}'");
    out.push_str(PLATFORM_CONF);
    out.push_str(PREWARM_CONF);
    let max_connections = spec.settings.get("max_connections").and_then(|v| v.parse::<u32>().ok());
    if max_connections.is_none_or(|n| n >= MIN_CONNECTIONS_FOR_RESERVATIONS) {
        out.push_str(RESERVED_CONNECTIONS);
    }
    let _ = writeln!(out, "listen_addresses = '{address}'");
    out.push_str("port = 5432\n");
    let _ = writeln!(out, "unix_socket_directories = '{SOCKET_DIR}'");
    out.push_str("unix_socket_permissions = 0700\n");
    let _ = writeln!(out, "hba_file = '{MOUNT}/conf/pg_hba.conf'");
    let _ = writeln!(out, "ident_file = '{MOUNT}/conf/pg_ident.conf'");
    let _ = writeln!(out, "archive_mode = on\narchive_timeout = {}", archive_timeout_s(spec));
    // Pitr: the agent reports the newest stored commit with the WAL tail
    // (`pg_last_committed_xact()`, fleet-protocol). Restart-only: it arrives
    // at the database's next start.
    if spec.backup.as_ref().is_some_and(|b| b.mode == BackupMode::Pitr) {
        out.push_str("track_commit_timestamp = on\n");
    }
    if let Some(b) = spec.archives() {
        let env: String = walg_env(b.mode).iter().map(|v| format!("{v} ")).collect();
        let prefix = if env.is_empty() { String::new() } else { format!("/usr/bin/env {env}") };
        let _ = writeln!(out, "archive_command = '{prefix}{WALG} --config {WALG_CONFIG} wal-push %p'");
    } else {
        // No storage: segments are recycled instead of piling up.
        out.push_str("archive_command = '/bin/true'\n");
    }
    for (name, value) in &spec.settings {
        let _ = writeln!(out, "{name} = '{value}'");
    }
    // A limit above the guarantee is page cache the planner may count on: three quarters of it,
    // after the spec's settings so that it wins (a reload; the rest stays bound to memory_bytes).
    if let Some(max) = spec.resources.memory_max_bytes {
        let _ = writeln!(out, "effective_cache_size = '{}MB'", (max / 4 * 3) >> 20);
    }
    if spec.kind != DbKind::Workspace {
        let _ = writeln!(out, "extension_control_path = '$system:{MORE_EXTENSIONS}'");
    }
    if spec.kind == DbKind::Apps {
        let room = if disk_bytes == 0 { spec.volume.quota_bytes } else { spec.volume.quota_bytes.min(disk_bytes) };
        let _ = writeln!(out, "temp_file_limit = '{}MB'", app_temp_file_mib(room));
    }
    let _ = writeln!(out, "include_if_exists = '{MOUNT}/conf/restore.conf'");
    out
}

/// The extensions that Postgres trusts the owner of a database with, beside those of the contract's
/// list (DB-11): `uuid-ossp`, `hstore`, `unaccent` and the rest of contrib. Apps and frameworks that are
/// written for any Postgres create them themselves (TypeORM the first one at every start). An image
/// without the folder has none of them. In a Workspace DB nobody owns the database.
pub const MORE_EXTENSIONS: &str = "/usr/local/share/oxarium/apps";

/// `archive_timeout` in seconds. PITR (paid) bounds the data a lost node
/// takes with it to a minute; daily backups (free) restore to a base backup
/// only, so a forced segment switch every five minutes is enough and
/// archives (and uploads) a fifth of the mostly empty segments.
pub fn archive_timeout_s(spec: &PostgresSpec) -> u32 {
    match spec.backup.as_ref().map(|b| b.mode) {
        Some(BackupMode::Pitr) => 60,
        Some(BackupMode::Daily) | None => 300,
    }
}

/// `pg_hba.conf`: the superuser only over the socket (peer, mapped), the
/// tenant roles only to `main`, with SCRAM, from `allow`. `locked` removes
/// every network rule (before a move).
///
/// `routers` are the DB routers' addresses (`ingress_from`, and the bridge
/// gateway a router on this node connects from). The role `platform`
/// (Unified Auth, created by a system migration) is admitted only from
/// them and refused from anywhere else, whatever `allow` holds.
///
/// A copy that is checked lets its reader ([`super::verify`]) in over the
/// socket too.
///
/// In an instance of the kind `apps` an app's role gets into the database of
/// its own name and into no other, whatever an owner may have granted. Over the
/// socket the programs get in that save these databases and bring them back
/// ([`super::dump`]).
pub fn pg_hba(spec: &PostgresSpec, allow: &[Ipv4Net], routers: &[Ipv4Net], locked: bool) -> String {
    let mut out = String::from(
        "# Managed by oxarium-node. Changes are overwritten.\n\
         local all postgres peer map=oxarium\n",
    );
    if spec.verifying() {
        let _ = writeln!(out, "local all {READER} peer map=oxarium");
    }
    if spec.kind == DbKind::Apps {
        let _ = writeln!(out, "local all {DUMPS} peer map=oxarium");
        out.push_str("local sameuser /^a_[a-z0-9]{8}$ peer map=oxarium\n");
    }
    out.push_str(
        "local all all reject\n\
         host all postgres 0.0.0.0/0 reject\n\
         host all postgres ::/0 reject\n",
    );
    if !locked {
        for net in routers {
            let _ = writeln!(out, "host main platform {net} scram-sha-256");
        }
    }
    out.push_str("host all platform 0.0.0.0/0 reject\nhost all platform ::/0 reject\n");
    // The Data API's logins (docs/data-api.md section 4): from the DB routers only, which use them
    // on their `data` listener alone. Without the API both are NOLOGIN as well.
    if !locked {
        for net in routers {
            let _ = writeln!(out, "host main authenticator,oxa_service {net} scram-sha-256");
        }
    }
    out.push_str(
        "host all authenticator,oxa_service 0.0.0.0/0 reject\nhost all authenticator,oxa_service ::/0 reject\n",
    );
    if spec.kind == DbKind::Apps {
        if !locked {
            for net in routers {
                let _ = writeln!(out, "host sameuser /^a_[a-z0-9]{{8}}$ {net} scram-sha-256");
            }
        }
        out.push_str("host all /^a_[a-z0-9]{8}$ 0.0.0.0/0 reject\nhost all /^a_[a-z0-9]{8}$ ::/0 reject\n");
    }
    if !locked {
        for net in allow {
            let _ = writeln!(out, "host main all {net} scram-sha-256");
        }
    }
    out.push_str("host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n");
    out
}

/// Peer map: the agent (root) and WAL-G (postgres) log in as `postgres`,
/// and the agent as the reader of a copy that is checked. The agent and
/// `pg_dump` log in as the role that reads the apps' databases, and
/// `pg_restore` as an app's.
pub fn pg_ident(spec: &PostgresSpec) -> String {
    let mut out = String::from("# Managed by oxarium-node.\noxarium root postgres\noxarium postgres postgres\n");
    if spec.verifying() {
        let _ = writeln!(out, "oxarium root {READER}");
    }
    if spec.kind == DbKind::Apps {
        let _ = writeln!(out, "oxarium root {DUMPS}\noxarium postgres {DUMPS}");
        out.push_str("oxarium postgres /^a_[a-z0-9]{8}$\n");
    }
    out
}

/// Go runtime limits for WAL-G. It runs inside the database's memory limit
/// (as `archive_command` and for base backups); on the free tier's 256 MiB
/// an unbounded Go heap next to Postgres risks an OOM kill of the database,
/// so the heap is held near 48 MiB on one OS thread there.
pub fn walg_env(mode: BackupMode) -> &'static [&'static str] {
    match mode {
        BackupMode::Daily => &["GOMEMLIMIT=48MiB", "GOMAXPROCS=1"],
        BackupMode::Pitr => &[],
    }
}

/// Parallel uploads of WAL-G (each buffers a part in memory).
fn upload_concurrency(mode: BackupMode) -> &'static str {
    match mode {
        BackupMode::Daily => "1",
        BackupMode::Pitr => "4",
    }
}

fn s3_prefix(s: &BackupStorage, prefix: &str) -> String {
    format!("s3://{}/{}", s.bucket, prefix.trim_end_matches('/'))
}

/// Where a database's backups and WAL go: the storage's endpoint, its bucket and the prefix.
pub fn backup_place(s: &BackupStorage) -> String {
    format!("{} {}", s.endpoint, s3_prefix(s, &s.prefix))
}

/// [`backup_place`] of a configuration that [`walg_config`] wrote.
pub fn configured_place(walg_config: &str) -> Option<String> {
    let config: serde_json::Value = serde_json::from_str(walg_config).ok()?;
    Some(format!("{} {}", config["AWS_ENDPOINT"].as_str()?, config["WALG_S3_PREFIX"].as_str()?))
}

/// WAL-G configuration (JSON, read with `--config`). Secret: 0600, owned
/// by postgres.
pub fn walg_config(backup: &BackupSpec, prefix: &str) -> String {
    let s = &backup.storage;
    let config = serde_json::json!({
        "WALG_S3_PREFIX": s3_prefix(s, prefix),
        "AWS_ENDPOINT": s.endpoint,
        "AWS_REGION": s.region,
        "AWS_S3_FORCE_PATH_STYLE": if s.force_path_style { "true" } else { "false" },
        "AWS_ACCESS_KEY_ID": s.access_key_id,
        "AWS_SECRET_ACCESS_KEY": s.secret_access_key.expose(),
        "WALG_LIBSODIUM_KEY": backup.encryption_key.expose(),
        "WALG_LIBSODIUM_KEY_TRANSFORM": "base64",
        "WALG_PREVENT_WAL_OVERWRITE": "true",
        "WALG_UPLOAD_CONCURRENCY": upload_concurrency(backup.mode),
        "WALG_DOWNLOAD_CONCURRENCY": "4",
        "PGHOST": SOCKET_DIR,
        "PGPORT": "5432",
        "PGUSER": "postgres",
        "PGDATABASE": super::sql::ADMIN_DB,
    });
    config.to_string()
}

/// WAL segment size, in MiB, of a new cluster: 4 for daily backups and the
/// free tier, the default 16 with point-in-time recovery. Every WAL switch
/// (each sleep, the five-minute `archive_timeout`, a base backup's start and
/// stop) writes out the rest of the segment: with 16 MiB segments a small
/// database writes 16-48 MiB per sleep or backup, nearly all of its disk
/// writes (50 sleeping databases on one node wrote ~350 MB each). 1 MiB
/// segments cost a busy database 4-7 % of its transactions and 2.5 times the
/// archive's CPU, and fall behind a bucket 40 ms away; 4 MiB does neither.
/// A cluster keeps its size for life, through restores, moves and tier
/// changes ([`WAL_SEGMENT_STATE`]), so clusters made with 1 MiB stay at 1.
/// `min_wal_size` and `max_wal_size` are at least twice the largest size made
/// here ([`super::spec::WAL_SIZE_MIN_MB`]).
pub fn new_wal_segment_mib(spec: &PostgresSpec) -> Option<u32> {
    match spec.backup.as_ref().map(|b| b.mode) {
        Some(BackupMode::Pitr) => None,
        Some(BackupMode::Daily) | None => Some(4),
    }
}

/// The entry script writes the cluster's WAL segment size (MiB, from
/// `pg_controldata`) to this `state/` file on every start, and exports it as
/// `WALG_PG_WAL_SIZE` for `archive_command`.
pub const WAL_SEGMENT_STATE: &str = "wal-segment-mib";

/// `WALG_PG_WAL_SIZE` for the WAL-G commands the agent runs itself, from the
/// [`WAL_SEGMENT_STATE`] file's contents; none (WAL-G's 16) when unreadable.
pub fn walg_segment_env(state: &str) -> Option<String> {
    let mib = state.trim().parse::<u32>().ok().filter(|m| m.is_power_of_two() && *m <= 1024)?;
    Some(format!("WALG_PG_WAL_SIZE={mib}"))
}

/// `bootstrap.env`, read by the entry script before the first start.
/// Values are validated (mode, backup name grammar, digits).
pub fn bootstrap_env(init: &InitSpec, wal_segment_mib: Option<u32>) -> String {
    match init {
        InitSpec::New => {
            let mut out = String::from("OXARIUM_INIT_MODE='new'\n");
            if let Some(mib) = wal_segment_mib {
                let _ = writeln!(out, "OXARIUM_WAL_SEGSIZE_MIB='{mib}'");
            }
            out
        }
        InitSpec::Restore { target, .. } => {
            let mut out = String::from("OXARIUM_INIT_MODE='restore'\n");
            match target {
                RestoreTarget::Latest => out.push_str("OXARIUM_RESTORE_TARGET='latest'\n"),
                RestoreTarget::Time(t, _) => {
                    let _ =
                        write!(out, "OXARIUM_RESTORE_TARGET='time'\nOXARIUM_RESTORE_BEFORE='{}'\n", t.unix_timestamp());
                }
                RestoreTarget::Backup(name) => {
                    let _ = write!(out, "OXARIUM_RESTORE_TARGET='backup'\nOXARIUM_RESTORE_BACKUP='{name}'\n");
                }
            }
            out
        }
    }
}

fn pg_time(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:06}+00",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.microsecond()
    )
}

/// `restore.conf`: archive recovery from the source prefix, promoted at
/// the target. A segment that was never archived in full is read from the
/// `.partial` copy the agent shipped while it was written (RPO of paid
/// databases, [`super::walg::wal_tail_push`]); its zero padding ends the
/// replay there.
///
/// `hot_standby = off`: with it on, Postgres aborts the recovery when this
/// server's `max_connections` (or worker or lock limits) are lower than the
/// source's, recorded in the WAL. They are whenever the copy has a smaller
/// tier than the source: a paid database restored into a new free one (the
/// default) or moved to the free tier. Nothing reads the copy before it is
/// promoted (the agent waits through 57P03), and after promotion the setting
/// has no effect.
pub fn restore_conf(target: &RestoreTarget) -> String {
    let mut out = String::from("# Managed by oxarium-node: archive recovery of a restore.\n");
    let fetch = format!("{WALG} --config {WALG_RESTORE_CONFIG} wal-fetch");
    let _ = writeln!(out, "restore_command = '{fetch} %f %p || {fetch} %f.partial %p'");
    out.push_str("recovery_target_timeline = 'latest'\nrecovery_target_action = 'promote'\nhot_standby = off\n");
    match target {
        RestoreTarget::Latest => {}
        RestoreTarget::Time(t, None) => {
            let _ = writeln!(out, "recovery_target_time = '{}'", pg_time(*t));
        }
        // Inclusive (the default): stops right after that commit, which is in
        // the WAL; a time target would need a later commit to be reached.
        RestoreTarget::Time(_, Some(xid)) => {
            let _ = writeln!(out, "recovery_target_xid = '{xid}'");
        }
        RestoreTarget::Backup(_) => out.push_str("recovery_target = 'immediate'\n"),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postmaster_status_reads_the_status_line_of_a_fresh_lock_file() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("postmaster.pid");
        let before = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
        assert_eq!(postmaster_status(&path, before), PostmasterStatus::Starting, "no file yet");
        let head =
            "1\n/var/lib/postgresql/data\n1765526551\n5432\n/var/lib/postgresql/run\n10.96.2.16\n  5432001    0\n";
        for (status, want) in [
            ("starting", PostmasterStatus::Starting),
            ("stopping", PostmasterStatus::Starting),
            ("ready   ", PostmasterStatus::Accepting),
            ("standby ", PostmasterStatus::Accepting),
        ] {
            std::fs::write(&path, format!("{head}{status}\n")).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(postmaster_status(&path, before), want, "{status}");
        }
        // Seven lines only: the status is not written yet.
        std::fs::write(&path, head).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(postmaster_status(&path, before), PostmasterStatus::Starting);
        // A leftover of an earlier run does not count.
        std::fs::write(&path, format!("{head}ready\n")).unwrap_or_else(|e| panic!("{e}"));
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        assert_eq!(postmaster_status(&path, later), PostmasterStatus::Starting);
    }

    use crate::postgres::spec::parse_postgres_spec;
    use crate::postgres::spec::tests::{ENC_KEY, S3_SECRET, apps_sample, sample};

    #[test]
    fn the_planner_counts_on_three_quarters_of_the_limit() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !postgresql_conf(&spec, Ipv4Addr::LOCALHOST, 0).contains("effective_cache_size"),
            "absent: the settings'"
        );
        let mut v = sample();
        v["settings"]["effective_cache_size"] = serde_json::json!("192MB");
        v["resources"]["memory_max_bytes"] = serde_json::json!(2_147_483_648u64);
        let conf = postgresql_conf(&parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}")), Ipv4Addr::LOCALHOST, 0);
        // Later lines win: the limit's after the spec's; shared_buffers stays the spec's.
        assert!(conf.contains("effective_cache_size = '192MB'") && conf.contains("effective_cache_size = '1536MB'"));
        assert!(conf.find("effective_cache_size = '192MB'") < conf.find("effective_cache_size = '1536MB'"));
        assert!(conf.contains("shared_buffers = '32MB'"));
    }

    #[test]
    fn conf_and_hba() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        let conf = postgresql_conf(&spec, Ipv4Addr::new(10, 96, 7, 12), 0);
        assert!(conf.contains("listen_addresses = '10.96.7.12'"));
        assert!(conf.contains("shared_buffers = '32MB'"));
        assert!(conf.contains("max_connections = '20'"));
        // Platform tuning comes before the tenant's settings, which win.
        assert!(conf.contains("random_page_cost = 1.1\n"));
        assert!(conf.contains("reserved_connections = 1\n"));
        assert!(conf.find("random_page_cost") < conf.find("max_connections = '20'"));
        assert!(conf.find(BASE_CONF) < conf.find("random_page_cost"));
        // The image's preload stays, pg_prewarm joins it, after the base file.
        assert!(conf.contains("shared_preload_libraries = 'pg_stat_statements,pg_prewarm'\n"));
        assert!(conf.contains("pg_prewarm.autoprewarm = on\n"));
        assert!(conf.find(BASE_CONF) < conf.find("shared_preload_libraries"));
        let mut tiny = spec.clone();
        tiny.settings.insert("max_connections".into(), "5".into());
        assert!(!postgresql_conf(&tiny, Ipv4Addr::new(10, 96, 7, 12), 0).contains("reserved_connections"));
        assert!(conf.contains("wal-push %p"));
        assert!(conf.contains("archive_timeout = 60\n"), "pitr keeps a one-minute RPO");
        assert!(conf.contains("track_commit_timestamp = on\n"));
        let mut daily = spec.clone();
        if let Some(b) = daily.backup.as_mut() {
            b.mode = BackupMode::Daily;
        }
        let daily_conf = postgresql_conf(&daily, Ipv4Addr::new(10, 96, 7, 12), 0);
        assert!(daily_conf.contains("archive_timeout = 300\n"));
        assert!(!daily_conf.contains("track_commit_timestamp"));
        assert!(
            daily_conf.contains(
                "archive_command = '/usr/bin/env GOMEMLIMIT=48MiB GOMAXPROCS=1 /usr/local/bin/wal-g --config"
            )
        );
        assert!(conf.contains("archive_command = '/usr/local/bin/wal-g --config"), "paid unchanged");
        assert!(!conf.contains(S3_SECRET));
        let router: Ipv4Net = "10.90.0.3/32".parse().unwrap_or_else(|e| panic!("{e}"));
        let hba = pg_hba(&spec, &[router], &[router], false);
        assert!(hba.contains("host main all 10.90.0.3/32 scram-sha-256"));
        assert!(hba.find("host all postgres 0.0.0.0/0 reject") < hba.find("host main all"));
        let locked = pg_hba(&spec, &[router], &[router], true);
        assert!(!locked.contains("scram-sha-256"));
        assert!(locked.contains("host all platform 0.0.0.0/0 reject"));
    }

    /// Postgres uses the first matching line: `platform` meets its router
    /// lines and then its reject lines before any line for `all` users.
    #[test]
    fn hba_admits_the_data_api_logins_only_from_routers() {
        let router: Ipv4Net = "10.90.0.3/32".parse().unwrap_or_else(|e| panic!("{e}"));
        let app: Ipv4Net = "10.90.1.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        let hba = pg_hba(&spec, &[router, app], &[router], false);
        assert!(hba.contains("host main authenticator,oxa_service 10.90.0.3/32 scram-sha-256"));
        assert!(!hba.contains("authenticator,oxa_service 10.90.1.0/24"));
        let reject = hba.find("host all authenticator,oxa_service 0.0.0.0/0 reject");
        let general = hba.find("host main all");
        assert!(reject.is_some() && general.is_some() && reject < general, "{hba}");
        let locked = pg_hba(&spec, &[router], &[router], true);
        assert!(locked.contains("host all authenticator,oxa_service 0.0.0.0/0 reject"));
        assert!(!locked.contains("host main authenticator"));
    }

    /// The first matching line decides: an app's role into the database of its name, and nowhere else.
    #[test]
    fn hba_admits_an_app_to_its_own_database_only() {
        let router: Ipv4Net = "10.90.0.3/32".parse().unwrap_or_else(|e| panic!("{e}"));
        let hba = |v: serde_json::Value, locked: bool| {
            let spec = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
            pg_hba(&spec, &[router], &[router], locked)
        };
        let open = hba(apps_sample(serde_json::json!([])), false);
        let own = open.find("host sameuser /^a_[a-z0-9]{8}$ 10.90.0.3/32 scram-sha-256");
        let none = open.find("host all /^a_[a-z0-9]{8}$ 0.0.0.0/0 reject");
        let main = open.find("host main all 10.90.0.3/32 scram-sha-256");
        assert!(own.is_some() && own < none && none < main, "{open}");
        let locked = hba(apps_sample(serde_json::json!([])), true);
        assert!(!locked.contains("scram-sha-256") && locked.contains("host all /^a_[a-z0-9]{8}$ ::/0 reject"));
        assert!(!hba(sample(), false).contains("a_["), "a project's file stays as it was");
    }

    #[test]
    fn who_owns_a_database_may_use_the_rest_of_contrib() {
        let conf = |v: serde_json::Value| {
            let spec = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
            postgresql_conf(&spec, Ipv4Addr::new(10, 96, 7, 12), 0)
        };
        let line = "extension_control_path = '$system:/usr/local/share/oxarium/apps'\n";
        assert!(conf(apps_sample(serde_json::json!([]))).contains(line));
        assert!(conf(sample()).contains(line));
        let mut shared = sample();
        shared["kind"] = serde_json::json!("workspace");
        shared["workspace"] = serde_json::json!({ "projects": [] });
        assert!(!conf(shared).contains("extension_control_path"));
    }

    #[test]
    fn one_statement_of_an_app_does_not_fill_the_disk() {
        let gb = 1_000_000_000;
        for (room, mib) in
            [(2 << 30, 128), (20 * gb, 1024), (40 * gb, 1024), (80 * gb, 1907), (160 * gb, 3814), (2000 * gb, 5120)]
        {
            assert_eq!(app_temp_file_mib(room), mib, "{room}");
        }
        let conf = |mut v: serde_json::Value, quota: u64, disk: u64| {
            v["volume"]["quota_bytes"] = serde_json::json!(quota);
            let spec = parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"));
            postgresql_conf(&spec, Ipv4Addr::LOCALHOST, disk)
        };
        let apps = || apps_sample(serde_json::json!([]));
        // The smaller of the disk and the quota; the quota alone when the disk is not known.
        assert!(conf(apps(), 64 << 40, 80 * gb).contains("temp_file_limit = '1907MB'\n"));
        assert!(conf(apps(), 2 << 30, 80 * gb).contains("temp_file_limit = '128MB'\n"));
        assert!(conf(apps(), 64 << 40, 0).contains("temp_file_limit = '5120MB'\n"));
        assert!(!conf(sample(), 2 << 30, 80 * gb).contains("temp_file_limit"), "a project's file stays as it was");
    }

    #[test]
    fn only_a_copy_that_is_checked_has_a_reader() {
        let mut v = sample();
        let files = |v: &serde_json::Value| {
            let spec = parse_postgres_spec(v).unwrap_or_else(|e| panic!("{e}"));
            (pg_hba(&spec, &[], &[], false), pg_ident(&spec))
        };
        let (hba, ident) = files(&v);
        assert!(!hba.contains(READER) && !ident.contains(READER));
        v["init"] = serde_json::json!({ "mode": "verify", "from_prefix": "databases/x/", "target": "latest" });
        let (hba, ident) = files(&v);
        assert!(hba.contains("local all oxarium_reader peer map=oxarium\nlocal all all reject\n"), "{hba}");
        assert!(!hba.lines().any(|l| l.starts_with("host") && l.contains(READER)), "over the socket only");
        assert!(ident.ends_with("\noxarium root oxarium_reader\n"), "{ident}");
    }

    #[test]
    fn dumps_are_made_over_the_socket_of_an_apps_instance() {
        let files = |v: &serde_json::Value| {
            let spec = parse_postgres_spec(v).unwrap_or_else(|e| panic!("{e}"));
            (pg_hba(&spec, &[], &["10.96.0.1/32".parse().unwrap_or_else(|e| panic!("{e}"))], false), pg_ident(&spec))
        };
        let (hba, ident) = files(&sample());
        assert!(!hba.contains(DUMPS) && !ident.contains(DUMPS) && !ident.contains("a_"));
        let (hba, ident) = files(&apps_sample(serde_json::json!([])));
        let rules = "local all postgres peer map=oxarium\nlocal all oxarium_dump peer map=oxarium\n\
             local sameuser /^a_[a-z0-9]{8}$ peer map=oxarium\nlocal all all reject\n";
        assert!(hba.contains(rules), "{hba}");
        assert!(!hba.lines().any(|l| l.starts_with("host") && l.contains(DUMPS)), "over the socket only");
        let who = "\noxarium root oxarium_dump\noxarium postgres oxarium_dump\noxarium postgres /^a_[a-z0-9]{8}$\n";
        assert!(ident.ends_with(who), "{ident}");
    }

    #[test]
    fn hba_admits_platform_only_from_routers() {
        let net = |s: &str| -> Ipv4Net { s.parse().unwrap_or_else(|e| panic!("{e}")) };
        let routers = [net("10.90.0.3/32"), net("10.96.0.1/32")];
        let allow = [net("10.90.0.3/32"), net("10.96.0.1/32"), net("10.90.0.0/16")];
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        let hba = pg_hba(&spec, &allow, &routers, false);
        let first_platform = |addr: &str| -> Option<String> {
            hba.lines()
                .filter(|l| l.starts_with("host "))
                .find(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    let user_matches = f[2] == "platform" || f[2] == "all";
                    let ip: Ipv4Addr = addr.parse().unwrap_or_else(|e| panic!("{e}"));
                    let net_matches = f[3].parse::<Ipv4Net>().is_ok_and(|n| n.contains(ip));
                    user_matches && net_matches
                })
                .map(str::to_owned)
        };
        assert_eq!(first_platform("10.90.0.3").as_deref(), Some("host main platform 10.90.0.3/32 scram-sha-256"));
        assert_eq!(first_platform("10.96.0.1").as_deref(), Some("host main platform 10.96.0.1/32 scram-sha-256"));
        // Another address that `allow` admits for tenant roles: refused.
        assert_eq!(first_platform("10.90.4.4").as_deref(), Some("host all platform 0.0.0.0/0 reject"));
        assert!(
            hba.find("host all platform 0.0.0.0/0 reject") < hba.find("host main all 10.90.0.0/16"),
            "the platform reject precedes the tenant lines"
        );
        // Tenant roles still reach `main` from `allow`.
        assert!(hba.contains("host main all 10.90.0.0/16 scram-sha-256"));
    }

    #[test]
    fn walg_and_restore_files() {
        let spec = parse_postgres_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        let backup = spec.backup.as_ref().unwrap_or_else(|| panic!("backup"));
        let json: serde_json::Value =
            serde_json::from_str(&walg_config(backup, &backup.storage.prefix)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(json["WALG_S3_PREFIX"], "s3://oxarium-backups/databases/0193aaaa-bbbb-7ccc-8ddd-000000000001");
        let place = backup_place(&backup.storage);
        assert_eq!(configured_place(&json.to_string()), Some(place.clone()));
        let mut elsewhere = backup.storage.clone();
        elsewhere.secret_access_key = crate::secret::Secret::new("other".to_owned());
        assert_eq!(backup_place(&elsewhere), place, "a new key is no new place");
        elsewhere.bucket = "other".into();
        assert_ne!(backup_place(&elsewhere), place);
        assert_eq!(configured_place("{}"), None);
        assert_eq!(json["AWS_SECRET_ACCESS_KEY"], S3_SECRET);
        assert_eq!(json["WALG_LIBSODIUM_KEY"], ENC_KEY);
        assert_eq!(json["WALG_UPLOAD_CONCURRENCY"], "4");
        assert_eq!(json["PGDATABASE"], "template1", "new clusters have no `postgres` database");
        let mut daily = backup.clone();
        daily.mode = BackupMode::Daily;
        let json: serde_json::Value =
            serde_json::from_str(&walg_config(&daily, &daily.storage.prefix)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(json["WALG_UPLOAD_CONCURRENCY"], "1");
        let t = OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            restore_conf(&RestoreTarget::Time(t, None))
                .contains("recovery_target_time = '2025-12-06 05:46:40.000000+00'")
        );
        assert!(restore_conf(&RestoreTarget::Backup("base_x".into())).contains("recovery_target = 'immediate'"));
        // The last commit by its xid: no later commit is needed to reach it.
        let late = restore_conf(&RestoreTarget::Time(t, Some(760)));
        assert!(late.contains("recovery_target_xid = '760'\n") && !late.contains("recovery_target_time ="), "{late}");
        // A smaller tier than the source's must not abort the replay.
        assert!(restore_conf(&RestoreTarget::Latest).contains("hot_standby = off\n"));
        assert!(
            restore_conf(&RestoreTarget::Latest).contains(
                "restore_command = '/usr/local/bin/wal-g --config /var/lib/postgresql/secrets/walg-restore.json \
                 wal-fetch %f %p || /usr/local/bin/wal-g --config /var/lib/postgresql/secrets/walg-restore.json \
                 wal-fetch %f.partial %p'\n"
            ),
            "a segment never archived in full comes from the shipped partial"
        );
        let env = bootstrap_env(
            &InitSpec::Restore {
                from_prefix: "databases/x/".into(),
                target: RestoreTarget::Time(t, None),
                verify: false,
                dump: None,
            },
            Some(1),
        );
        assert!(env.contains("OXARIUM_RESTORE_BEFORE='1765000000'"));
        let by_xid = bootstrap_env(
            &InitSpec::Restore {
                from_prefix: "databases/x/".into(),
                target: RestoreTarget::Time(t, Some(760)),
                verify: false,
                dump: None,
            },
            Some(1),
        );
        assert_eq!(by_xid, env, "the time still chooses the base backup");
        assert!(!env.contains("SEGSIZE"), "a restore keeps its source's segment size");
        assert_eq!(bootstrap_env(&InitSpec::New, Some(1)), "OXARIUM_INIT_MODE='new'\nOXARIUM_WAL_SEGSIZE_MIB='1'\n");
        assert_eq!(bootstrap_env(&InitSpec::New, None), "OXARIUM_INIT_MODE='new'\n");
    }

    #[test]
    fn new_clusters_get_4_mib_segments_and_pitr_the_default() {
        let segment = |mode: Option<&str>| {
            let mut v = sample();
            match mode {
                Some(m) => v["backup"]["mode"] = serde_json::json!(m),
                None => {
                    if let Some(o) = v.as_object_mut() {
                        o.remove("backup");
                    }
                }
            }
            new_wal_segment_mib(&parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}")))
        };
        assert_eq!(segment(Some("pitr")), None, "PITR keeps Postgres' 16 MiB");
        assert_eq!(segment(Some("daily")), Some(4));
        assert_eq!(segment(None), Some(4), "the free tier, without backups");
        let largest = segment(Some("daily")).unwrap_or(16).max(16);
        assert!(u64::from(largest) * 2 <= crate::postgres::spec::WAL_SIZE_MIN_MB);
    }

    #[test]
    fn walg_follows_the_clusters_segment_size() {
        assert_eq!(walg_segment_env("1\n").as_deref(), Some("WALG_PG_WAL_SIZE=1"));
        assert_eq!(walg_segment_env("16").as_deref(), Some("WALG_PG_WAL_SIZE=16"));
        for bad in ["", "0", "3", "x", "2048"] {
            assert_eq!(walg_segment_env(bad), None, "{bad:?}");
        }
    }
}
