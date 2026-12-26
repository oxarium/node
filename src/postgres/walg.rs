//! WAL-G commands run inside a Postgres container, and parsing of their
//! output. Arguments are fixed strings; nothing from the control plane is
//! passed on a command line (credentials live in the 0600 config file).

use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use time::OffsetDateTime;

use super::files::{MOUNT, PG_GID, PG_UID, PGDATA, WALG, WALG_CONFIG, walg_env};
use super::spec::BackupMode;
use crate::protocol::types::BackupReport;
use crate::runtime::ExecRequest;

const MAX_OUTPUT: usize = 256 * 1024;

/// The environment of a program started in the container: it gets none of the image's, not even
/// `PATH`.
pub const EXEC_ENV: [&str; 3] =
    ["PATH=/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/18/bin", "HOME=/tmp", "TMPDIR=/tmp"];

fn exec(mode: BackupMode, args: &[&str], timeout: Duration) -> ExecRequest {
    let mut argv = vec![WALG.to_owned(), "--config".to_owned(), WALG_CONFIG.to_owned()];
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    let mut env = EXEC_ENV.map(str::to_owned).to_vec();
    env.extend(walg_env(mode).iter().map(|v| (*v).to_owned()));
    ExecRequest { args: argv, env, uid: PG_UID, gid: PG_GID, cwd: "/tmp".to_owned(), timeout, max_output: MAX_OUTPUT }
}

/// User data stored with every base backup: the CPU architecture that
/// wrote the data files. A cluster restored on another architecture can
/// misread `char`-dependent indexes (pg_trgm), so restores and moves stay on
/// the lineage's architecture.
pub fn backup_user_data() -> String {
    serde_json::json!({ "arch": std::env::consts::ARCH }).to_string()
}

/// Bytes per second a base backup may read from disk and send (#38); 0 is
/// no limit. WAL archiving is never limited: slow WAL fills the tenant disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimits {
    pub disk: u64,
    pub network: u64,
}

pub fn backup_push(mode: BackupMode, limits: RateLimits) -> ExecRequest {
    let user_data = backup_user_data();
    let mut request =
        exec(mode, &["backup-push", PGDATA, "--add-user-data", &user_data], Duration::from_secs(6 * 3600));
    if limits.disk > 0 {
        request.env.push(format!("WALG_DISK_RATE_LIMIT={}", limits.disk));
    }
    if limits.network > 0 {
        request.env.push(format!("WALG_NETWORK_RATE_LIMIT={}", limits.network));
    }
    request
}

/// Ships the flushed part of the WAL segment being written (RPO of paid
/// databases, database.md): its first `offset` bytes, zero-padded to the
/// segment size, pushed as `<file>.partial` (overwriting the previous one;
/// the zeros compress to nothing). A restore falls back to it when the
/// segment was never archived in full ([`super::files::restore_conf`]). The
/// copy lives on the volume, outside `PGDATA`, and is removed afterwards.
/// The arguments come from the server itself and are checked by
/// [`wal_position`].
pub fn wal_tail_push(mode: BackupMode, at: &WalPosition) -> ExecRequest {
    let script = format!(
        "set -eu\n\
         d={MOUNT}/state/wal-tail\n\
         rm -rf \"$d\"; mkdir -m 700 \"$d\"\n\
         head -c \"$2\" \"{PGDATA}/pg_wal/$1\" > \"$d/$1.partial\"\n\
         truncate -s \"$3\" \"$d/$1.partial\"\n\
         st=0; {WALG} --config {WALG_CONFIG} wal-push \"$d/$1.partial\" || st=$?\n\
         rm -rf \"$d\"\n\
         exit $st\n"
    );
    let mut request = exec(mode, &[], Duration::from_secs(60));
    // The archive refuses to overwrite WAL (walg.json); the partial copy is
    // meant to be replaced by its longer self. One file: no parallel scan of
    // an `archive_status` directory it does not have.
    request.env.push("WALG_PREVENT_WAL_OVERWRITE=false".to_owned());
    request.env.push("WALG_UPLOAD_CONCURRENCY=1".to_owned());
    request.args = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        script,
        "wal-tail".to_owned(),
        at.file.clone(),
        at.offset.to_string(),
        at.segment_bytes.to_string(),
    ];
    request
}

/// Where the server has flushed WAL to: the segment file, the offset in it
/// and the segment size ([`super::sql::WAL_POSITION`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalPosition {
    pub file: String,
    pub offset: u64,
    pub segment_bytes: u64,
}

/// Checks a `WAL_POSITION` row: a 24-hex-digit segment name and an offset
/// inside a segment of 1 MiB to 1 GiB (a power of two). `None` at the very
/// start of a segment (nothing to ship) or for anything else.
pub fn wal_position(file: Option<&str>, offset: Option<&str>, size: Option<&str>) -> Option<WalPosition> {
    let file = file?;
    let offset: u64 = offset?.parse().ok()?;
    let segment_bytes: u64 = size?.parse().ok()?;
    let name_ok = file.len() == 24 && file.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    let size_ok = segment_bytes.is_power_of_two() && ((1 << 20)..=(1 << 30)).contains(&segment_bytes);
    (name_ok && size_ok && offset > 0 && offset < segment_bytes).then(|| WalPosition {
        file: file.to_owned(),
        offset,
        segment_bytes,
    })
}

/// A WAL position (`pg_lsn` text, `X/Y` in hex) as a byte offset.
pub fn parse_lsn(text: &str) -> Option<u64> {
    let (hi, lo) = text.trim().split_once('/')?;
    let (hi, lo) = (u64::from_str_radix(hi, 16).ok()?, u64::from_str_radix(lo, 16).ok()?);
    (hi <= u64::from(u32::MAX) && lo <= u64::from(u32::MAX)).then_some((hi << 32) | lo)
}

/// The WAL position at the end of an archived segment (`pg_stat_archiver`'s
/// `last_archived_wal`), when it is a segment of timeline `timeline` (the
/// archiver also reports history, backup-label and `.partial` files).
pub fn archived_end(name: &str, timeline: &str, segment_bytes: u64) -> Option<u64> {
    let hex = name.len() == 24 && name.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    if !hex || &name[..8] != timeline || !segment_bytes.is_power_of_two() || segment_bytes == 0 {
        return None;
    }
    let log = u64::from_str_radix(&name[8..16], 16).ok()?;
    let seg = u64::from_str_radix(&name[16..24], 16).ok()?;
    let per_log = (1u64 << 32) / segment_bytes;
    (seg < per_log).then(|| log.checked_mul(per_log)?.checked_add(seg + 1)?.checked_mul(segment_bytes)).flatten()
}

/// Whether WAL stored up to `stored` holds everything before `need` (an
/// insert position): equal or past it, or short of it by only the header of
/// a new page (the insert position skips it; no record lives there).
pub fn wal_covers(stored: u64, need: u64) -> bool {
    const PAGE: u64 = 8192;
    const LONG_PAGE_HEADER: u64 = 40;
    need <= stored || (stored.is_multiple_of(PAGE) && need - stored <= LONG_PAGE_HEADER)
}

pub fn backup_list(mode: BackupMode) -> ExecRequest {
    exec(mode, &["backup-list", "--json", "--detail"], Duration::from_secs(120))
}

pub fn delete_retain(mode: BackupMode, retain_full: u32) -> ExecRequest {
    let n = retain_full.to_string();
    exec(mode, &["delete", "retain", "FULL", &n, "--confirm"], Duration::from_secs(600))
}

/// Deletes what is stored of one base backup (one that never ended: retention leaves its parts).
pub fn remove_backup(mode: BackupMode, name: &str) -> ExecRequest {
    exec(mode, &["st", "rm", &format!("basebackups_005/{name}/")], Duration::from_secs(600))
}

/// The base backup a `backup-push` began, from its output.
pub fn started_backup(output: &str) -> Option<String> {
    let name = output.split("Started backup with name ").nth(1)?.split_whitespace().next()?;
    super::spec::valid_backup_name(name).then(|| name.to_owned())
}

/// Whether WAL-G failed because the storage has no room: S3's code for it, as the AWS SDK prints it
/// (`StatusCode: 507, …, api error InsufficientStorage: …`).
pub fn refused_for_room(output: &str) -> bool {
    output.contains("api error InsufficientStorage")
}

#[derive(Deserialize)]
struct RawBackup<'a> {
    backup_name: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    start_time: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    finish_time: Option<OffsetDateTime>,
    #[serde(default)]
    compressed_size: Option<u64>,
    #[serde(default)]
    uncompressed_size: Option<u64>,
    /// Any JSON: as it stands in the list.
    #[serde(default, borrow)]
    user_data: Option<&'a RawValue>,
}

/// The one member of a backup's user data that is used.
#[derive(Deserialize)]
struct UserData {
    arch: String,
}

/// The architecture recorded in a backup's user data (`None` for backups
/// taken before it was recorded, or anything that is not a plain name).
fn recorded_arch(user_data: Option<&RawValue>) -> Option<String> {
    let UserData { arch } = serde_json::from_str(user_data?.get()).ok()?;
    let plain = !arch.is_empty() && arch.len() <= 32 && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    plain.then_some(arch)
}

/// `backup-list --json --detail` → newest first, at most `limit`.
/// WAL-G prints `null` or nothing when the prefix holds no backup.
pub fn parse_backup_list(stdout: &str, limit: usize) -> Result<Vec<BackupReport>, String> {
    let text = stdout.trim();
    if text.is_empty() || text == "null" {
        return Ok(Vec::new());
    }
    let raw: Vec<RawBackup<'_>> = serde_json::from_str(text).map_err(|e| format!("backup-list: {e}"))?;
    let mut out: Vec<BackupReport> = raw
        .into_iter()
        .filter(|b| super::spec::valid_backup_name(&b.backup_name))
        .filter_map(|b| {
            let arch = recorded_arch(b.user_data);
            Some(BackupReport {
                arch,
                name: b.backup_name,
                started_at: b.start_time?,
                finished_at: b.finish_time?,
                size_bytes: b.compressed_size.or(b.uncompressed_size).unwrap_or(0),
            })
        })
        .collect();
    out.sort_by(|a, b| b.finished_at.cmp(&a.finished_at).then_with(|| b.name.cmp(&a.name)));
    out.truncate(limit);
    Ok(out)
}

/// The last lines of a tool's output with every secret replaced, for an
/// error message.
pub fn redact_tail(text: &str, secrets: &[&str], max_chars: usize) -> String {
    let mut clean = text.to_owned();
    for s in secrets.iter().filter(|s| s.len() >= 4) {
        clean = clean.replace(s, "<redacted>");
    }
    let lines: Vec<&str> = clean.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = lines[lines.len().saturating_sub(3)..].join(" | ");
    let chars: Vec<char> = tail.chars().collect();
    chars[chars.len().saturating_sub(max_chars)..].iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_positions_and_the_tail_push() {
        let mib16 = Some("16777216");
        let at = wal_position(Some("00000001000000000000002A"), Some("8192"), mib16);
        assert_eq!(
            at,
            Some(WalPosition { file: "00000001000000000000002A".into(), offset: 8192, segment_bytes: 16_777_216 })
        );
        assert!(wal_position(Some("00000001000000000000002A"), Some("0"), mib16).is_none(), "nothing written yet");
        assert!(wal_position(Some("00000001000000000000002A"), Some("16777216"), mib16).is_none());
        assert!(wal_position(Some("0000000100000000000002a"), Some("1"), mib16).is_none(), "23 digits");
        assert!(wal_position(Some("00000001000000000000002a"), Some("1"), mib16).is_none(), "lower case");
        assert!(wal_position(Some("../../etc/passwd/000000000"), Some("1"), mib16).is_none());
        assert!(wal_position(Some("00000001000000000000002A"), Some("1"), Some("1000")).is_none());
        assert!(wal_position(Some("00000001000000000000002A"), None, mib16).is_none());
        let Some(at) = at else { panic!("position") };
        let r = wal_tail_push(BackupMode::Pitr, &at);
        assert_eq!(r.args[..2], ["/bin/sh".to_owned(), "-c".to_owned()]);
        assert_eq!(r.args[3..], ["wal-tail", "00000001000000000000002A", "8192", "16777216"].map(str::to_owned));
        let script = &r.args[2];
        assert!(script.contains("head -c \"$2\" \"/var/lib/postgresql/data/pg_wal/$1\""), "{script}");
        assert!(script.contains("wal-push \"$d/$1.partial\""), "{script}");
        assert!(script.contains("d=/var/lib/postgresql/state/wal-tail"), "on the volume, outside PGDATA");
        assert!(!script.contains("00000001000000000000002A"), "values only as arguments");
        assert_eq!((r.uid, r.gid), (PG_UID, PG_GID));
        assert!(r.env.contains(&"WALG_PREVENT_WAL_OVERWRITE=false".to_owned()), "replaces its own last copy");
        assert!(r.env.contains(&"WALG_UPLOAD_CONCURRENCY=1".to_owned()));
    }

    #[test]
    fn backup_list_parsing() {
        let out = r#"[
          {"backup_name":"base_000000010000000000000002","time":"2026-12-11T10:00:05Z","wal_file_name":"000000010000000000000002",
           "start_time":"2026-12-11T10:00:00.123456Z","finish_time":"2026-12-11T10:00:05.5Z","compressed_size":4194304,"uncompressed_size":30000000},
          {"backup_name":"base_000000010000000000000009","start_time":"2026-12-11T11:00:00Z","finish_time":"2026-12-11T11:00:02Z","compressed_size":10},
          {"backup_name":"bad name; rm","start_time":"2026-12-11T11:00:00Z","finish_time":"2026-12-11T11:00:02Z"}
        ]"#;
        let list = parse_backup_list(out, 10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "base_000000010000000000000009");
        assert_eq!(list[1].size_bytes, 4_194_304);
        assert_eq!(list[0].arch, None, "taken before the architecture was recorded");
        assert_eq!(parse_backup_list(out, 1).map(|l| l.len()), Ok(1));
        assert_eq!(parse_backup_list("null\n", 5), Ok(vec![]));
        assert!(parse_backup_list("garbage", 5).is_err());
    }

    #[test]
    fn backups_carry_their_architecture() {
        let push = backup_push(BackupMode::Pitr, RateLimits { disk: 0, network: 0 });
        let at = push.args.iter().position(|a| a == "--add-user-data").unwrap_or_else(|| panic!("no user data"));
        let data: serde_json::Value = serde_json::from_str(&push.args[at + 1]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(data["arch"], std::env::consts::ARCH);
        let out = r#"[{"backup_name":"base_000000010000000000000002","start_time":"2026-12-11T10:00:00Z",
            "finish_time":"2026-12-11T10:00:05Z","user_data":{"arch":"aarch64"}},
           {"backup_name":"base_000000010000000000000003","start_time":"2026-12-11T11:00:00Z",
            "finish_time":"2026-12-11T11:00:05Z","user_data":{"arch":"x86_64; rm -rf"}}]"#;
        let list = parse_backup_list(out, 5).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(list[1].arch.as_deref(), Some("aarch64"));
        assert_eq!(list[0].arch, None, "not a plain name");
    }

    #[test]
    fn redaction() {
        let text = "INFO start\nERROR: access denied for key s3-secret-1234 at endpoint\n";
        let r = redact_tail(text, &["s3-secret-1234"], 200);
        assert!(!r.contains("s3-secret-1234") && r.contains("<redacted>"));
        assert!(redact_tail(&"x".repeat(1000), &[], 50).len() == 50);
    }

    #[test]
    fn commands_are_fixed() {
        let r = delete_retain(BackupMode::Pitr, 7);
        assert_eq!(r.args[3..], ["delete", "retain", "FULL", "7", "--confirm"]);
        assert_eq!((r.uid, r.gid), (999, 999));
        assert!(!r.env.iter().any(|v| v.starts_with("GOMEMLIMIT=")));
        let free = backup_push(BackupMode::Daily, RateLimits { disk: 0, network: 0 });
        assert!(free.env.contains(&"GOMEMLIMIT=48MiB".to_owned()) && free.env.contains(&"GOMAXPROCS=1".to_owned()));
        assert!(!free.env.iter().any(|v| v.contains("RATE_LIMIT")), "0 is no limit");
        let limited = backup_push(BackupMode::Pitr, RateLimits { disk: 64 << 20, network: 32 << 20 });
        assert!(limited.env.contains(&"WALG_DISK_RATE_LIMIT=67108864".to_owned()));
        assert!(limited.env.contains(&"WALG_NETWORK_RATE_LIMIT=33554432".to_owned()));
        assert!(!delete_retain(BackupMode::Pitr, 7).env.iter().any(|v| v.contains("RATE_LIMIT")));
    }

    #[test]
    fn a_storage_without_room_is_told_apart() {
        let refused = "ERROR: failed to upload 'base_x/tar_partitions/part_1.tar.lz4': operation error S3: PutObject, \
                       https response error StatusCode: 507, RequestID: 1, HostID: , api error InsufficientStorage: no room";
        assert!(refused_for_room(refused));
        let name = "base_000000010000000000000004";
        let began = format!("INFO: 2026/12/24 Started backup with name {name} at LSN 0/4000028\nINFO: Walking ...\n");
        assert_eq!(started_backup(&began).as_deref(), Some(name));
        assert_eq!(remove_backup(BackupMode::Daily, name).args[3..], ["st", "rm", &format!("basebackups_005/{name}/")]);
        for none in ["", refused, "Started backup with name ", "Started backup with name ../wal_005 at LSN 0/1"] {
            assert_eq!(started_backup(none), None, "{none}");
        }
        for other in ["", "StatusCode: 403, api error AccessDenied: no", "no space left on device"] {
            assert!(!refused_for_room(other), "{other}");
        }
    }

    #[test]
    fn lsn_and_archived_segment_positions() {
        assert_eq!(parse_lsn("0/3001EF0"), Some(0x3001EF0));
        assert_eq!(parse_lsn("1/0"), Some(1 << 32));
        assert_eq!(parse_lsn("x/0"), None);
        assert_eq!(parse_lsn("16"), None);
        // 16 MiB segments: segment 3 of log 0 ends at 0/4000000.
        assert_eq!(archived_end("000000010000000000000003", "00000001", 16 << 20), Some(0x400_0000));
        // 1 MiB segments: 4096 per log; log 1, segment 0 ends at 1/100000.
        assert_eq!(archived_end("000000020000000100000000", "00000002", 1 << 20), Some((1 << 32) + (1 << 20)));
        assert_eq!(archived_end("000000010000000000000003", "00000002", 16 << 20), None, "another timeline");
        assert_eq!(archived_end("00000002.history", "00000002", 16 << 20), None);
        assert_eq!(archived_end("000000010000000000000003.partial", "00000001", 16 << 20), None);
        assert_eq!(archived_end("000000010000000000000100", "00000001", 16 << 20), None, "past the log's segments");
        assert!(wal_covers(100, 100) && wal_covers(200, 100));
        assert!(!wal_covers(100, 101));
        // The insert position skips a new page's header.
        assert!(wal_covers(8192, 8192 + 24) && wal_covers(8192 * 3, 8192 * 3 + 40));
        assert!(!wal_covers(8192, 8192 + 41) && !wal_covers(8000, 8024));
    }
}
