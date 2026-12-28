//! Storage drivers: persistent volumes of `postgres` instances and of apps.
//!
//! * [`dir::DirStorage`]: one directory per volume; usage is measured by
//!   walking the tree and the quota is enforced by the Postgres supervisor
//!   (read-only database when over quota, see `database.md`).
//! * [`zfs::ZfsStorage`]: one dataset per volume (`compression=zstd`,
//!   `recordsize=16k`, `quota`), mounted at the same path a `dir` volume
//!   would have, so everything above the driver is identical.
//!
//! A volume directory belongs to the agent (root, 0700). Workloads only ever
//! see a subdirectory of it (`pg/` for Postgres, `data/` for apps); `volume.json`
//! next to it records the quota and the owning instance and is out of their reach.

pub mod app;
pub mod dir;
pub mod disk;
pub mod tree;
pub mod zfs;

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageError(pub String);

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StorageError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub id: String,
    pub path: PathBuf,
    pub used_bytes: u64,
    /// So many names were looked at to measure that. 0 where the file system knows it.
    pub names: u64,
    pub quota_bytes: Option<u64>,
    /// Instance the volume was prepared for (from `volume.json`).
    pub instance_id: Option<String>,
}

/// `volume.json` in the volume directory.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeMeta {
    pub quota_bytes: Option<u64>,
    pub instance_id: Option<String>,
    /// An app's volume: any number of its instances mount it, and it has no quota.
    #[serde(default)]
    pub app: bool,
    /// It is being filled from a backup, and no container gets it before that is done
    /// ([`app::begin_restore`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restoring: bool,
}

pub const META_FILE: &str = "volume.json";
/// Beside the volumes, under a name that none of them can have: what the backups of the apps' disks
/// need on the same file system.
const BACKUPS: &str = ".backups";

pub trait StorageDriver: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    /// Whether the filesystem itself enforces the quota (`zfs`).
    fn enforces_quota(&self) -> bool;

    /// Creates the volume if missing (or updates its quota) and returns
    /// its directory.
    fn prepare(
        &self,
        volume_id: &str,
        quota_bytes: u64,
        instance_id: &str,
    ) -> impl Future<Output = Result<VolumeInfo, StorageError>> + Send;

    /// Creates an app's volume if missing and returns its directory. Its usage is not measured
    /// here: that takes the longer the more files the app has.
    fn prepare_app(&self, volume_id: &str) -> impl Future<Output = Result<PathBuf, StorageError>> + Send;

    /// Deletes the volume and its data. Idempotent.
    fn remove(&self, volume_id: &str) -> impl Future<Output = Result<(), StorageError>> + Send;

    /// Every volume with its usage, without those of [`Self::list_apps`].
    fn list(&self) -> impl Future<Output = Result<Vec<VolumeInfo>, StorageError>> + Send;

    /// The apps' volumes, for a driver that has to go through their files to measure them: an app
    /// can have millions of them, and the databases' quotas do not wait for that. Those that are
    /// `known` keep what is said there.
    fn list_apps(&self, _known: Vec<VolumeInfo>) -> impl Future<Output = Result<Vec<VolumeInfo>, StorageError>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Where the volume is (or would be) mounted.
    fn path(&self, volume_id: &str) -> PathBuf;

    /// Size and room left of the file system (or pool) that holds the volumes; `None` when it
    /// cannot be measured.
    fn space(&self) -> impl Future<Output = Option<DiskSpace>> + Send {
        async { None }
    }
}

/// The file system of the volumes, measured once per node and tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskSpace {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

const GIB: u64 = 1 << 30;

/// Room kept free so that Postgres never runs out of room for its WAL (autovacuum writes WAL
/// too): 5 % of the file system, at least 1 GiB, at most 10 GiB (fleet-protocol.md "A disk that
/// is almost full stops writes before Postgres does").
pub fn disk_reserve(total_bytes: u64) -> u64 {
    (total_bytes / 20).clamp(GIB, 10 * GIB)
}

/// How much one app may have in its `/tmp`: an eighth of the file system, so that no app fills it with that alone.
pub fn tmp_limit(total_bytes: u64) -> u64 {
    (total_bytes / 8).max(GIB)
}

/// Whether the databases are read-only for the disk: on below the reserve, off again from one
/// and a half times it.
pub fn disk_short(space: DiskSpace, was_short: bool) -> bool {
    let reserve = disk_reserve(space.total_bytes);
    let threshold = if was_short { reserve + reserve / 2 } else { reserve };
    space.available_bytes < threshold
}

/// Close to [`disk_short`]: on below twice the reserve, off again from two and a half times it.
/// The databases warn (`disk_high`, the only warning when they have no quota), and the room is
/// measured every few seconds.
pub fn disk_close(space: DiskSpace, was_close: bool) -> bool {
    let reserve = disk_reserve(space.total_bytes);
    let threshold = if was_close { reserve.saturating_mul(5) / 2 } else { reserve.saturating_mul(2) };
    space.available_bytes < threshold
}

/// Volume ids become path components and dataset names:
/// `[a-z0-9][a-z0-9-]{0,62}`.
pub fn valid_volume_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub(crate) fn read_meta(dir: &Path) -> VolumeMeta {
    std::fs::read(dir.join(META_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Writes `volume.json`. A volume stays what it was made for: no app gets a database's files, and
/// no database those that an app wrote.
pub(crate) fn write_meta(dir: &Path, meta: &VolumeMeta) -> Result<(), StorageError> {
    let current = read_meta(dir);
    if current == *meta {
        return Ok(());
    }
    if current.app != meta.app && current != VolumeMeta::default() {
        return Err(StorageError(format!("it is {} volume", if current.app { "an app's" } else { "a database's" })));
    }
    if current.restoring {
        return Err(StorageError("its files are not all back from the backup yet".to_owned()));
    }
    let bytes = serde_json::to_vec(meta).map_err(|e| StorageError(e.to_string()))?;
    crate::state::write_atomic(&dir.join(META_FILE), &bytes).map_err(|e| StorageError(format!("volume.json: {e}")))
}

/// The configured driver (chosen at start-up).
pub enum AnyStorage {
    Dir(dir::DirStorage),
    Zfs(zfs::ZfsStorage<zfs::SystemZfs>),
}

impl AnyStorage {
    pub fn backups_dir(&self) -> PathBuf {
        self.path(BACKUPS)
    }
}

impl StorageDriver for AnyStorage {
    fn name(&self) -> &'static str {
        match self {
            Self::Dir(d) => d.name(),
            Self::Zfs(z) => z.name(),
        }
    }

    fn enforces_quota(&self) -> bool {
        match self {
            Self::Dir(d) => d.enforces_quota(),
            Self::Zfs(z) => z.enforces_quota(),
        }
    }

    async fn prepare(&self, volume_id: &str, quota_bytes: u64, instance_id: &str) -> Result<VolumeInfo, StorageError> {
        match self {
            Self::Dir(d) => d.prepare(volume_id, quota_bytes, instance_id).await,
            Self::Zfs(z) => z.prepare(volume_id, quota_bytes, instance_id).await,
        }
    }

    async fn prepare_app(&self, volume_id: &str) -> Result<PathBuf, StorageError> {
        match self {
            Self::Dir(d) => d.prepare_app(volume_id).await,
            Self::Zfs(z) => z.prepare_app(volume_id).await,
        }
    }

    async fn remove(&self, volume_id: &str) -> Result<(), StorageError> {
        match self {
            Self::Dir(d) => d.remove(volume_id).await,
            Self::Zfs(z) => z.remove(volume_id).await,
        }
    }

    async fn list(&self) -> Result<Vec<VolumeInfo>, StorageError> {
        match self {
            Self::Dir(d) => d.list().await,
            Self::Zfs(z) => z.list().await,
        }
    }

    async fn list_apps(&self, known: Vec<VolumeInfo>) -> Result<Vec<VolumeInfo>, StorageError> {
        match self {
            Self::Dir(d) => d.list_apps(known).await,
            Self::Zfs(z) => z.list_apps(known).await,
        }
    }

    fn path(&self, volume_id: &str) -> PathBuf {
        match self {
            Self::Dir(d) => d.path(volume_id),
            Self::Zfs(z) => z.path(volume_id),
        }
    }

    async fn space(&self) -> Option<DiskSpace> {
        match self {
            Self::Dir(d) => d.space().await,
            Self::Zfs(z) => z.space().await,
        }
    }
}

/// Usage of every volume, refreshed every `interval` (and on demand).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeUsage {
    pub volumes: HashMap<String, VolumeInfo>,
    /// Last listing error, if the last refresh failed.
    pub error: Option<String>,
    /// The file system of the volumes (`None` until measured, or when it cannot be).
    pub disk: Option<DiskSpace>,
}

/// How often the room left is measured while it is close to the reserve.
const DISK_CLOSE_INTERVAL: Duration = Duration::from_secs(5);

/// After the apps' volumes were gone through there is a pause of at least this many times as
/// long: measuring takes at most a hundredth of the time, however many files there are.
const WALK_PAUSE: u32 = 100;
/// A volume with so many files is not gone through every time: each of them has to be looked at,
/// and on most servers hardly anything has changed since the last time.
const MANY_FILES: u64 = 10_000;
/// All are gone through again once the disk has so much more or less left than the last time.
const MOVED: u64 = 32 << 20;
/// And at the latest after this time: one app can have deleted as much as another has written.
const LOOK_AGAIN: Duration = Duration::from_secs(60 * 60);

#[derive(Clone)]
pub struct UsageMonitor {
    pub rx: watch::Receiver<Arc<VolumeUsage>>,
    /// The volumes of [`StorageDriver::list_apps`].
    pub apps: watch::Receiver<Arc<Vec<VolumeInfo>>>,
    /// One for each of the two tasks.
    refresh: Arc<[Notify; 2]>,
}

impl UsageMonitor {
    /// Starts the measuring tasks.
    pub fn spawn<S: StorageDriver>(storage: Arc<S>, interval: Duration) -> Self {
        let (tx, rx) = watch::channel(Arc::new(VolumeUsage::default()));
        let refresh: Arc<[Notify; 2]> = Arc::default();
        let notify = refresh.clone();
        let (apps_tx, apps) = watch::channel(Arc::new(Vec::new()));
        tokio::spawn(measure_apps(storage.clone(), interval, apps_tx, refresh.clone()));
        tokio::spawn(async move {
            // The volumes are listed every `interval` (and on demand); the room left also every
            // few seconds while it is close to the reserve.
            let mut listed: Option<tokio::time::Instant> = None;
            loop {
                let disk = storage.space().await;
                let usage = if listed.is_some_and(|at| at.elapsed() < interval) {
                    let current = tx.borrow();
                    VolumeUsage { volumes: current.volumes.clone(), error: current.error.clone(), disk }
                } else {
                    listed = Some(tokio::time::Instant::now());
                    match storage.list().await {
                        Ok(list) => VolumeUsage {
                            volumes: list.into_iter().map(|v| (v.id.clone(), v)).collect(),
                            error: None,
                            disk,
                        },
                        Err(e) => {
                            tracing::warn!(error = %e, "cannot measure volumes");
                            VolumeUsage { volumes: tx.borrow().volumes.clone(), error: Some(e.0), disk }
                        }
                    }
                };
                tx.send_if_modified(|current| {
                    if **current == usage {
                        false
                    } else {
                        *current = Arc::new(usage);
                        true
                    }
                });
                if tx.is_closed() {
                    return;
                }
                let next = if disk.is_some_and(|d| disk_close(d, false)) {
                    DISK_CLOSE_INTERVAL.min(interval)
                } else {
                    interval
                };
                tokio::select! {
                    () = tokio::time::sleep(next) => {}
                    () = notify[0].notified() => listed = None,
                }
            }
        });
        Self { rx, apps, refresh }
    }

    pub fn refresh(&self) {
        self.refresh.iter().for_each(Notify::notify_one);
    }
}

async fn measure_apps<S: StorageDriver>(
    storage: Arc<S>,
    interval: Duration,
    tx: watch::Sender<Arc<Vec<VolumeInfo>>>,
    refresh: Arc<[Notify; 2]>,
) {
    let mut all = None;
    while !tx.is_closed() {
        let (began, space) = (tokio::time::Instant::now(), storage.space().await);
        let known = still_known(&mut all, began, space, &tx.borrow());
        match storage.list_apps(known).await {
            Ok(list) => {
                tx.send_if_modified(|current| {
                    let changed = **current != list;
                    if changed {
                        *current = Arc::new(list);
                    }
                    changed
                });
            }
            Err(e) => {
                all = None;
                tracing::warn!(error = %e, "cannot measure the volumes of apps");
            }
        }
        tokio::select! {
            () = tokio::time::sleep(interval.max(began.elapsed() * WALK_PAUSE)) => {}
            () = refresh[1].notified() => {}
        }
    }
}

/// Which volumes are not gone through this time: those with many files, as long as what they had `before` is about
/// right. `all` is when every one of them was gone through, and what the disk had left then.
fn still_known(
    all: &mut Option<(tokio::time::Instant, DiskSpace)>,
    now: tokio::time::Instant,
    space: Option<DiskSpace>,
    before: &[VolumeInfo],
) -> Vec<VolumeInfo> {
    let still = all.zip(space).is_some_and(|((at, then), space)| {
        now.duration_since(at) < LOOK_AGAIN && then.available_bytes.abs_diff(space.available_bytes) < MOVED
    });
    if still {
        return before.iter().filter(|volume| volume.names >= MANY_FILES).cloned().collect();
    }
    *all = space.map(|space| (now, space));
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(total: u64, available: u64) -> DiskSpace {
        DiskSpace { total_bytes: total, available_bytes: available }
    }

    #[test]
    fn the_reserve_is_five_percent_between_one_and_ten_gib() {
        assert_eq!(disk_reserve(10 * GIB), GIB, "a small disk: at least 1 GiB");
        assert_eq!(disk_reserve(100 * GIB), 5 * GIB);
        assert_eq!(disk_reserve(1 << 40), 10 * GIB, "a large disk: at most 10 GiB");
    }

    #[test]
    fn many_files_are_gone_through_again_when_the_disk_has_moved_and_after_an_hour() {
        let volume = |id: &str, names: u64| VolumeInfo {
            id: id.to_owned(),
            path: PathBuf::from(id),
            used_bytes: 1,
            names,
            quota_bytes: None,
            instance_id: None,
        };
        let before = [volume("few", MANY_FILES - 1), volume("many", MANY_FILES)];
        let (start, minute) = (tokio::time::Instant::now(), Duration::from_secs(60));
        let mut all = None;
        let mut known = |minutes: u32, left: u64| {
            let known = still_known(&mut all, start + minute * minutes, Some(space(100 * GIB, left)), &before);
            known.into_iter().map(|volume| volume.id).collect::<Vec<_>>()
        };
        assert!(known(0, 50 * GIB).is_empty(), "the first time");
        assert_eq!(known(1, 50 * GIB), ["many"], "a few files are looked at every time");
        assert_eq!(known(2, 50 * GIB - MOVED + 1), ["many"]);
        assert!(known(3, 50 * GIB - MOVED).is_empty(), "somebody has written");
        assert_eq!(known(4, 50 * GIB - MOVED), ["many"], "it counts from there");
        assert!(known(5, 50 * GIB).is_empty(), "somebody has deleted");
        assert_eq!(known(64, 50 * GIB), ["many"]);
        assert!(known(65, 50 * GIB).is_empty(), "one can have deleted as much as another has written");
        assert!(still_known(&mut all, start + minute * 66, None, &before).is_empty(), "nobody knows what is left");
        assert!(all.is_none());
    }

    #[test]
    fn an_app_has_an_eighth_of_the_disk_for_its_tmp() {
        assert_eq!(tmp_limit(40 * GIB), 5 * GIB);
        assert_eq!(tmp_limit(4 * GIB), GIB, "at least 1 GiB");
    }

    #[test]
    fn a_short_disk_turns_on_below_the_reserve_and_off_from_one_and_a_half() {
        // Small disk (10 GiB): 5 % is 0.5 GiB, so the reserve is 1 GiB; off again from 1.5 GiB.
        let total = 10 * GIB;
        assert!(!disk_short(space(total, GIB), false), "exactly the reserve is not short");
        assert!(disk_short(space(total, GIB - 1), false));
        assert!(disk_short(space(total, GIB + GIB / 4), true), "stays on between 1 and 1.5 times");
        assert!(!disk_short(space(total, GIB + GIB / 2), true), "off from 1.5 times");
        assert!(!disk_short(space(total, GIB + GIB / 4), false), "not on again before it is below");
        // Large disk (1 TiB): reserve 10 GiB.
        let total = 1 << 40;
        assert!(disk_short(space(total, 9 * GIB), false));
        assert!(disk_short(space(total, 14 * GIB), true));
        assert!(!disk_short(space(total, 15 * GIB), true));
        assert!(!disk_short(space(total, 50 * GIB), false));
    }

    #[test]
    fn the_disk_warns_below_twice_the_reserve_until_two_and_a_half() {
        // 100 GiB: reserve 5 GiB, warning from under 10 GiB until 12.5 GiB.
        let total = 100 * GIB;
        assert!(disk_close(space(total, 9 * GIB), false));
        assert!(!disk_close(space(total, 10 * GIB), false), "exactly twice is not close");
        assert!(disk_close(space(total, 12 * GIB), true), "stays on between 2 and 2.5 times");
        assert!(!disk_close(space(total, 12 * GIB + GIB / 2), true), "off from 2.5 times");
        assert!(!disk_close(space(total, 12 * GIB), false), "not on again before it is below");
        // It comes before the databases are read-only.
        assert!(disk_close(space(total, 4 * GIB), false) && disk_short(space(total, 4 * GIB), false));
    }
}
