//! `dir` storage driver: one directory per volume under a root (0700).
//! No filesystem quota: usage is measured by walking the tree and the
//! Postgres supervisor enforces the quota (`database.md`).

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use super::tree::Usage;
use super::{
    DiskSpace, StorageDriver, StorageError, VolumeInfo, VolumeMeta, read_meta, tree, valid_volume_id, write_meta,
};

pub struct DirStorage {
    root: PathBuf,
}

impl DirStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn checked_path(&self, id: &str) -> Result<PathBuf, StorageError> {
        if !valid_volume_id(id) {
            return Err(StorageError(format!("invalid volume id {id:?}")));
        }
        Ok(self.root.join(id))
    }

    /// The volumes of apps, or all the others, with their usage: what is `known`, or else measured now.
    async fn measured(&self, apps: bool, known: Vec<VolumeInfo>) -> Result<Vec<VolumeInfo>, StorageError> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || -> io::Result<Vec<VolumeInfo>> {
            let entries = match fs::read_dir(&root) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
                Err(e) => return Err(e),
            };
            let mut out = Vec::new();
            for entry in entries {
                let entry = entry?;
                let id = entry.file_name().to_string_lossy().into_owned();
                if valid_volume_id(&id) && entry.file_type()?.is_dir() {
                    let path = entry.path();
                    let meta = read_meta(&path);
                    if meta.app != apps {
                        continue;
                    }
                    let used = match known.iter().find(|volume| volume.id == id) {
                        Some(known) => Ok(Usage { bytes: known.used_bytes, names: known.names }),
                        None => tree::usage(&path),
                    };
                    let used = match used {
                        Ok(used) => used,
                        // Deleted (`volume.delete`) while we listed.
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    };
                    out.push(VolumeInfo {
                        used_bytes: used.bytes,
                        names: used.names,
                        id,
                        path,
                        quota_bytes: meta.quota_bytes,
                        instance_id: meta.instance_id,
                    });
                }
            }
            out.sort_by(|a, b| a.id.cmp(&b.id));
            Ok(out)
        })
        .await
        .map_err(|e| StorageError(e.to_string()))?
        .map_err(err)
    }
}

/// Creates the volume's directory if missing and writes what it is for.
fn create(root: &Path, volume: &Path, meta: &VolumeMeta) -> Result<(), StorageError> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(root).map_err(err)?;
    match fs::DirBuilder::new().mode(0o700).create(volume) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if fs::symlink_metadata(volume).map_err(err)?.file_type().is_symlink() {
                return Err(StorageError("volume path is a symlink".into()));
            }
        }
        Err(e) => return Err(err(e)),
    }
    write_meta(volume, meta)
}

fn err(e: io::Error) -> StorageError {
    StorageError(e.to_string())
}

impl StorageDriver for DirStorage {
    fn name(&self) -> &'static str {
        "dir"
    }

    fn enforces_quota(&self) -> bool {
        false
    }

    async fn prepare(&self, volume_id: &str, quota_bytes: u64, instance_id: &str) -> Result<VolumeInfo, StorageError> {
        let path = self.checked_path(volume_id)?;
        let root = self.root.clone();
        let p = path.clone();
        let meta = VolumeMeta {
            quota_bytes: Some(quota_bytes),
            instance_id: Some(instance_id.to_owned()),
            ..Default::default()
        };
        let m = meta.clone();
        tokio::task::spawn_blocking(move || -> Result<Usage, StorageError> {
            create(&root, &p, &m)?;
            tree::usage(&p).map_err(err)
        })
        .await
        .map_err(|e| StorageError(e.to_string()))?
        .map(|used| VolumeInfo {
            id: volume_id.to_owned(),
            path,
            used_bytes: used.bytes,
            names: used.names,
            quota_bytes: meta.quota_bytes,
            instance_id: meta.instance_id,
        })
    }

    async fn prepare_app(&self, volume_id: &str) -> Result<PathBuf, StorageError> {
        let path = self.checked_path(volume_id)?;
        let (root, volume) = (self.root.clone(), path.clone());
        let meta = VolumeMeta { app: true, ..Default::default() };
        tokio::task::spawn_blocking(move || create(&root, &volume, &meta))
            .await
            .map_err(|e| StorageError(e.to_string()))??;
        Ok(path)
    }

    async fn remove(&self, volume_id: &str) -> Result<(), StorageError> {
        let path = self.checked_path(volume_id)?;
        tokio::task::spawn_blocking(move || tree::remove_path(&path))
            .await
            .map_err(|e| StorageError(e.to_string()))?
            .map_err(err)
    }

    async fn list(&self) -> Result<Vec<VolumeInfo>, StorageError> {
        self.measured(false, Vec::new()).await
    }

    async fn list_apps(&self, known: Vec<VolumeInfo>) -> Result<Vec<VolumeInfo>, StorageError> {
        self.measured(true, known).await
    }

    fn path(&self, volume_id: &str) -> PathBuf {
        self.root.join(volume_id)
    }

    /// `statvfs` of the root: the file system the volumes are on.
    async fn space(&self) -> Option<DiskSpace> {
        match nix::sys::statvfs::statvfs(&self.root) {
            Ok(s) => {
                let block = s.fragment_size();
                Some(DiskSpace {
                    total_bytes: s.blocks().saturating_mul(block),
                    available_bytes: s.blocks_available().saturating_mul(block),
                })
            }
            Err(e) => {
                tracing::debug!(root = %self.root.display(), error = %e, "cannot measure the file system of the volumes");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn lifecycle_and_id_validation() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let driver = DirStorage::new(tmp.path().join("volumes"));
        let v = driver.prepare("pg-0193", 1 << 30, "i-1").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::metadata(&v.path).map(|m| m.permissions().mode() & 0o777).ok(), Some(0o700));
        fs::write(v.path.join("data"), vec![1u8; 10_000]).unwrap_or_else(|e| panic!("{e}"));
        let again = driver.prepare("pg-0193", 2 << 30, "i-1").await.unwrap_or_else(|e| panic!("{e}"));
        assert!(again.used_bytes >= 10_000);
        let listed = driver.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].quota_bytes, Some(2 << 30));
        assert_eq!(listed[0].instance_id.as_deref(), Some("i-1"));
        driver.remove("pg-0193").await.unwrap_or_else(|e| panic!("{e}"));
        driver.remove("pg-0193").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(driver.list().await.map(|l| l.len()).ok(), Some(0));
        for bad in ["../x", "", "A", "a/b", ".."] {
            assert!(driver.prepare(bad, 1, "i").await.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn no_quota_is_64_tib_and_the_space_is_the_file_system() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let driver = DirStorage::new(tmp.path().join("volumes"));
        // Nothing enforces a `dir` quota but the database supervisor: 64 TiB is only a number.
        let v = driver.prepare("pg-0194", 64 << 40, "i-1").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v.quota_bytes, Some(64 << 40));
        let space = driver.space().await.unwrap_or_else(|| panic!("statvfs of the root"));
        assert!(space.total_bytes > 0 && space.available_bytes <= space.total_bytes, "{space:?}");
    }

    #[tokio::test]
    async fn the_volumes_of_apps_are_listed_apart_and_never_become_a_databases() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let driver = DirStorage::new(tmp.path().join("volumes"));
        let volume = driver.prepare_app("app-1").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::metadata(&volume).map(|m| m.permissions().mode() & 0o777).ok(), Some(0o700));
        fs::write(volume.join("data"), vec![1u8; 10_000]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(driver.prepare_app("app-1").await.ok(), Some(volume));
        driver.prepare("pg-1", 1 << 30, "i-1").await.unwrap_or_else(|e| panic!("{e}"));

        let ids = |list: Vec<VolumeInfo>| list.into_iter().map(|v| v.id).collect::<Vec<_>>();
        assert_eq!(driver.list().await.map(ids).ok(), Some(vec!["pg-1".to_owned()]));
        let apps = driver.list_apps(vec![]).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(apps[0].used_bytes >= 10_000 && apps[0].quota_bytes.is_none() && apps[0].instance_id.is_none());
        assert_eq!(ids(apps), ["app-1"]);

        assert!(driver.prepare("app-1", 1 << 30, "i-1").await.is_err());
        assert!(driver.prepare_app("pg-1").await.is_err());
        assert!(driver.prepare_app("../pg-1").await.is_err());
        driver.remove("app-1").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(driver.list_apps(vec![]).await.map(|l| l.len()).ok(), Some(0));
    }

    #[tokio::test]
    async fn a_volume_that_is_known_is_not_measured_again() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let driver = DirStorage::new(tmp.path().join("volumes"));
        let write = async |id: &str, name: &str, bytes: usize| {
            let volume = driver.prepare_app(id).await.unwrap_or_else(|e| panic!("{e}"));
            fs::write(volume.join(name), vec![1u8; bytes]).unwrap_or_else(|e| panic!("{e}"));
        };
        let list = async |known: Vec<VolumeInfo>| driver.list_apps(known).await.unwrap_or_else(|e| panic!("{e}"));
        write("app-1", "data", 10_000).await;
        write("app-3", "data", 10_000).await;
        let before = list(vec![]).await;
        // One has written since, one is new, and one is gone.
        write("app-1", "more", 1 << 20).await;
        write("app-2", "data", 1 << 20).await;
        driver.remove("app-3").await.unwrap_or_else(|e| panic!("{e}"));
        let now = list(before.clone()).await;
        assert_eq!(now.iter().map(|volume| volume.id.as_str()).collect::<Vec<_>>(), ["app-1", "app-2"]);
        assert_eq!(now[0], before[0]);
        assert!(now[1].used_bytes >= 1 << 20);
        let again = list(vec![]).await;
        assert!(again[0].used_bytes >= 1 << 20 && again[0].names == before[0].names + 1, "{again:?}");
    }
}
