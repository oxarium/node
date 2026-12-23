//! `dir` storage driver: one directory per volume under a root (0700).
//! No filesystem quota: usage is measured by walking the tree and the
//! Postgres supervisor enforces the quota (`database.md`).

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use super::{DiskSpace, StorageDriver, StorageError, VolumeInfo, VolumeMeta, read_meta, valid_volume_id, write_meta};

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
}

/// Disk usage of a tree without following symlinks or crossing devices.
pub fn usage(path: &Path) -> io::Result<u64> {
    let root_meta = fs::symlink_metadata(path)?;
    let root_dev = root_meta.dev();
    let mut total = root_meta.blocks().saturating_mul(512);
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            // Postgres removes files while we walk.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let Ok(entry) = entry else { continue };
            let Ok(meta) = entry.metadata() else { continue };
            total = total.saturating_add(meta.blocks().saturating_mul(512));
            if meta.is_dir() && meta.dev() == root_dev {
                stack.push(entry.path());
            }
        }
    }
    Ok(total)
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
        let meta = VolumeMeta { quota_bytes: Some(quota_bytes), instance_id: Some(instance_id.to_owned()) };
        let m = meta.clone();
        tokio::task::spawn_blocking(move || -> Result<u64, StorageError> {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&root).map_err(err)?;
            match fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if fs::symlink_metadata(&p).map_err(err)?.file_type().is_symlink() {
                        return Err(StorageError("volume path is a symlink".into()));
                    }
                }
                Err(e) => return Err(err(e)),
            }
            write_meta(&p, &m)?;
            usage(&p).map_err(err)
        })
        .await
        .map_err(|e| StorageError(e.to_string()))?
        .map(|used_bytes| VolumeInfo {
            id: volume_id.to_owned(),
            path,
            used_bytes,
            quota_bytes: meta.quota_bytes,
            instance_id: meta.instance_id,
        })
    }

    async fn remove(&self, volume_id: &str) -> Result<(), StorageError> {
        let path = self.checked_path(volume_id)?;
        tokio::task::spawn_blocking(move || match fs::remove_dir_all(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        })
        .await
        .map_err(|e| StorageError(e.to_string()))?
        .map_err(err)
    }

    async fn list(&self) -> Result<Vec<VolumeInfo>, StorageError> {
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
                    let used_bytes = match usage(&path) {
                        Ok(bytes) => bytes,
                        // Deleted (`volume.delete`) while we listed.
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    };
                    let meta = read_meta(&path);
                    out.push(VolumeInfo {
                        used_bytes,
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

    #[test]
    fn a_vanished_tree_is_not_found() {
        // `list` skips such a volume (deleted while it walked) on this kind.
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let kind = usage(&tmp.path().join("gone")).map_err(|e| e.kind());
        assert_eq!(kind, Err(io::ErrorKind::NotFound));
    }
}
