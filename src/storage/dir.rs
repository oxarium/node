//! `dir` storage driver: one directory per volume under a root (0700).
//! No quotas, snapshots or clones; usage is measured by walking the tree.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use super::{StorageDriver, StorageError, VolumeInfo, valid_volume_id};

pub struct DirStorage {
    root: PathBuf,
}

impl DirStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, id: &str) -> Result<PathBuf, StorageError> {
        if !valid_volume_id(id) {
            return Err(StorageError(format!("invalid volume id {id:?}")));
        }
        Ok(self.root.join(id))
    }
}

/// Disk usage of a tree without following symlinks or crossing devices.
fn usage(path: &Path) -> io::Result<u64> {
    let root_dev = fs::symlink_metadata(path)?.dev();
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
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

    async fn prepare(&self, volume_id: &str, _size_bytes: u64) -> Result<VolumeInfo, StorageError> {
        let path = self.path(volume_id)?;
        let root = self.root.clone();
        let p = path.clone();
        tokio::task::spawn_blocking(move || -> io::Result<u64> {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&root)?;
            match fs::DirBuilder::new().mode(0o700).create(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if fs::symlink_metadata(&p)?.file_type().is_symlink() {
                        return Err(io::Error::other("volume path is a symlink"));
                    }
                }
                Err(e) => return Err(e),
            }
            usage(&p)
        })
        .await
        .map_err(|e| StorageError(e.to_string()))?
        .map(|used_bytes| VolumeInfo { id: volume_id.to_owned(), path, used_bytes, quota_bytes: None })
        .map_err(err)
    }

    async fn remove(&self, volume_id: &str) -> Result<(), StorageError> {
        let path = self.path(volume_id)?;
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
                    out.push(VolumeInfo { used_bytes: usage(&path)?, id, path, quota_bytes: None });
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn lifecycle_and_id_validation() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let driver = DirStorage::new(tmp.path().join("volumes"));
        let v = driver.prepare("pg-0193", 1 << 30).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::metadata(&v.path).map(|m| m.permissions().mode() & 0o777).ok(), Some(0o700));
        fs::write(v.path.join("data"), vec![1u8; 10_000]).unwrap_or_else(|e| panic!("{e}"));
        let again = driver.prepare("pg-0193", 1 << 30).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(again.used_bytes >= 10_000);
        assert_eq!(driver.list().await.map(|l| l.len()).ok(), Some(1));
        driver.remove("pg-0193").await.unwrap_or_else(|e| panic!("{e}"));
        driver.remove("pg-0193").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(driver.list().await.map(|l| l.len()).ok(), Some(0));
        for bad in ["../x", "", "A", "a/b", ".."] {
            assert!(driver.prepare(bad, 1).await.is_err(), "{bad}");
        }
    }
}
