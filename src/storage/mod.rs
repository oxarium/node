//! Storage driver: per-instance persistent volumes.
//!
//! Iteration 2 ships the interface and the `dir` implementation (plain
//! directories, for self-host without ZFS). The ZFS driver (datasets with
//! quotas, snapshots, clones, `zfs send/recv`) plugs in here in iteration 3;
//! container instances of iteration 2 have no volumes, so the reconciler
//! does not call it yet.

pub mod dir;

use std::fmt;
use std::future::Future;
use std::path::PathBuf;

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
    /// `None` when the driver cannot enforce a quota (`dir`).
    pub quota_bytes: Option<u64>,
}

pub trait StorageDriver: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    /// Creates the volume if missing and returns its mount source.
    fn prepare(
        &self,
        volume_id: &str,
        size_bytes: u64,
    ) -> impl Future<Output = Result<VolumeInfo, StorageError>> + Send;

    /// Deletes the volume and its data. Idempotent.
    fn remove(&self, volume_id: &str) -> impl Future<Output = Result<(), StorageError>> + Send;

    fn list(&self) -> impl Future<Output = Result<Vec<VolumeInfo>, StorageError>> + Send;
}

/// Volume ids become path components: `[a-z0-9][a-z0-9-]{0,62}`.
pub fn valid_volume_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}
