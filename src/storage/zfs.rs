//! `zfs` storage driver: one dataset per volume under `storage.zfs_parent`
//! (`<parent>/<volume id>`), created with `compression=zstd`,
//! `recordsize=16k` (Postgres pages are 8 KiB; 16 KiB keeps compression
//! effective), `atime=off` and `quota=<quota_bytes>`, mounted at
//! `<storage.dir>/<volume id>`.
//!
//! The `zfs` command is run without a shell, with a fixed environment and
//! only validated arguments (dataset names are built from the configured
//! parent and a validated volume id). [`ZfsCommand`] is a trait so the
//! driver is unit-tested against a recorded fake.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use super::{DiskSpace, StorageDriver, StorageError, VolumeInfo, VolumeMeta, read_meta, valid_volume_id, write_meta};

const ZFS_TIMEOUT: Duration = Duration::from_secs(120);

/// Runs `zfs <args>`; returns stdout or an error carrying stderr.
pub trait ZfsCommand: Send + Sync + 'static {
    fn run(&self, args: Vec<String>) -> impl Future<Output = Result<String, StorageError>> + Send;
}

/// The real `zfs` binary.
pub struct SystemZfs {
    binary: PathBuf,
}

impl SystemZfs {
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self { binary: binary.into() }
    }
}

impl ZfsCommand for SystemZfs {
    async fn run(&self, args: Vec<String>) -> Result<String, StorageError> {
        let child = tokio::process::Command::new(&self.binary)
            .args(&args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| StorageError(format!("cannot run {}: {e}", self.binary.display())))?;
        let output = tokio::time::timeout(ZFS_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| StorageError("zfs timed out".into()))?
            .map_err(|e| StorageError(format!("zfs: {e}")))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(2048)]).trim().to_owned();
            Err(StorageError(format!("zfs {}: {stderr}", args.first().map(String::as_str).unwrap_or_default())))
        }
    }
}

pub struct ZfsStorage<C> {
    zfs: C,
    parent: String,
    mount_root: PathBuf,
}

/// `pool/dataset[/child…]`: ZFS name characters only.
pub fn valid_parent(parent: &str) -> bool {
    !parent.is_empty()
        && parent.len() <= 200
        && !parent.starts_with('/')
        && !parent.ends_with('/')
        && parent.split('/').all(|c| {
            !c.is_empty()
                && c.as_bytes()[0].is_ascii_alphanumeric()
                && c.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        })
}

impl<C: ZfsCommand> ZfsStorage<C> {
    pub fn new(zfs: C, parent: impl Into<String>, mount_root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let parent = parent.into();
        if !valid_parent(&parent) {
            return Err(StorageError(format!("storage.zfs_parent {parent:?} is not a dataset name")));
        }
        Ok(Self { zfs, parent, mount_root: mount_root.into() })
    }

    fn dataset(&self, id: &str) -> Result<String, StorageError> {
        if !valid_volume_id(id) {
            return Err(StorageError(format!("invalid volume id {id:?}")));
        }
        Ok(format!("{}/{id}", self.parent))
    }

    /// `(used, quota)` of a dataset, `None` if it does not exist.
    async fn get(&self, dataset: &str) -> Result<Option<(u64, Option<u64>)>, StorageError> {
        let out = match self.zfs.run(args(&["list", "-H", "-p", "-o", "used,quota", "-t", "filesystem", dataset])).await
        {
            Ok(out) => out,
            Err(e) if e.0.contains("does not exist") => return Ok(None),
            Err(e) => return Err(e),
        };
        let line = out.lines().next().unwrap_or_default();
        let mut fields = line.split('\t');
        let used =
            fields.next().and_then(|v| v.parse().ok()).ok_or_else(|| StorageError("zfs list: bad output".into()))?;
        let quota = fields.next().and_then(|v| v.parse::<u64>().ok()).filter(|q| *q > 0);
        Ok(Some((used, quota)))
    }

    /// `zfs create` of a volume's dataset.
    async fn create(&self, dataset: String, path: &Path, quota_bytes: Option<u64>) -> Result<(), StorageError> {
        let mut options = vec!["compression=zstd".to_owned(), "recordsize=16k".to_owned(), "atime=off".to_owned()];
        options.extend(quota_bytes.map(|quota| format!("quota={quota}")));
        options.push(format!("mountpoint={}", path.display()));
        let mut create = vec!["create".to_owned()];
        create.extend(options.into_iter().flat_map(|option| ["-o".to_owned(), option]));
        create.push(dataset);
        self.zfs.run(create).await.map(drop)
    }
}

/// Closes the mounted dataset to everybody but root and writes what it is for.
async fn claim(path: PathBuf, meta: VolumeMeta) -> Result<(), StorageError> {
    tokio::task::spawn_blocking(move || -> Result<(), StorageError> {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        write_meta(&path, &meta)
    })
    .await
    .map_err(|e| StorageError(e.to_string()))?
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

impl<C: ZfsCommand> StorageDriver for ZfsStorage<C> {
    fn name(&self) -> &'static str {
        "zfs"
    }

    fn enforces_quota(&self) -> bool {
        true
    }

    async fn prepare(&self, volume_id: &str, quota_bytes: u64, instance_id: &str) -> Result<VolumeInfo, StorageError> {
        let dataset = self.dataset(volume_id)?;
        let path = self.path(volume_id);
        let existing = self.get(&dataset).await?;
        if existing.is_none() {
            self.create(dataset.clone(), &path, Some(quota_bytes)).await?;
        }
        let meta = VolumeMeta {
            quota_bytes: Some(quota_bytes),
            instance_id: Some(instance_id.to_owned()),
            ..Default::default()
        };
        claim(path.clone(), meta).await?;
        let (used, quota) = existing.unwrap_or((0, Some(quota_bytes)));
        if quota != Some(quota_bytes) {
            self.zfs.run(vec!["set".into(), format!("quota={quota_bytes}"), dataset]).await?;
        }
        Ok(VolumeInfo {
            id: volume_id.to_owned(),
            path,
            used_bytes: used,
            names: 0,
            quota_bytes: Some(quota_bytes),
            instance_id: Some(instance_id.to_owned()),
        })
    }

    async fn prepare_app(&self, volume_id: &str) -> Result<PathBuf, StorageError> {
        let dataset = self.dataset(volume_id)?;
        let path = self.path(volume_id);
        if self.get(&dataset).await?.is_none() {
            self.create(dataset, &path, None).await?;
        }
        claim(path.clone(), VolumeMeta { app: true, ..Default::default() }).await?;
        Ok(path)
    }

    async fn remove(&self, volume_id: &str) -> Result<(), StorageError> {
        let dataset = self.dataset(volume_id)?;
        if self.get(&dataset).await?.is_none() {
            return Ok(());
        }
        // -r: snapshots of the volume go with it; never -R (clones elsewhere).
        self.zfs.run(args(&["destroy", "-r", &dataset])).await.map(drop)
    }

    async fn list(&self) -> Result<Vec<VolumeInfo>, StorageError> {
        let out = self
            .zfs
            .run(args(&["list", "-H", "-p", "-o", "name,used,quota", "-t", "filesystem", "-d", "1", &self.parent]))
            .await?;
        let prefix = format!("{}/", self.parent);
        let mut volumes = Vec::new();
        for line in out.lines() {
            let mut fields = line.split('\t');
            let (Some(name), Some(used)) = (fields.next(), fields.next()) else { continue };
            let Some(id) = name.strip_prefix(&prefix) else { continue };
            if !valid_volume_id(id) {
                continue;
            }
            let path = self.path(id);
            let meta = read_meta(&path);
            volumes.push(VolumeInfo {
                id: id.to_owned(),
                used_bytes: used.parse().unwrap_or(0),
                names: 0,
                quota_bytes: fields.next().and_then(|q| q.parse::<u64>().ok()).filter(|q| *q > 0),
                instance_id: meta.instance_id,
                path,
            });
        }
        volumes.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(volumes)
    }

    fn path(&self, volume_id: &str) -> PathBuf {
        Path::new(&self.mount_root).join(volume_id)
    }

    /// The parent dataset's `used` and `avail`: what the pool holds for the volumes. A volume's
    /// quota may be above the pool's size (64 TiB on a self-hosted server), so the pool is what
    /// runs out.
    async fn space(&self) -> Option<DiskSpace> {
        let out = self
            .zfs
            .run(args(&["list", "-H", "-p", "-o", "used,avail", "-t", "filesystem", self.parent.as_str()]))
            .await;
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                tracing::debug!(error = %e, "cannot measure the pool of the volumes");
                return None;
            }
        };
        let mut fields = out.lines().next()?.split('\t');
        let used: u64 = fields.next()?.parse().ok()?;
        let available: u64 = fields.next()?.parse().ok()?;
        Some(DiskSpace { total_bytes: used.saturating_add(available), available_bytes: available })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    /// A fake `zfs`: datasets in a map, every call recorded.
    #[derive(Default)]
    struct FakeZfs {
        datasets: Mutex<HashMap<String, (u64, u64)>>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl FakeZfs {
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().map(|c| c.clone()).unwrap_or_default()
        }
    }

    impl ZfsCommand for &'static FakeZfs {
        async fn run(&self, args: Vec<String>) -> Result<String, StorageError> {
            self.calls.lock().map_err(|_| StorageError("poisoned".into()))?.push(args.clone());
            let mut datasets = self.datasets.lock().map_err(|_| StorageError("poisoned".into()))?;
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["list", "-H", "-p", "-o", "used,avail", "-t", "filesystem", _] => {
                    Ok(format!("1000\t{}\n", 1u64 << 40))
                }
                ["list", "-H", "-p", "-o", "used,quota", "-t", "filesystem", name] => match datasets.get(*name) {
                    Some((used, quota)) => Ok(format!("{used}\t{quota}\n")),
                    None => Err(StorageError(format!("cannot open '{name}': dataset does not exist"))),
                },
                ["list", "-H", "-p", "-o", "name,used,quota", "-t", "filesystem", "-d", "1", parent] => {
                    let mut out = format!("{parent}\t1000\t0\n");
                    let mut names: Vec<_> = datasets.keys().cloned().collect();
                    names.sort();
                    for n in names {
                        let (used, quota) = datasets[&n];
                        out.push_str(&format!("{n}\t{used}\t{quota}\n"));
                    }
                    Ok(out)
                }
                ["create", .., name] => {
                    let quota =
                        a.iter().find_map(|o| o.strip_prefix("quota=")).and_then(|q| q.parse().ok()).unwrap_or(0);
                    datasets.insert((*name).to_owned(), (24_576, quota));
                    Ok(String::new())
                }
                ["set", q, name] => {
                    let quota = q.strip_prefix("quota=").and_then(|q| q.parse().ok()).unwrap_or(0);
                    if let Some(d) = datasets.get_mut(*name) {
                        d.1 = quota;
                    }
                    Ok(String::new())
                }
                ["destroy", "-r", name] => {
                    datasets.remove(*name);
                    Ok(String::new())
                }
                _ => Err(StorageError(format!("unexpected zfs call {a:?}"))),
            }
        }
    }

    fn leak<T>(v: T) -> &'static T {
        Box::leak(Box::new(v))
    }

    #[tokio::test]
    async fn dataset_lifecycle_uses_the_contract_properties() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let fake = leak(FakeZfs::default());
        let zfs = ZfsStorage::new(fake, "tank/oxarium", tmp.path()).unwrap_or_else(|e| panic!("{e}"));
        let id = "0193aaaa-bbbb-7ccc-8ddd-0000000000f1";
        // The fake does not mount anything: the directory stands in.
        std::fs::create_dir_all(tmp.path().join(id)).unwrap_or_else(|e| panic!("{e}"));

        let v = zfs.prepare(id, 1 << 30, "inst").await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v.quota_bytes, Some(1 << 30));
        let create = fake.calls().into_iter().find(|c| c[0] == "create").unwrap_or_default();
        for opt in ["compression=zstd", "recordsize=16k", "quota=1073741824"] {
            assert!(create.contains(&opt.to_owned()), "{opt} missing in {create:?}");
        }
        assert!(create.contains(&format!("mountpoint={}", tmp.path().join(id).display())));
        assert_eq!(create.last().map(String::as_str), Some("tank/oxarium/0193aaaa-bbbb-7ccc-8ddd-0000000000f1"));

        // Same quota: no change; new quota: `zfs set`.
        zfs.prepare(id, 1 << 30, "inst").await.unwrap_or_else(|e| panic!("{e}"));
        assert!(!fake.calls().iter().any(|c| c[0] == "set"));
        zfs.prepare(id, 2 << 30, "inst").await.unwrap_or_else(|e| panic!("{e}"));
        assert!(
            fake.calls()
                .iter()
                .any(|c| c == &args(&["set", "quota=2147483648", "tank/oxarium/0193aaaa-bbbb-7ccc-8ddd-0000000000f1"]))
        );

        let listed = zfs.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(listed.len(), 1, "the parent itself is not a volume");
        assert_eq!(listed[0].quota_bytes, Some(2 << 30));
        assert_eq!(listed[0].instance_id.as_deref(), Some("inst"));

        // No quota on a self-hosted server: 64 TiB, above the pool's size, which ZFS allows.
        zfs.prepare(id, 64 << 40, "inst").await.unwrap_or_else(|e| panic!("{e}"));
        assert!(
            fake.calls()
                .iter()
                .any(|c| c
                    == &args(&["set", "quota=70368744177664", "tank/oxarium/0193aaaa-bbbb-7ccc-8ddd-0000000000f1"]))
        );
        assert_eq!(
            zfs.space().await,
            Some(DiskSpace { total_bytes: 1000 + (1 << 40), available_bytes: 1 << 40 }),
            "the pool, from the parent dataset"
        );

        zfs.remove(id).await.unwrap_or_else(|e| panic!("{e}"));
        zfs.remove(id).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fake.calls().iter().filter(|c| c[0] == "destroy").count(), 1);
        assert!(zfs.list().await.map(|l| l.is_empty()).unwrap_or(false));
    }

    #[tokio::test]
    async fn an_apps_volume_is_the_same_dataset_without_a_quota() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let fake = leak(FakeZfs::default());
        let zfs = ZfsStorage::new(fake, "tank/oxarium", tmp.path()).unwrap_or_else(|e| panic!("{e}"));
        let id = "0193aaaa-bbbb-7ccc-8ddd-0000000000f2";
        std::fs::create_dir_all(tmp.path().join(id)).unwrap_or_else(|e| panic!("{e}"));
        for _ in 0..2 {
            assert_eq!(zfs.prepare_app(id).await, Ok(tmp.path().join(id)));
        }
        let created: Vec<Vec<String>> = fake.calls().into_iter().filter(|c| c[0] == "create").collect();
        assert_eq!(created.len(), 1, "made once");
        assert!(created[0].contains(&"recordsize=16k".to_owned()));
        assert!(!created[0].iter().any(|o| o.starts_with("quota=")), "{created:?}");
        // `zfs list` measures it with the others.
        let listed = zfs.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(listed.iter().map(|v| (v.id.as_str(), v.quota_bytes)).collect::<Vec<_>>(), [(id, None)]);
        assert_eq!(zfs.list_apps(vec![]).await, Ok(vec![]));
        assert!(zfs.prepare(id, 1 << 30, "inst").await.is_err(), "no database gets it");
        assert!(!fake.calls().iter().any(|c| c[0] == "set"), "nor its quota");
    }

    #[tokio::test]
    async fn names_are_validated_before_any_call() {
        let fake = leak(FakeZfs::default());
        let zfs = ZfsStorage::new(fake, "tank/oxarium", "/srv/volumes").unwrap_or_else(|e| panic!("{e}"));
        for bad in ["../x", "a/b", "A", "", "x;rm"] {
            assert!(zfs.prepare(bad, 1 << 30, "i").await.is_err());
            assert!(zfs.prepare_app(bad).await.is_err());
            assert!(zfs.remove(bad).await.is_err());
        }
        assert!(fake.calls().is_empty());
        for bad in ["", "/tank", "tank/", "tank//x", "tank/-x", "tank x"] {
            assert!(ZfsStorage::new(leak(FakeZfs::default()), bad, "/srv").is_err(), "{bad}");
        }
    }
}
