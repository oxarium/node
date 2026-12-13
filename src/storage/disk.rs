//! What the database volumes are stored on (`install` docs: tenant data on
//! local SSD/NVMe).
//!
//! With small `shared_buffers` most reads of a small tenant miss Postgres'
//! cache; each miss costs about 50 µs on local NVMe and 0.25–1 ms on
//! network block storage, and spinning disks are slower still. The agent
//! cannot fix that, but it says so: at start-up it names the block devices
//! behind the volume root and warns when one is rotational or looks
//! network-attached, and it warns while the filesystem is nearly full
//! (SSDs and ZFS slow down sharply near full).

use std::path::{Path, PathBuf};

/// Use of the volumes' filesystem above which the agent warns.
pub const WARN_USED_PERCENT: u64 = 85;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind {
    /// Solid state, apparently local.
    Local,
    /// A spinning disk (`queue/rotational` = 1).
    Rotational,
    /// Network block storage (NBD, RBD, iSCSI, cloud volumes).
    Network,
    /// Virtual disk whose backing the guest cannot see (virtio-blk, Xen):
    /// often network storage on a VPS.
    Virtual,
}

/// One block device under the volume root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub name: String,
    pub kind: DiskKind,
}

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

/// Cloud volumes that present as local NVMe or SCSI disks, by model.
const NETWORK_MODELS: [&str; 3] = ["Amazon Elastic Block Store", "PersistentDisk", "Virtual_Disk"];

/// Classifies the whole disk `name` (no partition) from sysfs at `sys`.
pub fn classify(sys: &Path, name: &str) -> DiskKind {
    let dev = sys.join("class/block").join(name);
    if ["nbd", "rbd", "drbd"].iter().any(|p| name.starts_with(p)) {
        return DiskKind::Network;
    }
    // iSCSI disks hang below a `session` in the device path.
    let path = std::fs::canonicalize(&dev).unwrap_or_else(|_| dev.clone());
    if path.components().any(|c| c.as_os_str().to_string_lossy().starts_with("session")) {
        return DiskKind::Network;
    }
    let model = read_trim(&dev.join("device/model")).unwrap_or_default();
    if NETWORK_MODELS.iter().any(|m| model.contains(m)) {
        return DiskKind::Network;
    }
    if read_trim(&dev.join("queue/rotational")).as_deref() == Some("1") {
        return DiskKind::Rotational;
    }
    if name.starts_with("vd") || name.starts_with("xvd") {
        return DiskKind::Virtual;
    }
    DiskKind::Local
}

/// The whole disks behind block device `name` (a partition resolves to its
/// disk, device-mapper and md devices to their members).
pub fn whole_disks(sys: &Path, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    collect(sys, name, &mut out, 0);
    out.sort();
    out.dedup();
    out
}

fn collect(sys: &Path, name: &str, out: &mut Vec<String>, depth: u8) {
    if depth > 8 {
        return;
    }
    let dev = sys.join("class/block").join(name);
    let slaves: Vec<String> = std::fs::read_dir(dev.join("slaves"))
        .map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    if !slaves.is_empty() {
        for s in slaves {
            collect(sys, &s, out, depth + 1);
        }
        return;
    }
    if dev.join("partition").exists() {
        // A partition's directory sits inside its disk's.
        if let Some(parent) = std::fs::canonicalize(&dev).ok().and_then(|p| p.parent().map(Path::to_path_buf))
            && let Some(disk) = parent.file_name()
        {
            out.push(disk.to_string_lossy().into_owned());
            return;
        }
    }
    out.push(name.to_owned());
}

/// The block device holding `path` (`dir` driver), from its `st_dev`.
pub fn device_of(sys: &Path, path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(path).ok()?.dev();
    let (major, minor) = (nix::sys::stat::major(dev), nix::sys::stat::minor(dev));
    let link = std::fs::canonicalize(sys.join(format!("dev/block/{major}:{minor}"))).ok()?;
    Some(link.file_name()?.to_string_lossy().into_owned())
}

/// Device names in `zpool list -vHP <pool>` output (`/dev/...` paths).
pub fn zpool_devices(output: &str) -> Vec<PathBuf> {
    output
        .lines()
        .filter_map(|l| l.split('\t').map(str::trim).find(|f| f.starts_with("/dev/")))
        .map(PathBuf::from)
        .collect()
}

/// The kernel name of a `/dev` path (symlinks such as `/dev/disk/by-id/…`
/// resolved).
pub fn kernel_name(dev: &Path) -> Option<String> {
    let real = std::fs::canonicalize(dev).unwrap_or_else(|_| dev.to_path_buf());
    Some(real.file_name()?.to_string_lossy().into_owned())
}

/// Logs one warning per device that is not local solid-state storage.
pub fn warn_about(disks: &[Disk], root: &Path) {
    for d in disks {
        let why = match d.kind {
            DiskKind::Local => continue,
            DiskKind::Rotational => "is a rotational disk",
            DiskKind::Network => "looks like network block storage",
            DiskKind::Virtual => "is a virtual disk that may be network storage",
        };
        tracing::warn!(
            device = %d.name,
            volumes = %root.display(),
            "database volumes: {} {why}; put tenant data on local SSD/NVMe for low latency",
            d.name
        );
    }
}

/// Percentage of the filesystem's space in use (`None` when unknown).
pub fn used_percent(used: u64, available: u64) -> Option<u64> {
    let total = used.checked_add(available)?;
    (total > 0).then(|| used.saturating_mul(100) / total)
}

/// How often the volumes' filesystem use is checked.
const USAGE_CHECK: std::time::Duration = std::time::Duration::from_secs(300);

/// The devices behind the volume root: the ZFS pool's vdevs (`zpool` given
/// the pool name), else the filesystem's own device.
async fn disks(root: &Path, zpool: Option<&str>) -> Vec<Disk> {
    let sys = Path::new("/sys");
    let names: Vec<String> = match zpool {
        Some(pool) => {
            let args = ["list", "-vHP", pool].map(str::to_owned).to_vec();
            let zpool = super::zfs::SystemZfs::new("zpool");
            match super::zfs::ZfsCommand::run(&zpool, args).await {
                Ok(out) => zpool_devices(&out).iter().filter_map(|d| kernel_name(d)).collect(),
                Err(e) => {
                    tracing::debug!(error = %e, "cannot list the pool's devices");
                    Vec::new()
                }
            }
        }
        None => device_of(sys, root).into_iter().collect(),
    };
    let mut out: Vec<Disk> = Vec::new();
    for name in names {
        for disk in whole_disks(sys, &name) {
            if !out.iter().any(|d| d.name == disk) {
                out.push(Disk { kind: classify(sys, &disk), name: disk });
            }
        }
    }
    out
}

/// Start-up check of the volume devices, then a usage watch that warns
/// once each time use crosses [`WARN_USED_PERCENT`]. Runs for the agent's
/// lifetime.
pub async fn watch(root: PathBuf, zpool: Option<String>) {
    let found = disks(&root, zpool.as_deref()).await;
    if found.is_empty() {
        tracing::debug!(volumes = %root.display(), "cannot tell which disks hold the volumes");
    }
    warn_about(&found, &root);
    let mut warned = false;
    loop {
        let (used, available) = crate::metrics::disk_usage(&root);
        let full = used_percent(used, available).is_some_and(|p| p >= WARN_USED_PERCENT);
        if full && !warned {
            tracing::warn!(
                volumes = %root.display(),
                used_bytes = used,
                available_bytes = available,
                "database volumes are over {WARN_USED_PERCENT}% full; SSDs and ZFS slow down near full"
            );
        }
        warned = full;
        tokio::time::sleep(USAGE_CHECK).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_disk(sys: &Path, name: &str, rotational: &str, model: &str) {
        let dev = sys.join("devices/pci0000:00").join(name);
        std::fs::create_dir_all(dev.join("queue")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(dev.join("device")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dev.join("queue/rotational"), rotational).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dev.join("device/model"), model).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(sys.join("class/block")).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(&dev, sys.join("class/block").join(name)).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn devices_are_classified() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sys = dir.path();
        fake_disk(sys, "nvme0n1", "0\n", "Samsung SSD 980\n");
        fake_disk(sys, "sda", "1\n", "WDC WD40EFRX\n");
        fake_disk(sys, "nvme1n1", "0\n", "Amazon Elastic Block Store\n");
        fake_disk(sys, "vda", "0\n", "");
        assert_eq!(classify(sys, "nvme0n1"), DiskKind::Local);
        assert_eq!(classify(sys, "sda"), DiskKind::Rotational);
        assert_eq!(classify(sys, "nvme1n1"), DiskKind::Network);
        assert_eq!(classify(sys, "vda"), DiskKind::Virtual);
        assert_eq!(classify(sys, "nbd0"), DiskKind::Network);
    }

    #[test]
    fn partitions_and_mapped_devices_resolve_to_disks() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sys = dir.path();
        fake_disk(sys, "nvme0n1", "0\n", "");
        let part = sys.join("devices/pci0000:00/nvme0n1/nvme0n1p2");
        std::fs::create_dir_all(&part).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(part.join("partition"), "2\n").unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(&part, sys.join("class/block/nvme0n1p2")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(whole_disks(sys, "nvme0n1p2"), vec!["nvme0n1".to_owned()]);
        let dm = sys.join("devices/virtual/block/dm-0");
        std::fs::create_dir_all(dm.join("slaves")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dm.join("slaves/nvme0n1p2"), "").unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(&dm, sys.join("class/block/dm-0")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(whole_disks(sys, "dm-0"), vec!["nvme0n1".to_owned()]);
    }

    #[test]
    fn zpool_listing_and_usage() {
        let out = "tank\t928G\t100G\t828G\t-\t-\t1%\t10%\t1.00x\tONLINE\t-\n\
                   \t/dev/disk/by-id/nvme-Samsung_1-part1\t928G\t100G\t828G\t-\t-\t1%\t10.7%\t-\tONLINE\n";
        assert_eq!(zpool_devices(out), vec![PathBuf::from("/dev/disk/by-id/nvme-Samsung_1-part1")]);
        assert_eq!(used_percent(85, 15), Some(85));
        assert_eq!(used_percent(0, 0), None);
    }
}
