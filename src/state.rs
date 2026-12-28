//! The agent's state directory (default `/var/lib/oxarium-node`, mode 0700).
//!
//! Layout:
//!
//! | file | mode | content |
//! | --- | --- | --- |
//! | `node.json` | 0600 | node id, control plane URL, CA pin, addresses |
//! | `node.key` | 0600 | P-256 private key (PKCS#8 PEM), never leaves the node |
//! | `node.crt` | 0600 | client certificate (24 h) |
//! | `ca.crt` | 0600 | fleet CA (pinned at join) |
//! | `wireguard.key` | 0600 | WireGuard private key (base64) |
//! | `desired.json` | 0600 | last accepted desired state (raw JSON; what apps' files hold is sealed) |
//! | `operations.json` | 0600 | operation ids already run (at-most-once) |
//! | `commands.json` | 0600 | ids of the commands in containers, and how far each is ([`crate::exec`]) |
//! | `runtime.json` | 0600 | per-instance restart counters |
//! | `sandboxes/<id>.json` | 0600 | what has become of each sandbox ([`crate::sandbox::record`]) |
//! | `addresses.json` | 0600 | the instances' addresses, those left a moment ago too |
//! | `status.json` | 0600 | last report, for `oxarium-node status` |
//!
//! Every write goes to a temporary file created with its final mode
//! (`O_EXCL`), is fsynced, renamed over the target and the directory is
//! fsynced, so a crash never leaves a truncated key or state file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// Identity of a joined node (`node.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRecord {
    pub node_id: String,
    pub server_url: String,
    pub ca_pin: String,
    pub pool: String,
    pub overlay_address: String,
    pub instance_subnet: String,
    /// The address the node joined with (given or detected). Absent in
    /// records written before it was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_address: Option<std::net::IpAddr>,
    #[serde(with = "time::serde::rfc3339")]
    pub joined_at: time::OffsetDateTime,
    /// Server's hint for the next renewal (the agent also applies the 2/3
    /// lifetime rule and uses the earlier of the two).
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub renew_after: Option<time::OffsetDateTime>,
}

#[derive(Clone, Debug)]
pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    /// Opens (and creates, mode 0700) the state directory. An existing
    /// directory that is group/world accessible is tightened to 0700.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        if !root.exists() {
            fs::DirBuilder::new().recursive(true).mode(DIR_MODE).create(&root)?;
        }
        let meta = fs::metadata(&root)?;
        if !meta.is_dir() {
            return Err(io::Error::other(format!("{} is not a directory", root.display())));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(&root, fs::Permissions::from_mode(DIR_MODE))?;
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn node_path(&self) -> PathBuf {
        self.path("node.json")
    }
    pub fn key_path(&self) -> PathBuf {
        self.path("node.key")
    }
    pub fn cert_path(&self) -> PathBuf {
        self.path("node.crt")
    }
    pub fn ca_path(&self) -> PathBuf {
        self.path("ca.crt")
    }
    pub fn wireguard_key_path(&self) -> PathBuf {
        self.path("wireguard.key")
    }
    pub fn desired_path(&self) -> PathBuf {
        self.path("desired.json")
    }
    pub fn operations_path(&self) -> PathBuf {
        self.path("operations.json")
    }
    pub fn commands_path(&self) -> PathBuf {
        self.path("commands.json")
    }
    pub fn runtime_path(&self) -> PathBuf {
        self.path("runtime.json")
    }
    pub fn addresses_path(&self) -> PathBuf {
        self.path("addresses.json")
    }
    pub fn sandboxes_path(&self) -> PathBuf {
        self.path("sandboxes")
    }
    pub fn sandbox_images_path(&self) -> PathBuf {
        self.path("sandbox-images.json")
    }
    pub fn status_path(&self) -> PathBuf {
        self.path("status.json")
    }

    pub fn is_joined(&self) -> bool {
        self.node_path().exists() && self.key_path().exists() && self.cert_path().exists() && self.ca_path().exists()
    }

    pub fn read_node(&self) -> io::Result<NodeRecord> {
        self.read_json(&self.node_path())
    }

    pub fn write_node(&self, node: &NodeRecord) -> io::Result<()> {
        self.write_json(&self.node_path(), node)
    }

    /// Reads a file, refusing anything larger than `limit` bytes.
    pub fn read_limited(&self, path: &Path, limit: u64) -> io::Result<Vec<u8>> {
        let meta = fs::metadata(path)?;
        if meta.len() > limit {
            return Err(io::Error::other(format!("{} is larger than {limit} bytes", path.display())));
        }
        fs::read(path)
    }

    pub fn read_json<T: DeserializeOwned>(&self, path: &Path) -> io::Result<T> {
        let bytes = self.read_limited(path, 8 * 1024 * 1024)?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
    }

    /// Like [`read_json`](Self::read_json) but a missing file is `Ok(None)`.
    pub fn read_json_opt<T: DeserializeOwned>(&self, path: &Path) -> io::Result<Option<T>> {
        match self.read_json(path) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn write_json<T: Serialize>(&self, path: &Path, value: &T) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
        write_atomic(path, &bytes)
    }

    /// Makes a folder in this one, unless it is there. It is on the disk when this returns.
    pub fn make_folder(&self, path: &Path) -> io::Result<()> {
        if path.is_dir() {
            return Ok(());
        }
        fs::DirBuilder::new().recursive(true).mode(DIR_MODE).create(path)?;
        sync_dir(&self.root)
    }

    /// Removes every credential and cached state ("fencing" after
    /// `node_revoked`). Key material is overwritten before unlinking.
    pub fn wipe_credentials(&self) -> io::Result<()> {
        let mut first_error = None;
        for path in [
            self.key_path(),
            self.wireguard_key_path(),
            self.cert_path(),
            self.ca_path(),
            self.node_path(),
            self.desired_path(),
            self.operations_path(),
            self.commands_path(),
            self.runtime_path(),
            self.addresses_path(),
        ] {
            if let Err(e) = shred_and_remove(&path)
                && e.kind() != io::ErrorKind::NotFound
                && first_error.is_none()
            {
                first_error = Some(e);
            }
        }
        sync_dir(&self.root)?;
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Writes `bytes` to `path` atomically with mode 0600.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_mode(path, bytes, FILE_MODE)
}

pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_atomic_owned(path, bytes, mode, None)
}

/// Like [`write_atomic_mode`], with the owner set before the rename, so the
/// file is never visible with the wrong owner (identity files of a
/// workload running as another user).
pub fn write_atomic_owned(path: &Path, bytes: &[u8], mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("path has no parent"))?;
    let name = path.file_name().ok_or_else(|| io::Error::other("path has no file name"))?.to_string_lossy();
    let mut suffix = [0u8; 6];
    getrandom::fill(&mut suffix).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(".{name}.{}.tmp", data_encoding::HEXLOWER.encode(&suffix)));
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        // `mode` above is filtered by the umask (`UMask=0077` in oxarium-node.service): files
        // Postgres must read (0644) would end up 0600. fchmod is not.
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn shred_and_remove(path: &Path) -> io::Result<()> {
    let len = fs::metadata(path)?.len();
    if len > 0 && len <= 1024 * 1024 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.write_all(&vec![0u8; len as usize])?;
        file.sync_all()?;
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_writes_keep_the_mode_whatever_the_umask() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = tmp.path().join("shared.conf");
        // 0666 is what any umask but 000 would cut down.
        write_atomic_owned(&path, b"x", 0o666, None).unwrap_or_else(|e| panic!("{e}"));
        let mode = fs::metadata(&path).unwrap_or_else(|e| panic!("{e}")).permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
    }

    #[test]
    fn atomic_writes_use_0600_and_dir_is_0700() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path().join("state");
        let dir = StateDir::open(&root).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::metadata(&root).map(|m| m.permissions().mode() & 0o777).ok(), Some(0o700));
        let path = dir.key_path();
        write_atomic(&path, b"secret").unwrap_or_else(|e| panic!("{e}"));
        write_atomic(&path, b"secret2").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::read(&path).ok().as_deref(), Some(&b"secret2"[..]));
        assert_eq!(fs::metadata(&path).map(|m| m.permissions().mode() & 0o777).ok(), Some(0o600));
        // No temporary files left behind.
        let leftovers = fs::read_dir(&root).map(|d| d.count()).unwrap_or(0);
        assert_eq!(leftovers, 1);
    }

    #[test]
    fn node_record_keeps_the_advertise_address_and_reads_older_records() {
        let old = r#"{"node_id":"n","server_url":"https://cp:8443","ca_pin":"sha256:00","pool":"edge",
            "overlay_address":"10.90.0.1","instance_subnet":"10.96.1.0/24","joined_at":"2026-01-01T00:00:00Z"}"#;
        let mut record: NodeRecord = serde_json::from_str(old).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(record.advertise_address, None);
        record.advertise_address = Some("172.26.0.9".parse().unwrap_or_else(|e| panic!("{e}")));
        let json = serde_json::to_string(&record).unwrap_or_else(|e| panic!("{e}"));
        assert!(json.contains(r#""advertise_address":"172.26.0.9""#), "{json}");
        assert_eq!(serde_json::from_str::<NodeRecord>(&json).ok(), Some(record));
    }

    #[test]
    fn loose_directory_permissions_are_tightened() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path().join("state");
        fs::create_dir(&root).unwrap_or_else(|e| panic!("{e}"));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        StateDir::open(&root).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::metadata(&root).map(|m| m.permissions().mode() & 0o777).ok(), Some(0o700));
    }

    #[test]
    fn wipe_removes_credentials() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let dir = StateDir::open(tmp.path().join("s")).unwrap_or_else(|e| panic!("{e}"));
        for p in [dir.key_path(), dir.cert_path(), dir.ca_path(), dir.node_path(), dir.wireguard_key_path()] {
            write_atomic(&p, b"x").unwrap_or_else(|e| panic!("{e}"));
        }
        assert!(dir.is_joined());
        dir.wipe_credentials().unwrap_or_else(|e| panic!("{e}"));
        assert!(!dir.is_joined());
        assert!(!dir.wireguard_key_path().exists());
    }
}
