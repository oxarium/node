//! Agent configuration: defaults < `/etc/oxarium-node/config.toml` < environment
//! (`OXARIUM_NODE_*`) < command-line flags. Validated once; all problems are
//! reported together.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::telemetry::LogFormat;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/oxarium-node/config.toml";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/oxarium-node";

#[derive(Clone, Debug)]
pub struct Config {
    pub state_dir: PathBuf,
    /// Volatile runtime files: netns pins, CNI config, resolv.conf (tmpfs).
    pub run_dir: PathBuf,
    /// Where the shims write instance stdout/stderr (read by the log
    /// collector).
    pub log_dir: PathBuf,
    pub containerd_socket: PathBuf,
    pub containerd_namespace: String,
    /// Stop containerd after this long without a change (`compute.md`,
    /// "containerd while nothing changes"); `None`: never (the default).
    pub containerd_idle_stop: Option<Duration>,
    /// The systemd unit that runs containerd.
    pub containerd_unit: String,
    pub snapshotter: String,
    pub cni_bin_dir: PathBuf,
    pub nft_binary: PathBuf,
    /// Directories searched for `containerd-shim-runsc-v1` (gVisor).
    pub shim_search_path: Vec<PathBuf>,
    /// `direct_runc`: the agent runs the tasks of the routers with runc
    /// itself, without a containerd shim each (`agent`: as its children;
    /// `systemd`: in transient systemd services, for an agent in a
    /// sandboxed unit). `off` (the default): every task has a shim.
    pub direct_runc: Option<crate::runtime::containerd::Launcher>,
    /// `storage.driver`.
    pub storage_driver: StorageKind,
    /// `storage.zfs_parent` (driver `zfs`), e.g. `tank/oxarium`.
    pub zfs_parent: Option<String>,
    /// `storage.dir`: root of the `dir` driver and mount root of `zfs`
    /// datasets.
    pub storage_dir: PathBuf,
    /// Registries pulled from over plain HTTP (`host[:port]`). Dev only.
    pub insecure_registries: Vec<String>,
    /// `registry_hosts_dir` / `OXARIUM_NODE_REGISTRY_HOSTS_DIR`: containerd's
    /// hosts directory for the registries that have one there (the installer's
    /// registry, pulled over loopback). An absolute path.
    pub registry_hosts_dir: Option<PathBuf>,
    /// Static `/etc/hosts` entries for instances (`name=ip`). Dev only.
    pub instance_hosts: Vec<(String, Ipv4Addr)>,
    /// Port of the wake API on the overlay address (0 disables it).
    pub wake_port: u16,
    /// `local_storage_port`: a local object storage (self-host `--local-s3`) listens on the
    /// bridge gateway on this port; the agent keeps the bridge up from the start and lets only
    /// postgres instances reach it. Unset: no such port is opened.
    pub local_storage_port: Option<u16>,
    /// Filesystem whose usage is reported (containerd's root).
    pub disk_path: PathBuf,
    pub instance_dns: Vec<Ipv4Addr>,
    pub log_format: LogFormat,
    pub log_level: String,
    pub stop_timeout: Duration,
    pub pids_limit: u32,
    pub wireguard_listen_port: u16,
    pub advertise_address: Option<IpAddr>,
    pub labels: BTreeMap<String, String>,
    pub resync_interval: Duration,
    /// So long nobody may know whether a database or one of the platform's containers runs that ran at the last look.
    /// Then it starts again. (Shorter only for tests.)
    pub unknown_for: Duration,
    pub max_log_bytes: u64,
    /// Age at which a log chunk is closed (contract: 60 s; shorter only
    /// for tests).
    /// Workspaces of `build` instances.
    pub build_dir: PathBuf,
    /// `build` instances that run at the same time (1 to 16).
    pub max_builds: usize,
    /// No image prefetch at or above this disk use of `disk_path`, percent
    /// (10 to 95, default 70; fleet-protocol.md "Image prefetch").
    pub prefetch_disk_percent: u8,
    /// `disk_path` is full at this use, percent: no image comes for a sandbox, and those that were loaded ahead go. As the
    /// control plane has it (fleet-protocol.md). (Another only for tests.)
    pub full_disk_percent: u8,
    pub log_chunk_seconds: u64,
    /// Storage hosts (`host:port`) outside the operator's own network that
    /// chunks may be uploaded to over plain HTTP. Tests only.
    pub insecure_upload_hosts: Vec<String>,
    /// Memory kept free when an instance wakes (`MemAvailable` below the
    /// instance's need plus this puts the longest-idle instance to sleep).
    pub wake_memory_reserve_bytes: u64,
    /// What all containers together leave to the server itself ([`crate::cgroup::limit_all`]). 0: they have no limit
    /// together. Unset: by the size of the server.
    pub server_reserve_bytes: Option<u64>,
    /// Bytes per second a base backup may read (`WALG_DISK_RATE_LIMIT`;
    /// 0 = no limit). Background work shares the node (#38).
    pub backup_disk_rate_limit: u64,
    /// Bytes per second a base backup may upload (`WALG_NETWORK_RATE_LIMIT`).
    pub backup_network_rate_limit: u64,
    /// Seconds between two shipments of the WAL a paid database is writing
    /// (its RPO when the node is lost; database.md). 0 turns it off (RPO
    /// back to `archive_timeout`); 1 to 60, default 3.
    pub wal_tail_seconds: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            run_dir: PathBuf::from("/run/oxarium-node"),
            log_dir: PathBuf::from("/var/log/oxarium-node"),
            containerd_socket: PathBuf::from("/run/containerd/containerd.sock"),
            containerd_namespace: "oxarium".to_owned(),
            containerd_idle_stop: None,
            containerd_unit: "containerd.service".to_owned(),
            snapshotter: "overlayfs".to_owned(),
            cni_bin_dir: PathBuf::from("/opt/cni/bin"),
            nft_binary: PathBuf::from("/usr/sbin/nft"),
            shim_search_path: ["/usr/local/bin", "/usr/bin", "/usr/local/sbin", "/usr/sbin"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            direct_runc: None,
            storage_driver: StorageKind::Dir,
            zfs_parent: None,
            storage_dir: PathBuf::from("/var/lib/oxarium-node/volumes"),
            insecure_registries: Vec::new(),
            registry_hosts_dir: None,
            instance_hosts: Vec::new(),
            wake_port: 8491,
            local_storage_port: None,
            disk_path: PathBuf::from("/var/lib/containerd"),
            instance_dns: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)],
            log_format: LogFormat::Json,
            log_level: "info".to_owned(),
            stop_timeout: Duration::from_secs(10),
            pids_limit: 4096,
            wireguard_listen_port: 51820,
            advertise_address: None,
            labels: BTreeMap::new(),
            resync_interval: Duration::from_secs(10),
            unknown_for: Duration::from_secs(60),
            max_log_bytes: 16 * 1024 * 1024,
            build_dir: PathBuf::from("/var/lib/oxarium-node/builds"),
            max_builds: 2,
            prefetch_disk_percent: 70,
            full_disk_percent: 80,
            log_chunk_seconds: 60,
            insecure_upload_hosts: Vec::new(),
            wake_memory_reserve_bytes: crate::app::pressure::DEFAULT_RESERVE_BYTES,
            server_reserve_bytes: None,
            backup_disk_rate_limit: 64 * 1024 * 1024,
            wal_tail_seconds: 3,
            backup_network_rate_limit: 32 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StorageKind {
    #[default]
    Dir,
    Zfs,
}

/// `[storage]` table.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileStorage {
    driver: Option<String>,
    zfs_parent: Option<String>,
    dir: Option<PathBuf>,
}

/// `host[:port]` of a registry.
fn valid_registry(s: &str) -> bool {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p > 0))
}

fn valid_host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// `config.toml`; every key optional, unknown keys rejected.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    state_dir: Option<PathBuf>,
    run_dir: Option<PathBuf>,
    log_dir: Option<PathBuf>,
    containerd_socket: Option<PathBuf>,
    containerd_namespace: Option<String>,
    containerd_idle_stop_seconds: Option<u64>,
    containerd_unit: Option<String>,
    snapshotter: Option<String>,
    cni_bin_dir: Option<PathBuf>,
    nft_binary: Option<PathBuf>,
    shim_search_path: Option<Vec<PathBuf>>,
    direct_runc: Option<String>,
    local_storage_port: Option<u16>,
    storage_dir: Option<PathBuf>,
    disk_path: Option<PathBuf>,
    instance_dns: Option<Vec<String>>,
    log_format: Option<String>,
    log_level: Option<String>,
    stop_timeout_seconds: Option<u64>,
    pids_limit: Option<u32>,
    wireguard_listen_port: Option<u16>,
    advertise_address: Option<String>,
    labels: Option<BTreeMap<String, String>>,
    max_log_bytes: Option<u64>,
    build_dir: Option<PathBuf>,
    max_builds: Option<usize>,
    prefetch_disk_percent: Option<u8>,
    log_chunk_seconds: Option<u64>,
    insecure_upload_hosts: Option<Vec<String>>,
    wake_memory_reserve_bytes: Option<u64>,
    server_reserve_bytes: Option<u64>,
    backup_disk_rate_limit: Option<u64>,
    wal_tail_seconds: Option<u64>,
    backup_network_rate_limit: Option<u64>,
    storage: Option<FileStorage>,
    insecure_registries: Option<Vec<String>>,
    registry_hosts_dir: Option<PathBuf>,
    instance_hosts: Option<Vec<String>>,
}

/// Overrides from the command line (only what the CLI exposes).
#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub config_path: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub advertise_address: Option<String>,
    pub labels: Vec<String>,
}

impl Config {
    /// Loads the configuration. A missing default config file is fine; a
    /// missing explicitly named one is an error.
    pub fn load(overrides: &Overrides) -> Result<Self, String> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let (path, explicit) = match (&overrides.config_path, env("OXARIUM_NODE_CONFIG")) {
            (Some(p), _) => (p.clone(), true),
            (None, Some(p)) => (PathBuf::from(p), true),
            (None, None) => (PathBuf::from(DEFAULT_CONFIG_PATH), false),
        };
        let file = read_file_config(&path, explicit)?;
        Self::build(file, &env, overrides)
    }

    fn build(file: FileConfig, env: &dyn Fn(&str) -> Option<String>, overrides: &Overrides) -> Result<Self, String> {
        let mut c = Self::default();
        let mut errors = Vec::new();

        macro_rules! set {
            ($field:ident, $file:expr, $env:literal) => {
                if let Some(v) = $file {
                    c.$field = v;
                }
                if let Some(v) = env($env) {
                    c.$field = v.into();
                }
            };
        }
        set!(state_dir, file.state_dir, "OXARIUM_NODE_STATE_DIR");
        set!(run_dir, file.run_dir, "OXARIUM_NODE_RUN_DIR");
        set!(log_dir, file.log_dir, "OXARIUM_NODE_LOG_DIR");
        set!(containerd_socket, file.containerd_socket, "OXARIUM_NODE_CONTAINERD_SOCKET");
        set!(containerd_namespace, file.containerd_namespace, "OXARIUM_NODE_CONTAINERD_NAMESPACE");
        set!(snapshotter, file.snapshotter, "OXARIUM_NODE_SNAPSHOTTER");
        set!(cni_bin_dir, file.cni_bin_dir, "OXARIUM_NODE_CNI_BIN_DIR");
        set!(nft_binary, file.nft_binary, "OXARIUM_NODE_NFT_BINARY");
        set!(build_dir, file.build_dir, "OXARIUM_NODE_BUILD_DIR");
        let max_builds = match env("OXARIUM_NODE_MAX_BUILDS") {
            Some(v) => v.parse::<usize>().ok(),
            None => Some(file.max_builds.unwrap_or(c.max_builds)),
        };
        match max_builds {
            Some(n) if (1..=16).contains(&n) => c.max_builds = n,
            _ => errors.push("max_builds must be between 1 and 16".to_owned()),
        }
        let prefetch = match env("OXARIUM_NODE_PREFETCH_DISK_PERCENT") {
            Some(v) => v.parse::<u8>().ok(),
            None => Some(file.prefetch_disk_percent.unwrap_or(c.prefetch_disk_percent)),
        };
        match prefetch {
            Some(n) if (10..=95).contains(&n) => c.prefetch_disk_percent = n,
            _ => errors.push("prefetch_disk_percent must be between 10 and 95".to_owned()),
        }
        let wal_tail = match env("OXARIUM_NODE_WAL_TAIL_SECONDS") {
            Some(v) => v.parse::<u64>().ok(),
            None => Some(file.wal_tail_seconds.unwrap_or(c.wal_tail_seconds)),
        };
        match wal_tail {
            Some(n) if n <= 60 => c.wal_tail_seconds = n,
            _ => errors.push("wal_tail_seconds must be between 0 and 60".to_owned()),
        }
        let storage = file.storage.unwrap_or_default();
        set!(storage_dir, file.storage_dir.or(storage.dir), "OXARIUM_NODE_STORAGE_DIR");
        match env("OXARIUM_NODE_STORAGE_DRIVER").or(storage.driver).as_deref() {
            None | Some("dir") => c.storage_driver = StorageKind::Dir,
            Some("zfs") => c.storage_driver = StorageKind::Zfs,
            Some(other) => errors.push(format!("storage.driver {other:?} must be dir or zfs")),
        }
        c.zfs_parent = env("OXARIUM_NODE_STORAGE_ZFS_PARENT").or(storage.zfs_parent);
        if c.storage_driver == StorageKind::Zfs {
            match &c.zfs_parent {
                Some(p) if crate::storage::zfs::valid_parent(p) => {}
                Some(_) => errors.push("storage.zfs_parent must be a dataset name such as tank/oxarium".to_owned()),
                None => errors.push("storage.driver zfs needs storage.zfs_parent".to_owned()),
            }
        }
        match env("OXARIUM_NODE_DIRECT_RUNC").or(file.direct_runc).as_deref() {
            None | Some("off") => c.direct_runc = None,
            Some("agent") => c.direct_runc = Some(crate::runtime::containerd::Launcher::Agent),
            Some("systemd") => {
                c.direct_runc = Some(crate::runtime::containerd::Launcher::Systemd(PathBuf::from("systemd-run")));
            }
            Some(other) => errors.push(format!("direct_runc {other:?} must be off, agent or systemd")),
        }
        let storage_port = match env("OXARIUM_NODE_LOCAL_STORAGE_PORT") {
            Some(v) => Some(v.parse::<u16>().ok()),
            None => file.local_storage_port.map(Some),
        };
        match storage_port {
            None => c.local_storage_port = None,
            Some(Some(port))
                if port >= 1024 && port != c.wake_port && port != crate::network::firewall::POSTGRES_PORT =>
            {
                c.local_storage_port = Some(port);
            }
            Some(_) => errors
                .push("local_storage_port must be a port from 1024 to 65535, not the wake port or 5432".to_owned()),
        }
        let list = |v: String| v.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        if let Some(registries) = env("OXARIUM_NODE_INSECURE_REGISTRIES").map(list).or(file.insecure_registries) {
            for r in &registries {
                if !valid_registry(r) {
                    errors.push(format!("insecure registry {r:?} must be host[:port]"));
                }
            }
            c.insecure_registries = registries;
        }
        if let Some(dir) = env("OXARIUM_NODE_REGISTRY_HOSTS_DIR").map(PathBuf::from).or(file.registry_hosts_dir) {
            if dir.is_absolute() {
                c.registry_hosts_dir = Some(dir);
            } else {
                errors.push(format!("registry_hosts_dir {} must be an absolute path", dir.display()));
            }
        }
        if let Some(hosts) = env("OXARIUM_NODE_INSECURE_UPLOAD_HOSTS").map(list).or(file.insecure_upload_hosts) {
            for h in &hosts {
                if !valid_registry(h) {
                    errors.push(format!("insecure upload host {h:?} must be host[:port]"));
                }
            }
            c.insecure_upload_hosts = hosts;
        }
        let chunk_seconds = match env("OXARIUM_NODE_LOG_CHUNK_SECONDS") {
            Some(v) => v.parse::<u64>().ok().or(Some(0)),
            None => file.log_chunk_seconds,
        };
        if let Some(s) = chunk_seconds {
            if (1..=60).contains(&s) {
                c.log_chunk_seconds = s;
            } else {
                errors.push("log_chunk_seconds must be between 1 and 60".to_owned());
            }
        }
        if let Some(hosts) = env("OXARIUM_NODE_INSTANCE_HOSTS").map(list).or(file.instance_hosts) {
            for h in hosts {
                match h.split_once('=').map(|(n, ip)| (n.trim(), ip.trim().parse::<Ipv4Addr>())) {
                    Some((name, Ok(ip))) if valid_host_name(name) => c.instance_hosts.push((name.to_owned(), ip)),
                    _ => errors.push(format!("instance host {h:?} must be name=IPv4")),
                }
            }
        }
        set!(disk_path, file.disk_path, "OXARIUM_NODE_DISK_PATH");
        set!(log_level, file.log_level, "OXARIUM_NODE_LOG_LEVEL");
        if let Some(v) = file.shim_search_path {
            c.shim_search_path = v;
        }
        if let Some(state_dir) = &overrides.state_dir {
            c.state_dir = state_dir.clone();
        }

        if let Some(v) = env("OXARIUM_NODE_LOG_FORMAT").or(file.log_format) {
            match v.parse() {
                Ok(f) => c.log_format = f,
                Err(e) => errors.push(e),
            }
        }
        let dns = env("OXARIUM_NODE_INSTANCE_DNS")
            .map(|v| v.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect::<Vec<_>>())
            .or(file.instance_dns);
        if let Some(list) = dns {
            let parsed: Result<Vec<Ipv4Addr>, _> = list.iter().map(|s| s.parse::<Ipv4Addr>()).collect();
            match parsed {
                Ok(v) if !v.is_empty() && v.len() <= 3 => c.instance_dns = v,
                _ => errors.push("instance_dns must list 1–3 IPv4 addresses".to_owned()),
            }
        }
        match file.containerd_idle_stop_seconds {
            None | Some(0) => c.containerd_idle_stop = None,
            Some(s) if (30..=86_400).contains(&s) => c.containerd_idle_stop = Some(Duration::from_secs(s)),
            Some(_) => errors.push("containerd_idle_stop_seconds must be 0 (off) or between 30 and 86400".to_owned()),
        }
        if let Some(unit) = file.containerd_unit {
            if crate::runtime::idle::valid_unit(&unit) {
                c.containerd_unit = unit;
            } else {
                errors.push("containerd_unit must be a systemd service name such as containerd.service".to_owned());
            }
        }
        if let Some(s) = file.stop_timeout_seconds {
            if (1..=300).contains(&s) {
                c.stop_timeout = Duration::from_secs(s);
            } else {
                errors.push("stop_timeout_seconds must be between 1 and 300".to_owned());
            }
        }
        if let Some(p) = file.pids_limit {
            if (64..=1_048_576).contains(&p) {
                c.pids_limit = p;
            } else {
                errors.push("pids_limit must be between 64 and 1048576".to_owned());
            }
        }
        if let Some(p) = file.wireguard_listen_port {
            if p == 0 {
                errors.push("wireguard_listen_port must not be 0".to_owned());
            } else {
                c.wireguard_listen_port = p;
            }
        }
        let reserve = match env("OXARIUM_NODE_WAKE_MEMORY_RESERVE_BYTES") {
            Some(v) => match v.parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    errors.push("wake_memory_reserve_bytes must be a number of bytes".to_owned());
                    None
                }
            },
            None => file.wake_memory_reserve_bytes,
        };
        if let Some(n) = reserve {
            c.wake_memory_reserve_bytes = n;
        }
        c.server_reserve_bytes = match env("OXARIUM_NODE_SERVER_RESERVE_BYTES").map(|v| v.parse::<u64>()) {
            Some(Ok(n)) => Some(n),
            Some(Err(_)) => {
                errors.push("server_reserve_bytes must be a number of bytes".to_owned());
                None
            }
            None => file.server_reserve_bytes,
        };
        for (name, env_name, file_value, target) in [
            (
                "backup_disk_rate_limit",
                "OXARIUM_NODE_BACKUP_DISK_RATE_LIMIT",
                file.backup_disk_rate_limit,
                &mut c.backup_disk_rate_limit,
            ),
            (
                "backup_network_rate_limit",
                "OXARIUM_NODE_BACKUP_NETWORK_RATE_LIMIT",
                file.backup_network_rate_limit,
                &mut c.backup_network_rate_limit,
            ),
        ] {
            match env(env_name).map(|v| v.parse::<u64>()) {
                Some(Ok(n)) => *target = n,
                Some(Err(_)) => errors.push(format!("{name} must be a number of bytes per second")),
                None => {
                    if let Some(n) = file_value {
                        *target = n;
                    }
                }
            }
        }
        if let Some(m) = file.max_log_bytes {
            c.max_log_bytes = m.clamp(1024 * 1024, 1024 * 1024 * 1024);
        }

        let advertise =
            overrides.advertise_address.clone().or(env("OXARIUM_NODE_ADVERTISE_ADDRESS")).or(file.advertise_address);
        if let Some(a) = advertise {
            match a.parse::<IpAddr>() {
                Ok(ip) if !ip.is_unspecified() && !ip.is_multicast() => c.advertise_address = Some(ip),
                _ => errors.push(format!("advertise address {a:?} is not a usable IP address")),
            }
        }

        c.labels = file.labels.unwrap_or_default();
        for item in &overrides.labels {
            match item.split_once('=') {
                Some((k, v)) => {
                    c.labels.insert(k.to_owned(), v.to_owned());
                }
                None => errors.push(format!("--label {item:?} must be key=value")),
            }
        }
        if let Err(e) = crate::validate::validate_labels(&c.labels) {
            errors.push(e.0);
        }

        let ns = &c.containerd_namespace;
        if ns.is_empty()
            || ns.len() > 76
            || !ns.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            errors.push("containerd_namespace must be a short lower-case name".to_owned());
        }
        if !matches!(c.snapshotter.as_str(), "overlayfs" | "native" | "zfs" | "btrfs") {
            errors.push("snapshotter must be overlayfs, native, zfs or btrfs".to_owned());
        }
        for (name, path) in [
            ("state_dir", &c.state_dir),
            ("run_dir", &c.run_dir),
            ("log_dir", &c.log_dir),
            ("containerd_socket", &c.containerd_socket),
            ("cni_bin_dir", &c.cni_bin_dir),
            ("nft_binary", &c.nft_binary),
            ("storage_dir", &c.storage_dir),
            ("build_dir", &c.build_dir),
            ("disk_path", &c.disk_path),
        ] {
            if !path.is_absolute() {
                errors.push(format!("{name} must be an absolute path"));
            }
        }

        if errors.is_empty() { Ok(c) } else { Err(format!("invalid configuration:\n  - {}", errors.join("\n  - "))) }
    }
}

fn read_file_config(path: &Path, explicit: bool) -> Result<FileConfig, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            if text.len() > 64 * 1024 {
                return Err(format!("{} is larger than 64 KiB", path.display()));
            }
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => Ok(FileConfig::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(file: &str, env: &[(&str, &str)], overrides: Overrides) -> Result<Config, String> {
        let file: FileConfig = toml::from_str(file).map_err(|e| e.to_string())?;
        let env: Vec<(String, String)> = env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        let lookup = move |name: &str| env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        Config::build(file, &lookup, &overrides)
    }

    #[test]
    fn precedence_defaults_file_env_flags() {
        let c = build(
            "state_dir = \"/srv/a\"\nlog_level = \"debug\"\n[labels]\nregion = \"ap-southeast-3\"\n",
            &[("OXARIUM_NODE_STATE_DIR", "/srv/b")],
            Overrides { state_dir: Some("/srv/c".into()), labels: vec!["zone=a".into()], ..Default::default() },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.state_dir, PathBuf::from("/srv/c"));
        assert_eq!(c.log_level, "debug");
        assert_eq!(c.labels.len(), 2);
        assert_eq!(c.containerd_namespace, "oxarium");
    }

    #[test]
    fn errors_are_collected() {
        let err = build(
            "pids_limit = 1\ncontainerd_namespace = \"Bad NS\"\n",
            &[("OXARIUM_NODE_LOG_FORMAT", "xml")],
            Overrides { labels: vec!["pool=x".into(), "novalue".into()], ..Default::default() },
        )
        .err()
        .unwrap_or_default();
        for needle in ["pids_limit", "containerd_namespace", "log format", "key=value"] {
            assert!(err.contains(needle), "{needle} missing in {err}");
        }
    }

    #[test]
    fn storage_and_dev_settings() {
        let c = build(
            "[storage]\ndriver = \"zfs\"\nzfs_parent = \"tank/oxarium\"\ndir = \"/srv/volumes\"\n",
            &[
                ("OXARIUM_NODE_INSECURE_REGISTRIES", "oxarium-registry:5000"),
                ("OXARIUM_NODE_INSTANCE_HOSTS", "oxarium-s3=172.18.0.9"),
            ],
            Overrides::default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.storage_driver, StorageKind::Zfs);
        assert_eq!(c.storage_dir, PathBuf::from("/srv/volumes"));
        assert_eq!(c.insecure_registries, vec!["oxarium-registry:5000".to_owned()]);
        assert_eq!(c.instance_hosts, vec![("oxarium-s3".to_owned(), Ipv4Addr::new(172, 18, 0, 9))]);
        let err =
            build("[storage]\ndriver = \"zfs\"\n", &[("OXARIUM_NODE_INSTANCE_HOSTS", "bad")], Overrides::default())
                .err()
                .unwrap_or_default();
        assert!(err.contains("zfs_parent") && err.contains("instance host"), "{err}");
        assert_eq!(build("", &[], Overrides::default()).map(|c| c.storage_driver), Ok(StorageKind::Dir));
    }

    #[test]
    fn local_storage_port() {
        let port =
            |file: &str, env: &[(&str, &str)]| build(file, env, Overrides::default()).map(|c| c.local_storage_port);
        assert_eq!(port("", &[]), Ok(None));
        assert_eq!(port("local_storage_port = 3900\n", &[]), Ok(Some(3900)));
        assert_eq!(port("local_storage_port = 3900\n", &[("OXARIUM_NODE_LOCAL_STORAGE_PORT", "3901")]), Ok(Some(3901)));
        for bad in ["80", "5432", "8491", "x", "70000"] {
            let err = port("", &[("OXARIUM_NODE_LOCAL_STORAGE_PORT", bad)]).err().unwrap_or_default();
            assert!(err.contains("local_storage_port"), "{bad}: {err}");
        }
    }

    #[test]
    fn containerd_idle_stop_is_off_by_default() {
        let idle =
            |file: &str| build(file, &[], Overrides::default()).map(|c| (c.containerd_idle_stop, c.containerd_unit));
        assert_eq!(idle(""), Ok((None, "containerd.service".to_owned())));
        assert_eq!(idle("containerd_idle_stop_seconds = 0\n").map(|c| c.0), Ok(None));
        assert_eq!(
            idle("containerd_idle_stop_seconds = 300\ncontainerd_unit = \"containerd2.service\"\n"),
            Ok((Some(Duration::from_secs(300)), "containerd2.service".to_owned()))
        );
        for bad in ["containerd_idle_stop_seconds = 5\n", "containerd_unit = \"x; reboot\"\n"] {
            let err = idle(bad).err().unwrap_or_default();
            assert!(err.contains("containerd_"), "{bad}: {err}");
        }
    }

    #[test]
    fn what_the_server_keeps_for_itself_follows_its_size_unless_somebody_says_it() {
        let reserve =
            |file: &str, env: &[(&str, &str)]| build(file, env, Overrides::default()).map(|c| c.server_reserve_bytes);
        assert_eq!(reserve("", &[]), Ok(None));
        assert_eq!(reserve("server_reserve_bytes = 0\n", &[]), Ok(Some(0)));
        let env = "OXARIUM_NODE_SERVER_RESERVE_BYTES";
        assert_eq!(reserve("server_reserve_bytes = 0\n", &[(env, "536870912")]), Ok(Some(512 << 20)));
        assert!(reserve("", &[(env, "much")]).is_err_and(|e| e.contains("server_reserve_bytes")));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<FileConfig>("statedir = \"/x\"").is_err());
    }
}
