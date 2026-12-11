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
    /// Instance stdout/stderr logs.
    pub log_dir: PathBuf,
    pub containerd_socket: PathBuf,
    pub containerd_namespace: String,
    pub snapshotter: String,
    pub cni_bin_dir: PathBuf,
    pub nft_binary: PathBuf,
    /// Directories searched for `containerd-shim-runsc-v1` (gVisor).
    pub shim_search_path: Vec<PathBuf>,
    /// Root of the `dir` storage driver.
    pub storage_dir: PathBuf,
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
    pub max_log_bytes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            run_dir: PathBuf::from("/run/oxarium-node"),
            log_dir: PathBuf::from("/var/log/oxarium-node"),
            containerd_socket: PathBuf::from("/run/containerd/containerd.sock"),
            containerd_namespace: "oxarium".to_owned(),
            snapshotter: "overlayfs".to_owned(),
            cni_bin_dir: PathBuf::from("/opt/cni/bin"),
            nft_binary: PathBuf::from("/usr/sbin/nft"),
            shim_search_path: ["/usr/local/bin", "/usr/bin", "/usr/local/sbin", "/usr/sbin"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            storage_dir: PathBuf::from("/var/lib/oxarium-node/volumes"),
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
            max_log_bytes: 16 * 1024 * 1024,
        }
    }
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
    snapshotter: Option<String>,
    cni_bin_dir: Option<PathBuf>,
    nft_binary: Option<PathBuf>,
    shim_search_path: Option<Vec<PathBuf>>,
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
        set!(storage_dir, file.storage_dir, "OXARIUM_NODE_STORAGE_DIR");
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
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<FileConfig>("statedir = \"/x\"").is_err());
    }
}
