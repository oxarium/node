//! CNI plugin invocation (exec protocol, CNI spec 1.0): the `bridge` plugin
//! with `static` IPAM, and `loopback` for the namespace's `lo`. Plugins are executed directly (no shell) with a
//! cleared environment; the network configuration is generated from
//! validated, typed values only.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::json;
use tokio::io::AsyncWriteExt;

use super::{BRIDGE_INTERFACE, NetError};
use crate::validate::Ipv4Net;

pub const NETWORK_NAME: &str = "oxarium";
const PLUGIN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Cni {
    bin_dir: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Add,
    Del,
}

impl Command {
    fn as_str(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Del => "DEL",
        }
    }
}

/// Bridge network configuration for one container address. `only`: the one network that it reaches
/// beside its own; `None`: all of them. `mtu`: the largest packet the way out of the server takes,
/// when that is less than usual (`host::uplink_mtu`).
pub fn bridge_config(
    subnet: &Ipv4Net,
    gateway: Ipv4Addr,
    address: Ipv4Addr,
    only: Option<&Ipv4Net>,
    mtu: Option<u32>,
) -> serde_json::Value {
    let destination = only.map_or("0.0.0.0/0".to_owned(), Ipv4Net::to_string);
    let mut config = json!({
        "cniVersion": "1.0.0",
        "name": NETWORK_NAME,
        "type": "bridge",
        "bridge": BRIDGE_INTERFACE,
        "isGateway": true,
        // Masquerade is done by the agent's nftables table, which exempts
        // overlay destinations so source addresses survive across nodes.
        "ipMasq": false,
        "hairpinMode": true,
        "ipam": {
            "type": "static",
            "addresses": [ { "address": format!("{address}/{}", subnet.prefix()), "gateway": gateway.to_string() } ],
            "routes": [ { "dst": destination, "gw": gateway.to_string() } ]
        }
    });
    if let (Some(mtu), Some(config)) = (mtu, config.as_object_mut()) {
        config.insert("mtu".to_owned(), json!(mtu));
    }
    config
}

/// Configuration of the `loopback` plugin: it sets `lo` up and checks that
/// 127.0.0.1 is there. A namespace the agent creates itself starts with
/// `lo` down (runc only configures loopback in a namespace it creates), and
/// without it an instance reaches neither 127.0.0.1 nor its own address.
pub fn loopback_config() -> serde_json::Value {
    json!({ "cniVersion": "1.0.0", "name": "lo", "type": "loopback" })
}

impl Cni {
    pub fn new(bin_dir: impl Into<PathBuf>) -> Self {
        Self { bin_dir: bin_dir.into() }
    }

    pub fn plugin_available(&self, plugin: &str) -> bool {
        self.bin_dir.join(plugin).is_file()
    }

    /// Runs the `bridge` plugin. `netns` may be empty for DEL when the
    /// namespace is already gone (allowed by the spec).
    pub async fn exec(
        &self,
        command: Command,
        container_id: &str,
        netns: Option<&Path>,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, NetError> {
        self.exec_plugin("bridge", "eth0", command, container_id, netns, config).await
    }

    /// Sets the loopback interface of a new namespace up (`loopback` plugin).
    pub async fn loopback_up(&self, container_id: &str, netns: &Path) -> Result<(), NetError> {
        self.exec_plugin("loopback", "lo", Command::Add, container_id, Some(netns), &loopback_config())
            .await
            .map(|_| ())
    }

    async fn exec_plugin(
        &self,
        plugin: &str,
        ifname: &str,
        command: Command,
        container_id: &str,
        netns: Option<&Path>,
        config: &serde_json::Value,
    ) -> Result<serde_json::Value, NetError> {
        let plugin = self.bin_dir.join(plugin);
        let stdin = serde_json::to_vec(config).map_err(|e| NetError(e.to_string()))?;
        let mut child = tokio::process::Command::new(&plugin)
            .env_clear()
            .env("CNI_COMMAND", command.as_str())
            .env("CNI_CONTAINERID", container_id)
            .env("CNI_NETNS", netns.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default())
            .env("CNI_IFNAME", ifname)
            .env("CNI_PATH", &self.bin_dir)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| NetError(format!("cannot run {}: {e}", plugin.display())))?;
        if let Some(mut input) = child.stdin.take() {
            input.write_all(&stdin).await.map_err(|e| NetError(format!("CNI stdin: {e}")))?;
        }
        let output = tokio::time::timeout(PLUGIN_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| NetError(format!("CNI {} timed out", command.as_str())))?
            .map_err(|e| NetError(format!("CNI {}: {e}", command.as_str())))?;
        let stdout = &output.stdout[..output.stdout.len().min(MAX_OUTPUT)];
        if !output.status.success() {
            let detail = serde_json::from_slice::<serde_json::Value>(stdout)
                .ok()
                .and_then(|v| v.get("msg").and_then(|m| m.as_str()).map(str::to_owned))
                .unwrap_or_else(|| {
                    String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(2048)]).into_owned()
                });
            return Err(NetError(format!("CNI {} failed: {detail}", command.as_str())));
        }
        if command == Command::Del || stdout.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(stdout).map_err(|e| NetError(format!("CNI result: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_config_uses_static_ipam_without_masquerade() {
        let subnet: Ipv4Net = "10.96.7.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let (gateway, address) = (Ipv4Addr::new(10, 96, 7, 1), Ipv4Addr::new(10, 96, 7, 9));
        let config = |mtu| bridge_config(&subnet, gateway, address, None, mtu);
        let cfg = config(None);
        assert_eq!(cfg.pointer("/bridge"), Some(&json!("oxarium-br0")));
        assert_eq!(cfg.pointer("/ipMasq"), Some(&json!(false)));
        assert_eq!(cfg.pointer("/ipam/type"), Some(&json!("static")));
        assert_eq!(cfg.pointer("/ipam/addresses/0/address"), Some(&json!("10.96.7.9/24")));
        assert_eq!(cfg.pointer("/mtu"), None, "the plugin's own (1500)");
        assert_eq!(config(Some(1450)).pointer("/mtu"), Some(&json!(1450)));
        assert_eq!(cfg.pointer("/ipam/routes"), Some(&json!([{ "dst": "0.0.0.0/0", "gw": "10.96.7.1" }])));
        let closed = bridge_config(&subnet, gateway, address, Some(&subnet), None);
        assert_eq!(closed.pointer("/ipam/routes"), Some(&json!([{ "dst": "10.96.7.0/24", "gw": "10.96.7.1" }])));
    }

    /// The plugin is run with the interface name and configuration it is
    /// given: `loopback_up` asks the `loopback` plugin to ADD `lo` in the
    /// instance's namespace.
    #[tokio::test]
    async fn loopback_up_runs_the_loopback_plugin_on_lo() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("oxarium-cni-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let seen = dir.join("seen");
        let script = format!(
            "#!/bin/sh\nprintf '%s %s %s %s ' \"$CNI_COMMAND\" \"$CNI_IFNAME\" \"$CNI_NETNS\" \"$CNI_CONTAINERID\" > {seen}\ncat >> {seen}\necho '{{}}'\n",
            seen = seen.display()
        );
        let plugin = dir.join("loopback");
        std::fs::write(&plugin, script).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        let cni = Cni::new(&dir);
        cni.loopback_up("i-x-g1", Path::new("/run/netns/i-x-g1")).await.unwrap_or_else(|e| panic!("{e}"));
        let got = std::fs::read_to_string(&seen).unwrap_or_else(|e| panic!("{e}"));
        let (head, config) = got.split_at(got.find('{').unwrap_or_else(|| panic!("no config in {got:?}")));
        assert_eq!(head, "ADD lo /run/netns/i-x-g1 i-x-g1 ");
        assert_eq!(serde_json::from_str::<serde_json::Value>(config).ok(), Some(loopback_config()));
        assert_eq!(loopback_config().pointer("/type"), Some(&json!("loopback")));
        // Without the plugin the error names it.
        let missing = Cni::new(dir.join("none"));
        let err = missing.loopback_up("i-x-g1", Path::new("/run/netns/i-x-g1")).await;
        assert!(matches!(err, Err(NetError(m)) if m.contains("loopback")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
