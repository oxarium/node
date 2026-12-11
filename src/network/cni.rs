//! CNI plugin invocation (exec protocol, CNI spec 1.0): the `bridge` plugin
//! with `static` IPAM. Plugins are executed directly (no shell) with a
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

/// Bridge network configuration for one container address.
pub fn bridge_config(subnet: &Ipv4Net, gateway: Ipv4Addr, address: Ipv4Addr) -> serde_json::Value {
    json!({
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
            "routes": [ { "dst": "0.0.0.0/0", "gw": gateway.to_string() } ]
        }
    })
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
        let plugin = self.bin_dir.join("bridge");
        let stdin = serde_json::to_vec(config).map_err(|e| NetError(e.to_string()))?;
        let mut child = tokio::process::Command::new(&plugin)
            .env_clear()
            .env("CNI_COMMAND", command.as_str())
            .env("CNI_CONTAINERID", container_id)
            .env("CNI_NETNS", netns.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default())
            .env("CNI_IFNAME", "eth0")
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
        let cfg = bridge_config(&subnet, Ipv4Addr::new(10, 96, 7, 1), Ipv4Addr::new(10, 96, 7, 9));
        assert_eq!(cfg.pointer("/bridge"), Some(&json!("oxarium-br0")));
        assert_eq!(cfg.pointer("/ipMasq"), Some(&json!(false)));
        assert_eq!(cfg.pointer("/ipam/type"), Some(&json!("static")));
        assert_eq!(cfg.pointer("/ipam/addresses/0/address"), Some(&json!("10.96.7.9/24")));
    }
}
