//! The agent's nftables table (`inet oxarium_node`), replaced atomically.
//!
//! Policy (contract "Default policy"):
//! * into the instance subnet: replies to connections instances opened,
//!   traffic from the overlay and instance ranges that arrives over the
//!   WireGuard interface (authenticated by its peer keys and allowed IPs) or
//!   from the local bridge, and the node itself (output path, not filtered)
//!   are allowed; everything else, including fleet source addresses spoofed
//!   on a public interface, is dropped and counted;
//! * instances may not reach link-local addresses (cloud metadata
//!   services such as 169.254.169.254) nor open connections to the host
//!   services of this node (bridge) or any other node (overlay addresses);
//! * outbound traffic from instances to anything outside the fleet ranges
//!   is masqueraded; overlay traffic keeps its source address.
//!
//! The ruleset text is built only from parsed CIDRs and fixed interface
//! names and fed to `nft -f -` on stdin (no shell, no string from the
//! control plane reaches it unparsed).

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::{BRIDGE_INTERFACE, NetError, WIREGUARD_INTERFACE};
use crate::validate::Ipv4Net;

pub const TABLE: &str = "oxarium_node";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub overlay_cidr: Ipv4Net,
    pub instance_cidr: Ipv4Net,
    pub instance_subnet: Ipv4Net,
}

pub fn ruleset(p: &Policy) -> String {
    let subnet = p.instance_subnet;
    let fleet = format!("{{ {}, {} }}", p.overlay_cidr, p.instance_cidr);
    let overlay = p.overlay_cidr;
    let br = BRIDGE_INTERFACE;
    let wg = WIREGUARD_INTERFACE;
    format!(
        "table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
	chain forward {{
		type filter hook forward priority filter; policy accept;
		ct state established,related accept
		ip saddr {subnet} ip daddr 169.254.0.0/16 counter drop comment \"instances may not reach link-local / metadata\"
		ip saddr {subnet} ip daddr {overlay} counter drop comment \"instances may not open connections to nodes\"
		ip daddr {subnet} iifname {{ \"{wg}\", \"{br}\" }} ip saddr {fleet} accept
		ip daddr {subnet} counter drop comment \"default deny into instances\"
	}}
	chain input {{
		type filter hook input priority filter; policy accept;
		iifname \"{br}\" ct state established,related accept
		iifname \"{br}\" ip protocol icmp accept
		iifname \"{br}\" counter drop comment \"instances may not open connections to the node\"
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr {subnet} ip daddr != {fleet} oifname != \"{br}\" masquerade
	}}
}}
"
    )
}

#[derive(Clone, Debug)]
pub struct Firewall {
    nft: PathBuf,
}

impl Firewall {
    pub fn new(nft: impl Into<PathBuf>) -> Self {
        Self { nft: nft.into() }
    }

    async fn run(&self, stdin: &str) -> Result<(), NetError> {
        let mut child = tokio::process::Command::new(&self.nft)
            .arg("-f")
            .arg("-")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| NetError(format!("cannot run {}: {e}", self.nft.display())))?;
        if let Some(mut input) = child.stdin.take() {
            input.write_all(stdin.as_bytes()).await.map_err(|e| NetError(format!("nft stdin: {e}")))?;
        }
        let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
            .await
            .map_err(|_| NetError("nft timed out".to_owned()))?
            .map_err(|e| NetError(format!("nft: {e}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(NetError(format!(
                "nft failed: {}",
                String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(2048)]).trim()
            )))
        }
    }

    pub async fn apply(&self, policy: &Policy) -> Result<(), NetError> {
        self.run(&ruleset(policy)).await
    }

    pub async fn remove(&self) -> Result<(), NetError> {
        self.run(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n")).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_contains_the_contract_policy() {
        let p = Policy {
            overlay_cidr: "10.90.0.0/16".parse().unwrap_or_else(|e| panic!("{e}")),
            instance_cidr: "10.96.0.0/12".parse().unwrap_or_else(|e| panic!("{e}")),
            instance_subnet: "10.96.7.0/24".parse().unwrap_or_else(|e| panic!("{e}")),
        };
        let text = ruleset(&p);
        assert!(text.starts_with("table inet oxarium_node\ndelete table inet oxarium_node\n"));
        assert!(text.contains(
            "ip daddr 10.96.7.0/24 iifname { \"oxarium0\", \"oxarium-br0\" } ip saddr { 10.90.0.0/16, 10.96.0.0/12 } accept"
        ));
        assert!(text.contains("ip daddr 10.96.7.0/24 counter drop"));
        assert!(text.contains(
            "ip saddr 10.96.7.0/24 ip daddr != { 10.90.0.0/16, 10.96.0.0/12 } oifname != \"oxarium-br0\" masquerade"
        ));
        assert!(text.contains("169.254.0.0/16"));
    }
}
