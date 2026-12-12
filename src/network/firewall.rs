//! The agent's nftables tables, replaced atomically in one transaction:
//! `inet oxarium_node` (routed traffic and the node's own ports) and
//! `bridge oxarium_node` (traffic between instances on this node's bridge).
//!
//! Policy (contract "Default policy" and iteration 3):
//! * into the instance subnet: replies to connections instances opened,
//!   traffic from the overlay and instance ranges that arrives over the
//!   WireGuard interface (authenticated by its peer keys and allowed IPs) or
//!   from the local bridge, and the node itself (output path, not filtered)
//!   are allowed; everything else, including fleet source addresses spoofed
//!   on a public interface, is dropped and counted;
//! * a `postgres` instance accepts only TCP 5432 and only from its
//!   `ingress_from` (and the node itself): routed traffic is filtered in the
//!   inet forward chain, traffic from instances on the same bridge in the
//!   bridge family's forward chain (bridged frames never reach the inet
//!   hooks without `br_netfilter`, which the agent does not load);
//! * instances may not reach link-local addresses (cloud metadata
//!   services such as 169.254.169.254) nor open connections to the host
//!   services of this node (bridge) or any other node (overlay addresses),
//!   except the host ports of host-network workloads that allow them;
//! * on the overlay interface the node accepts only the wake API (from the
//!   overlay range) and the listed `host_ports`; a listed host port is
//!   closed to every source not in its `allow_from` and on every interface
//!   it is not listed for (`lo` excepted: the node itself), so a workload
//!   listening on all addresses is not exposed on the public interface;
//! * outbound traffic from instances to anything outside the fleet ranges
//!   is masqueraded; overlay traffic keeps its source address.
//!
//! The ruleset text is built only from parsed addresses, CIDRs, numbers and
//! fixed interface names and fed to `nft -f -` on stdin (no shell, no string
//! from the control plane reaches it unparsed).

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::{BRIDGE_INTERFACE, InstanceRules, NetError, WIREGUARD_INTERFACE};
use crate::validate::{HostInterface, Ipv4Net};

pub const TABLE: &str = "oxarium_node";
pub const POSTGRES_PORT: u16 = 5432;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub overlay_cidr: Ipv4Net,
    pub instance_cidr: Ipv4Net,
    pub instance_subnet: Ipv4Net,
    pub overlay_address: Ipv4Addr,
    pub rules: InstanceRules,
}

fn set(nets: &[Ipv4Net]) -> String {
    let items: Vec<String> = nets.iter().map(ToString::to_string).collect();
    format!("{{ {} }}", items.join(", "))
}

pub fn ruleset(p: &Policy) -> String {
    let subnet = p.instance_subnet;
    let fleet = format!("{{ {}, {} }}", p.overlay_cidr, p.instance_cidr);
    let overlay = p.overlay_cidr;
    let br = BRIDGE_INTERFACE;
    let wg = WIREGUARD_INTERFACE;

    // Postgres instances (routed and bridged).
    let mut pg_forward = String::new();
    let mut pg_bridge = String::new();
    for pg in &p.rules.postgres {
        let a = pg.address;
        if !pg.allow_from.is_empty() {
            let allow = set(&pg.allow_from);
            let _ = writeln!(
                pg_forward,
                "\t\tip daddr {a} tcp dport {POSTGRES_PORT} iifname {{ \"{wg}\", \"{br}\" }} ip saddr {allow} accept"
            );
            let _ =
                writeln!(pg_bridge, "\t\tether type ip ip daddr {a} tcp dport {POSTGRES_PORT} ip saddr {allow} accept");
        }
        let _ = writeln!(pg_forward, "\t\tip daddr {a} counter drop comment \"postgres: only ingress_from on 5432\"");
        let _ = writeln!(
            pg_bridge,
            "\t\tether type ip ip daddr {a} counter drop comment \"postgres: only ingress_from on 5432\""
        );
    }

    // The node's own ports.
    let mut input = String::new();
    for hp in &p.rules.host_ports {
        let port = hp.port;
        let target = match hp.interface {
            // From peers (WireGuard) and from this node's instances (bridge).
            HostInterface::Overlay => format!("iifname {{ \"{wg}\", \"{br}\" }} ip daddr {}", p.overlay_address),
            HostInterface::Advertise => match p.rules.advertise_address {
                Some(a) => format!("ip daddr {a}"),
                // Unknown advertise address: never open the port.
                None => continue,
            },
            HostInterface::Loopback => "iifname \"lo\"".to_owned(),
        };
        if hp.allow_from.is_empty() {
            let _ = writeln!(input, "\t\t{target} tcp dport {port} accept");
        } else {
            let _ = writeln!(input, "\t\t{target} tcp dport {port} ip saddr {} accept", set(&hp.allow_from));
            let _ =
                writeln!(input, "\t\t{target} tcp dport {port} counter drop comment \"host port: source not allowed\"");
        }
    }
    let mut ports: Vec<u16> = p.rules.host_ports.iter().map(|hp| hp.port).collect();
    ports.sort_unstable();
    ports.dedup();
    for port in ports {
        let _ = writeln!(
            input,
            "\t\tiifname != \"lo\" tcp dport {port} counter drop comment \"host port: not on this interface\""
        );
    }
    if let Some(port) = p.rules.wake_port {
        let _ = writeln!(
            input,
            "\t\tiifname \"{wg}\" ip daddr {} ip saddr {overlay} tcp dport {port} accept comment \"wake API\"",
            p.overlay_address
        );
    }

    format!(
        "table inet {TABLE}
delete table inet {TABLE}
table bridge {TABLE}
delete table bridge {TABLE}
table inet {TABLE} {{
	chain forward {{
		type filter hook forward priority filter; policy accept;
		ct state established,related accept
		ip saddr {subnet} ip daddr 169.254.0.0/16 counter drop comment \"instances may not reach link-local / metadata\"
		ip saddr {subnet} ip daddr {overlay} counter drop comment \"instances may not open connections to nodes\"
{pg_forward}		ip daddr {subnet} iifname {{ \"{wg}\", \"{br}\" }} ip saddr {fleet} accept
		ip daddr {subnet} counter drop comment \"default deny into instances\"
	}}
	chain input {{
		type filter hook input priority filter; policy accept;
		ct state established,related accept
{input}		iifname \"{br}\" ip protocol icmp accept
		iifname \"{br}\" counter drop comment \"instances may not open connections to the node\"
		iifname \"{wg}\" ip protocol icmp accept
		iifname \"{wg}\" counter drop comment \"overlay: only listed ports\"
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr {subnet} ip daddr != {fleet} oifname != \"{br}\" masquerade
	}}
}}
table bridge {TABLE} {{
	chain forward {{
		type filter hook forward priority filter; policy accept;
{pg_bridge}	}}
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
        self.run(&format!(
            "table inet {TABLE}\ndelete table inet {TABLE}\ntable bridge {TABLE}\ndelete table bridge {TABLE}\n"
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::PostgresIngress;
    use crate::validate::HostPort;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    fn policy(rules: InstanceRules) -> Policy {
        Policy {
            overlay_cidr: net("10.90.0.0/16"),
            instance_cidr: net("10.96.0.0/12"),
            instance_subnet: net("10.96.7.0/24"),
            overlay_address: Ipv4Addr::new(10, 90, 0, 7),
            rules,
        }
    }

    #[test]
    fn ruleset_contains_the_contract_policy() {
        let text = ruleset(&policy(InstanceRules::default()));
        assert!(text.starts_with("table inet oxarium_node\ndelete table inet oxarium_node\n"));
        assert!(text.contains(
            "ip daddr 10.96.7.0/24 iifname { \"oxarium0\", \"oxarium-br0\" } ip saddr { 10.90.0.0/16, 10.96.0.0/12 } accept"
        ));
        assert!(text.contains("ip daddr 10.96.7.0/24 counter drop"));
        assert!(text.contains(
            "ip saddr 10.96.7.0/24 ip daddr != { 10.90.0.0/16, 10.96.0.0/12 } oifname != \"oxarium-br0\" masquerade"
        ));
        assert!(text.contains("169.254.0.0/16"));
        assert!(text.contains("iifname \"oxarium0\" counter drop"));
    }

    #[test]
    fn postgres_ingress_wake_api_and_host_ports() {
        let rules = InstanceRules {
            postgres: vec![
                PostgresIngress { address: Ipv4Addr::new(10, 96, 7, 12), allow_from: vec![net("10.90.0.3/32")] },
                PostgresIngress { address: Ipv4Addr::new(10, 96, 7, 13), allow_from: vec![] },
            ],
            host_ports: vec![
                HostPort {
                    port: 5432,
                    interface: HostInterface::Overlay,
                    allow_from: vec![net("10.90.0.0/16"), net("10.96.0.0/12")],
                },
                HostPort { port: 7432, interface: HostInterface::Advertise, allow_from: vec![net("172.18.0.0/16")] },
                HostPort { port: 9432, interface: HostInterface::Loopback, allow_from: vec![] },
            ],
            wake_port: Some(8491),
            advertise_address: Some(Ipv4Addr::new(172, 18, 0, 5)),
        };
        let text = ruleset(&policy(rules));
        let pg = text.find("ip daddr 10.96.7.12 tcp dport 5432 iifname").unwrap_or(usize::MAX);
        let fleet = text.find("ip daddr 10.96.7.0/24 iifname").unwrap_or(0);
        assert!(pg < fleet, "postgres rules must come before the fleet accept");
        assert!(text.contains("ip saddr { 10.90.0.3/32 } accept"));
        assert!(text.contains("ip daddr 10.96.7.12 counter drop"));
        assert!(text.contains("ip daddr 10.96.7.13 counter drop"));
        assert!(!text.contains("ip daddr 10.96.7.13 tcp dport"), "no ingress: nothing accepted");
        assert!(text.contains("ether type ip ip daddr 10.96.7.12 tcp dport 5432 ip saddr { 10.90.0.3/32 } accept"));
        assert!(text.contains("iifname \"oxarium0\" ip daddr 10.90.0.7 ip saddr 10.90.0.0/16 tcp dport 8491 accept"));
        assert!(text.contains(
            "iifname { \"oxarium0\", \"oxarium-br0\" } ip daddr 10.90.0.7 tcp dport 5432 ip saddr { 10.90.0.0/16, 10.96.0.0/12 } accept"
        ));
        assert!(text.contains("ip daddr 172.18.0.5 tcp dport 7432 ip saddr { 172.18.0.0/16 } accept"));
        assert!(text.contains("ip daddr 172.18.0.5 tcp dport 7432 counter drop"));
        assert!(text.contains("iifname \"lo\" tcp dport 9432 accept"));
        let host = text.find("tcp dport 7432 counter drop").unwrap_or(usize::MAX);
        let br_drop = text.find("iifname \"oxarium-br0\" counter drop").unwrap_or(0);
        assert!(host < br_drop, "host ports come before the bridge drop");
        // Closed on every other interface, after the per-interface accepts.
        for port in [5432, 7432, 9432] {
            let rule = format!("iifname != \"lo\" tcp dport {port} counter drop");
            assert_eq!(text.matches(&rule).count(), 1, "{rule}");
        }
        let accept = text.find("iifname \"lo\" tcp dport 9432 accept").unwrap_or(usize::MAX);
        let closed = text.find("iifname != \"lo\" tcp dport 5432").unwrap_or(0);
        assert!(accept < closed);
    }
}
