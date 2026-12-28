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
//!   hooks without `br_netfilter`, which the agent does not load). While it
//!   is removed that list is empty: only the node itself, until it is gone;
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
//!   is masqueraded; overlay traffic keeps its source address;
//! * an isolated app instance (contract "App instances", `isolation`)
//!   accepts only its listed ports and only from its `ingress_from` (and
//!   the node itself); it reaches its `egress_routers` on TCP 80, 5432 and
//!   5433 (Postgres with TLS), the configured DNS servers and the internet, to which this node's
//!   advertise address belongs for the ports open to everybody (the edge's
//!   80 and 443), and nothing else in the overlay and instance ranges, on
//!   this node's bridge or on the node itself. Instances of different isolation groups never exchange a
//!   frame, whatever their `ingress_from` says. IPv6 is not forwarded
//!   between instances at all (they have no IPv6 addresses beyond
//!   link-local ones);
//! * such instances of one `stack` (contract "Containers of a compose file") reach each other on
//!   every TCP and UDP port, and by ICMP;
//! * an instance with `egress_to` (contract "Data API service") opens new connections to the
//!   listed addresses and TCP ports only: no internet, no DNS, no other instance, nothing of
//!   this node's or another node's. These rules come first in every chain, before anything
//!   that accepts. A Data API instance (`identity: "data"`) also takes new connections only
//!   from the nodes (where the HTTP routers run) on its ports, never from an instance;
//! * the DB routers' `data` listener (TCP 7433), and the control plane's `data` listener (TCP 8444,
//!   self-hosted on this node) the same way, take connections from this node's Data API
//!   instances (bridge) and from instances of other nodes (WireGuard; their own agent lets
//!   only Data API instances out to a node), from nothing else: not from another instance
//!   here, not from a node, not on any other interface, not over IPv6;
//! * with a local object storage (`local_storage_port`, self-host `--local-s3`), its port on
//!   the bridge gateway is open to the node's postgres instances only (WAL-G of their backups
//!   and WAL archive) and closed on every interface but `lo` and the bridge;
//! * what a sandbox reaches, and who reaches it, comes before all that ([`super::sandbox`]);
//! * connections opened from sockets carrying the agent's probe mark get
//!   that mark as their conntrack mark, so the idle rule can tell the
//!   agent's own health probes from clients ([`super::conntrack`]).
//!
//! The ruleset text is built only from parsed addresses, CIDRs, numbers and
//! fixed interface names and fed to `nft -f -` on stdin (no shell, no string
//! from the control plane reaches it unparsed).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::conntrack::PROBE_MARK;
use super::{BRIDGE_INTERFACE, InstanceRules, NetError, WIREGUARD_INTERFACE, sandbox};
use crate::validate::{HostInterface, Ipv4Net};

pub const TABLE: &str = "oxarium_node";
pub const POSTGRES_PORT: u16 = 5432;
/// What an app may ask its routers for: HTTP, Postgres, and Postgres with TLS (contract "The DB router").
const ROUTER_PORTS: &str = "{ 80, 5432, 5433 }";
/// The DB router's `data` listener (contract "Data API service": `<overlay_address>:7433`).
pub const DATA_LISTENER_PORT: u16 = 7433;
/// The control plane's `data` listener (`DATA_ADDR`, `:8444` on a self-hosted server): treated
/// like 7433 (contract "Data API service").
pub const CONTROL_DATA_PORT: u16 = 8444;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub overlay_cidr: Ipv4Net,
    pub instance_cidr: Ipv4Net,
    pub instance_subnet: Ipv4Net,
    pub overlay_address: Ipv4Addr,
    pub rules: InstanceRules,
    /// The node's local object storage listens on the bridge gateway on this port.
    pub local_storage_port: Option<u16>,
}

/// The local object storage's rules (inet input): the postgres instances of this node reach it
/// on the bridge gateway, nothing reaches it from another interface. Other instances fall to the
/// bridge's default drop.
fn storage_rules(p: &Policy) -> String {
    let mut input = String::new();
    let (Some(port), Some(gateway)) = (p.local_storage_port, p.instance_subnet.nth(1)) else { return input };
    let br = BRIDGE_INTERFACE;
    if !p.rules.postgres.is_empty() {
        let databases = addresses(p.rules.postgres.iter().map(|pg| pg.address));
        let _ = writeln!(
            input,
            "\t\tiifname \"{br}\" ip saddr {databases} ip daddr {gateway} tcp dport {port} accept comment \"local storage: database instances\""
        );
    }
    let _ = writeln!(
        input,
        "\t\tiifname != {{ \"lo\", \"{br}\" }} tcp dport {port} counter drop comment \"local storage: loopback and bridge only\""
    );
    input
}

/// The DB routers' `data` listener (inet input, before anything accepts): only Data API
/// instances. Present whether a router runs here or not.
fn data_listener_rules(p: &Policy) -> String {
    let (br, wg) = (BRIDGE_INTERFACE, WIREGUARD_INTERFACE);
    let mut input = String::new();
    let data: Vec<Ipv4Addr> = p.rules.restricted.iter().filter(|r| r.data_ports.is_some()).map(|r| r.address).collect();
    for port in [DATA_LISTENER_PORT, CONTROL_DATA_PORT] {
        let _ =
            writeln!(input, "\t\tmeta nfproto ipv6 tcp dport {port} counter drop comment \"data listener: IPv4 only\"");
        if data.is_empty() {
            let _ = writeln!(
                input,
                "\t\tiifname \"{br}\" tcp dport {port} counter drop comment \"data listener: only Data API instances\""
            );
        } else {
            let _ = writeln!(
                input,
                "\t\tiifname \"{br}\" tcp dport {port} ip saddr != {} counter drop comment \"data listener: only Data API instances\"",
                addresses(data.iter().copied())
            );
        }
        let _ = writeln!(
            input,
            "\t\tiifname \"{wg}\" tcp dport {port} ip saddr != {} counter drop comment \"data listener: only instances of other nodes\"",
            p.instance_cidr
        );
        let _ = writeln!(
            input,
            "\t\tiifname != {{ \"{br}\", \"{wg}\" }} tcp dport {port} counter drop comment \"data listener: not on this interface\""
        );
    }
    input
}

/// Instances with `egress_to`: `(inet forward, inet input, bridge forward)`, each placed before
/// any rule that accepts (after the replies to connections already allowed).
fn restricted_rules(p: &Policy) -> (String, String, String) {
    let (mut forward, mut input, mut bridge) = (String::new(), String::new(), String::new());
    let (br, wg) = (BRIDGE_INTERFACE, WIREGUARD_INTERFACE);
    for r in &p.rules.restricted {
        let a = r.address;
        for e in &r.egress_to {
            let (x, port) = (e.address, e.port);
            let _ = writeln!(forward, "\t\tip saddr {a} ip daddr {x} tcp dport {port} accept");
            let _ = writeln!(input, "\t\tiifname \"{br}\" ip saddr {a} ip daddr {x} tcp dport {port} accept");
            let _ = writeln!(bridge, "\t\tether type ip ip saddr {a} ip daddr {x} tcp dport {port} accept");
            // The bridge family is stateless: the answers of a listed instance come back.
            let _ = writeln!(
                bridge,
                "\t\tether type ip ip saddr {x} tcp sport {port} ip daddr {a} tcp flags & (syn | ack) != syn accept"
            );
        }
        let _ = writeln!(forward, "\t\tip saddr {a} counter drop comment \"egress_to: nothing else\"");
        let _ = writeln!(
            input,
            "\t\tiifname \"{br}\" ip saddr {a} counter drop comment \"egress_to: nothing of the node's\""
        );
        let _ =
            writeln!(bridge, "\t\tether type ip ip saddr {a} counter drop comment \"egress_to: no other instance\"");
        if let Some(data_ports) = &r.data_ports {
            if !data_ports.is_empty() {
                let _ = writeln!(
                    forward,
                    "\t\tip daddr {a} iifname \"{wg}\" ip saddr {} tcp dport {} accept",
                    p.overlay_cidr,
                    ports(data_ports)
                );
            }
            let _ = writeln!(forward, "\t\tip daddr {a} counter drop comment \"data: only the nodes connect to it\"");
            let _ = writeln!(
                bridge,
                "\t\tether type ip ip daddr {a} counter drop comment \"data: no instance connects to it\""
            );
        }
    }
    (forward, input, bridge)
}

pub(super) fn set(nets: &[Ipv4Net]) -> String {
    let items: Vec<String> = nets.iter().map(ToString::to_string).collect();
    format!("{{ {} }}", items.join(", "))
}

pub(super) fn addresses(list: impl IntoIterator<Item = Ipv4Addr>) -> String {
    let items: Vec<String> = list.into_iter().map(|a| a.to_string()).collect();
    format!("{{ {} }}", items.join(", "))
}

fn ports(list: &[u16]) -> String {
    let items: Vec<String> = list.iter().map(ToString::to_string).collect();
    format!("{{ {} }}", items.join(", "))
}

/// Rules of the isolated app instances: `(inet forward, inet input, bridge
/// forward)`. Isolation groups appear only as sets of addresses: the group
/// string of the control plane never reaches the ruleset.
fn app_rules(p: &Policy) -> (String, String, String) {
    let apps = &p.rules.apps;
    let (mut forward, mut input, mut bridge) = (String::new(), String::new(), String::new());
    if apps.is_empty() {
        return (forward, input, bridge);
    }
    let br = BRIDGE_INTERFACE;
    let wg = WIREGUARD_INTERFACE;
    let fleet = format!("{{ {}, {} }}", p.overlay_cidr, p.instance_cidr);
    let all = addresses(apps.iter().map(|a| a.address));
    let dns = (!p.rules.dns.is_empty()).then(|| addresses(p.rules.dns.iter().copied()));

    // Different groups never reach each other (before anything is accepted).
    let mut groups: Vec<&str> = apps.iter().map(|a| a.group.as_str()).collect();
    groups.sort_unstable();
    groups.dedup();
    if groups.len() > 1 {
        for group in groups {
            let members = addresses(apps.iter().filter(|a| a.group == group).map(|a| a.address));
            let rule = format!(
                "ip daddr {members} ip saddr {all} ip saddr != {members} counter drop comment \"app: another group\""
            );
            let _ = writeln!(forward, "\t\t{rule}");
            let _ = writeln!(bridge, "\t\tether type ip {rule}");
        }
    }

    // A stack: everything among its own, before what closes the rest. In the inet chain as well:
    // where `br_netfilter` is loaded (by Docker), bridged frames meet both.
    let mut stacks: BTreeMap<&str, Vec<Ipv4Addr>> = BTreeMap::new();
    for app in apps {
        if let Some(stack) = &app.stack {
            stacks.entry(stack).or_default().push(app.address);
        }
    }
    for members in stacks.into_values().filter(|members| members.len() > 1) {
        let members = addresses(members);
        let rule = format!("ip saddr {members} ip daddr {members} meta l4proto {{ icmp, tcp, udp }} accept");
        let _ = writeln!(forward, "\t\tiifname \"{br}\" {rule}");
        let _ = writeln!(bridge, "\t\tether type ip {rule}");
    }

    // Outbound: the routers, DNS; nothing else in the fleet.
    for app in apps.iter().filter(|a| !a.egress_routers.is_empty()) {
        let routers = addresses(app.egress_routers.iter().copied());
        let _ = writeln!(forward, "\t\tip saddr {} ip daddr {routers} tcp dport {ROUTER_PORTS} accept", app.address);
    }
    if let Some(dns) = &dns {
        let rule = format!("ip saddr {all} ip daddr {dns} meta l4proto {{ tcp, udp }} th dport 53 accept");
        let _ = writeln!(forward, "\t\t{rule}");
        let _ = writeln!(input, "\t\tiifname \"{br}\" {rule}");
    }
    let _ = writeln!(
        forward,
        "\t\tip saddr {all} ip daddr {fleet} counter drop comment \"app: only its routers in the fleet ranges\""
    );

    // The node itself: only when it is one of the instance's routers.
    let here: Vec<Ipv4Addr> =
        apps.iter().filter(|a| a.egress_routers.contains(&p.overlay_address)).map(|a| a.address).collect();
    if !here.is_empty() {
        let here = addresses(here);
        let _ = writeln!(
            input,
            "\t\tiifname \"{br}\" ip saddr {here} ip daddr {} tcp dport {ROUTER_PORTS} jump host_ports",
            p.overlay_address
        );
    }
    // What this node offers the whole internet (the edge's 80 and 443), its own apps may use as well:
    // on a single server their project's API, the sign-in hosts and the console are at that address.
    let public: Vec<u16> = p
        .rules
        .host_ports
        .iter()
        .filter(|hp| hp.interface == HostInterface::Advertise && hp.allow_from.is_empty())
        .map(|hp| hp.port)
        .collect();
    if let (Some(address), false) = (p.rules.advertise_address, public.is_empty()) {
        let _ = writeln!(
            input,
            "\t\tiifname \"{br}\" ip saddr {all} ip daddr {address} tcp dport {} accept comment \"app: the node's public ports\"",
            ports(&public)
        );
    }
    let _ = writeln!(
        input,
        "\t\tiifname \"{br}\" ip saddr {all} counter drop comment \"app: only its routers and public ports on the node\""
    );

    // Inbound: the listed ports from `ingress_from`.
    for app in apps {
        let a = app.address;
        if app.ingress_from.is_empty() {
            continue;
        }
        let allow = set(&app.ingress_from);
        for (proto, list) in [("tcp", &app.tcp_ports), ("udp", &app.udp_ports)] {
            if list.is_empty() {
                continue;
            }
            let list = ports(list);
            let _ = writeln!(
                forward,
                "\t\tip daddr {a} {proto} dport {list} iifname {{ \"{wg}\", \"{br}\" }} ip saddr {allow} accept"
            );
            let _ = writeln!(bridge, "\t\tether type ip ip daddr {a} {proto} dport {list} ip saddr {allow} accept");
            // The bridge family is stateless here: let the answers back,
            // never a connection the instance opens itself.
            let answer = if proto == "tcp" { " tcp flags & (syn | ack) != syn" } else { "" };
            let _ =
                writeln!(bridge, "\t\tether type ip ip saddr {a} {proto} sport {list} ip daddr {allow}{answer} accept");
        }
    }
    let _ = writeln!(forward, "\t\tip daddr {all} counter drop comment \"app: only ingress_from on its ports\"");
    let _ = writeln!(
        bridge,
        "\t\tether type ip ip daddr {all} counter drop comment \"app: only ingress_from on its ports\""
    );
    let _ = writeln!(
        bridge,
        "\t\tether type ip ip saddr {all} counter drop comment \"app: no direct traffic to instances\""
    );
    (forward, input, bridge)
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

    let (app_forward, app_input, app_bridge) = app_rules(p);
    let (restricted_forward, restricted_input, restricted_bridge) = restricted_rules(p);
    let data_input = data_listener_rules(p);
    let storage_input = storage_rules(p);
    let sandboxes = sandbox::rules(p);
    let (sandbox_sets, sandbox_output) = (sandboxes.sets, sandboxes.output);
    let (sandbox_forward, sandbox_input, sandbox_bridge) = (sandboxes.forward, sandboxes.input, sandboxes.bridge);
    let limits = sandbox::limits(p);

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
    let mut wake = String::new();
    if let Some(port) = p.rules.wake_port {
        let _ = writeln!(
            wake,
            "\t\tiifname \"{wg}\" ip daddr {} ip saddr {overlay} tcp dport {port} accept comment \"wake API\"",
            p.overlay_address
        );
    }

    format!(
        "table inet {TABLE}
delete table inet {TABLE}
table bridge {TABLE}
delete table bridge {TABLE}
{limits}table inet {TABLE} {{
{sandbox_sets}	chain forward {{
		type filter hook forward priority filter; policy accept;
		ct state established,related accept
{sandbox_forward}{restricted_forward}		ip saddr {subnet} ip daddr 169.254.0.0/16 counter drop comment \"instances may not reach link-local / metadata\"
{app_forward}		ip saddr {subnet} ip daddr {overlay} counter drop comment \"instances may not open connections to nodes\"
{pg_forward}		ip daddr {subnet} iifname {{ \"{wg}\", \"{br}\" }} ip saddr {fleet} accept
		ip daddr {subnet} counter drop comment \"default deny into instances\"
	}}
	chain host_ports {{
{input}	}}
	chain input {{
		type filter hook input priority filter; policy accept;
		ct state established,related accept
{sandbox_input}{data_input}{restricted_input}{storage_input}{app_input}		jump host_ports
{wake}		iifname \"{br}\" ip protocol icmp accept
		iifname \"{br}\" counter drop comment \"instances may not open connections to the node\"
		iifname \"{wg}\" ip protocol icmp accept
		iifname \"{wg}\" counter drop comment \"overlay: only listed ports\"
	}}
	chain output {{
		type filter hook output priority filter; policy accept;
{sandbox_output}		meta mark {PROBE_MARK:#x} ct mark set meta mark
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr {subnet} ip daddr != {fleet} oifname != \"{br}\" masquerade
	}}
}}
table bridge {TABLE} {{
	chain forward {{
		type filter hook forward priority filter; policy accept;
		ether type ip6 counter drop comment \"no IPv6 between instances\"
{sandbox_bridge}{restricted_bridge}{app_bridge}{pg_bridge}	}}
}}
"
    )
}

/// The two limits of a sandbox's connections (contract "Sandboxes"), in a table that nobody has.
const QUESTION: &str = "table inet oxarium_question {
	set rates {
		type ipv4_addr
		size 1
		flags dynamic
	}
	set counts {
		type ipv4_addr
		size 1
		flags dynamic
	}
	chain question {
		ct state new add @rates { ip saddr limit rate over 1/second burst 1 packets } counter drop
		ct state new add @counts { ip saddr ct count over 1 } counter drop
	}
}
";

#[derive(Clone, Debug)]
pub struct Firewall {
    nft: PathBuf,
    /// Where the last rules are written down.
    last: Option<PathBuf>,
}

impl Firewall {
    pub fn new(nft: impl Into<PathBuf>) -> Self {
        Self { nft: nft.into(), last: None }
    }

    /// Writes down what the kernel is given, for [`Firewall::apply_last`] of this agent and the next one.
    pub fn kept_in(self, file: PathBuf) -> Self {
        Self { last: Some(file), ..self }
    }

    async fn run(&self, stdin: &str) -> Result<(), NetError> {
        match self.refusal(&["-f", "-"], stdin).await? {
            None => Ok(()),
            Some(why) => Err(NetError(format!("nft failed: {why}"))),
        }
    }

    /// What `nft` says when it does not take the rules.
    async fn refusal(&self, args: &[&str], stdin: &str) -> Result<Option<String>, NetError> {
        let mut child = tokio::process::Command::new(&self.nft)
            .args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| NetError(format!("cannot run {}: {e}", self.nft.display())))?;
        if let Some(mut input) = child.stdin.take()
            && let Err(e) = input.write_all(stdin.as_bytes()).await
            // It has ended already, and says why.
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(NetError(format!("nft stdin: {e}")));
        }
        let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
            .await
            .map_err(|_| NetError("nft timed out".to_owned()))?
            .map_err(|e| NetError(format!("nft: {e}")))?;
        let said = String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(2048)]);
        Ok((!output.status.success()).then(|| said.trim().to_owned()))
    }

    /// Whether this kernel can hold an address to a number of connections: what counts them is a module of its own, which
    /// not every kernel has. It looks at the rules as at any others, and keeps nothing of them (`--check`).
    pub async fn counts_connections(&self) -> Result<bool, NetError> {
        let refusal = self.refusal(&["--check", "-f", "-"], QUESTION).await?;
        if let Some(why) = &refusal {
            tracing::warn!(%why, "this kernel does not count the connections of an address");
        }
        Ok(refusal.is_none())
    }

    pub async fn apply(&self, policy: &Policy) -> Result<(), NetError> {
        let rules = ruleset(policy);
        self.run(&rules).await?;
        if let Some(last) = &self.last
            && let Err(e) = crate::state::write_atomic(last, rules.as_bytes())
        {
            tracing::warn!(error = %e, "cannot write down the rules of the firewall");
        }
        Ok(())
    }

    /// Gives the kernel the rules that it was given last. `false`: nobody knows them.
    pub async fn apply_last(&self) -> bool {
        let Some(last) = &self.last else { return false };
        let applied = match std::fs::read_to_string(last) {
            Ok(rules) => self.run(&rules).await,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(e) => Err(e.into()),
        };
        if let Err(e) = &applied {
            tracing::warn!(error = %e, "cannot write the last rules of the firewall again");
        }
        applied.is_ok()
    }

    pub async fn remove(&self) -> Result<(), NetError> {
        // Whoever finds the tables gone writes the last rules again.
        if let Some(last) = &self.last
            && let Err(e) = std::fs::remove_file(last)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
        let tables = [format!("inet {TABLE}"), format!("bridge {TABLE}"), format!("inet {}", sandbox::LIMITS)];
        self.run(&tables.map(|table| format!("table {table}\ndelete table {table}\n")).concat()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{AppRules, PostgresIngress, RestrictedRules};
    use crate::validate::{EgressTarget, HostPort};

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
            local_storage_port: None,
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
            restricted: vec![],
            wake_port: Some(8491),
            advertise_address: Some(Ipv4Addr::new(172, 18, 0, 5)),
            ..Default::default()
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

    fn app(last: u8, group: &str, ingress: &[&str], routers: &[[u8; 4]]) -> AppRules {
        AppRules {
            address: Ipv4Addr::new(10, 96, 7, last),
            tcp_ports: vec![8080],
            udp_ports: vec![],
            group: group.to_owned(),
            stack: None,
            ingress_from: ingress.iter().map(|c| net(c)).collect(),
            egress_routers: routers.iter().map(|r| Ipv4Addr::from(*r)).collect(),
        }
    }

    /// Position of `needle` in `text` (panics when it is missing).
    fn at(text: &str, needle: &str) -> usize {
        text.find(needle).unwrap_or_else(|| panic!("missing rule: {needle}\n{text}"))
    }

    #[test]
    fn local_storage_only_from_postgres_instances_on_the_bridge() {
        let off = ruleset(&app_policy());
        assert!(!off.contains("local storage"), "no rule without the setting");

        let mut p = app_policy();
        p.local_storage_port = Some(3900);
        let text = ruleset(&p);
        let accept = "iifname \"oxarium-br0\" ip saddr { 10.96.7.12 } ip daddr 10.96.7.1 tcp dport 3900 accept";
        let drop = "iifname != { \"lo\", \"oxarium-br0\" } tcp dport 3900 counter drop";
        // Both before anything else of the input chain may accept or drop (host ports, apps).
        let input = at(&text, "chain input {");
        assert!(at(&text, accept) > input && at(&text, accept) < at(&text, "jump host_ports"));
        assert!(at(&text, drop) < at(&text, "app: only its routers and public ports on the node"));
        // App instances (10.96.7.5, .6, .9) are not let in: they still meet the bridge's drop.
        assert!(!text.lines().any(|l| l.contains("dport 3900") && l.contains("10.96.7.5")));
        assert!(text.contains(
            "iifname \"oxarium-br0\" counter drop comment \"instances may not open connections to the node\""
        ));

        // A database that is being removed (nobody in `allow_from`) still reaches it.
        p.rules.postgres.push(PostgresIngress { address: Ipv4Addr::new(10, 96, 7, 13), allow_from: vec![] });
        at(&ruleset(&p), "ip saddr { 10.96.7.12, 10.96.7.13 } ip daddr 10.96.7.1 tcp dport 3900 accept");

        // No postgres instance: nothing is accepted, the port stays closed elsewhere.
        let mut none = policy(InstanceRules::default());
        none.local_storage_port = Some(3900);
        let text = ruleset(&none);
        assert!(!text.contains("dport 3900 accept"));
        assert!(text.contains(drop));
    }

    pub fn data_policy() -> Policy {
        let mut p = app_policy();
        p.rules.restricted = vec![
            RestrictedRules {
                address: Ipv4Addr::new(10, 96, 7, 20),
                egress_to: vec![
                    EgressTarget { address: Ipv4Addr::new(10, 90, 0, 1), port: 8443 },
                    EgressTarget { address: Ipv4Addr::new(10, 90, 0, 7), port: 7433 },
                ],
                data_ports: Some(vec![8080]),
            },
            // egress_to without the data identity: nothing listed at all.
            RestrictedRules { address: Ipv4Addr::new(10, 96, 7, 21), egress_to: vec![], data_ports: None },
        ];
        p
    }

    #[test]
    fn egress_to_and_the_data_listener() {
        let text = ruleset(&data_policy());
        let (inet, bridge) = text.split_at(at(&text, "table bridge oxarium_node {"));
        let forward = at(inet, "chain forward {");
        let input = at(inet, "chain input {");
        // Where the first rule after the replies that accepts anything begins.
        let first_accept = |from: usize, chain: &str| {
            let replies = "ct state established,related accept";
            let after = from + at(&chain[from..], replies) + replies.len();
            let accept = after + at(&chain[after..], " accept");
            let line = chain[..accept].rfind('\n').map_or(0, |n| n + 1);
            line + chain[line..].len() - chain[line..].trim_start_matches('\t').len()
        };

        // Forward: the listed destinations, then nothing, before any other rule (metadata,
        // the apps, the fleet accept).
        let listed = at(inet, "ip saddr 10.96.7.20 ip daddr 10.90.0.1 tcp dport 8443 accept");
        at(inet, "ip saddr 10.96.7.20 ip daddr 10.90.0.7 tcp dport 7433 accept");
        let nothing = at(inet, "ip saddr 10.96.7.20 counter drop comment \"egress_to: nothing else\"");
        let nothing_21 = at(inet, "ip saddr 10.96.7.21 counter drop comment \"egress_to: nothing else\"");
        assert!(forward < listed && listed < nothing && nothing < input);
        assert_eq!(first_accept(forward, inet), listed, "nothing accepts before the egress rules");
        assert!(nothing_21 < at(inet, "ip daddr 169.254.0.0/16 counter drop"));
        assert!(!inet.contains("ip saddr 10.96.7.21 ip daddr"), "an empty list accepts nothing");
        // Inbound: only the nodes (the HTTP routers) on its ports, never an instance.
        let from_nodes =
            at(inet, "ip daddr 10.96.7.20 iifname \"oxarium0\" ip saddr 10.90.0.0/16 tcp dport { 8080 } accept");
        let only_nodes = at(inet, "ip daddr 10.96.7.20 counter drop comment \"data: only the nodes connect to it\"");
        assert!(from_nodes < only_nodes && only_nodes < at(inet, "ip daddr 10.96.7.0/24 iifname"));
        assert!(!inet.contains("ip daddr 10.96.7.21 counter drop"), "not a Data API instance");

        // Input: the data listener first, then the egress rules, before host ports, DNS, storage.
        let ipv6 = at(inet, "meta nfproto ipv6 tcp dport 7433 counter drop");
        let only_data = at(inet, "iifname \"oxarium-br0\" tcp dport 7433 ip saddr != { 10.96.7.20 } counter drop");
        let only_instances = at(inet, "iifname \"oxarium0\" tcp dport 7433 ip saddr != 10.96.0.0/12 counter drop");
        let elsewhere = at(inet, "iifname != { \"oxarium-br0\", \"oxarium0\" } tcp dport 7433 counter drop");
        let to_router =
            at(inet, "iifname \"oxarium-br0\" ip saddr 10.96.7.20 ip daddr 10.90.0.7 tcp dport 7433 accept");
        let node_closed = at(inet, "iifname \"oxarium-br0\" ip saddr 10.96.7.20 counter drop");
        at(inet, "iifname \"oxarium-br0\" ip saddr 10.96.7.21 counter drop");
        assert!(input < ipv6 && ipv6 < only_data && only_data < only_instances && only_instances < elsewhere);
        assert!(elsewhere < to_router && to_router < node_closed);
        let to_control_plane =
            at(inet, "iifname \"oxarium-br0\" ip saddr 10.96.7.20 ip daddr 10.90.0.1 tcp dport 8443 accept");
        assert!(elsewhere < to_control_plane && to_control_plane < to_router);
        assert_eq!(
            first_accept(input, inet),
            to_control_plane,
            "nothing accepts before the data listener and egress rules"
        );
        assert!(node_closed < at(inet, "jump host_ports"));

        // Bridge: nothing to another instance, nothing from one.
        let b = |rule: &str| at(bridge, rule);
        let b_drop = b("ether type ip ip saddr 10.96.7.20 counter drop comment \"egress_to: no other instance\"");
        let b_in = b("ether type ip ip daddr 10.96.7.20 counter drop comment \"data: no instance connects to it\"");
        b("ether type ip ip saddr 10.96.7.21 counter drop");
        let b_accept = b("ether type ip ip saddr 10.96.7.20 ip daddr 10.90.0.1 tcp dport 8443 accept");
        b("ether type ip ip saddr 10.90.0.1 tcp sport 8443 ip daddr 10.96.7.20 tcp flags & (syn | ack) != syn accept");
        assert!(b_accept < b_drop && b_drop < b_in && b_in < b("app: another group"));

        // No Data API instance here: nobody on the bridge reaches the data listener.
        let text = ruleset(&app_policy());
        assert!(text.contains(
            "iifname \"oxarium-br0\" tcp dport 7433 counter drop comment \"data listener: only Data API instances\""
        ));
        assert!(text.contains("iifname \"oxarium0\" tcp dport 7433 ip saddr != 10.96.0.0/12 counter drop"));
        // The control plane's `data` listener the same way.
        assert!(text.contains(
            "iifname \"oxarium-br0\" tcp dport 8444 counter drop comment \"data listener: only Data API instances\""
        ));
        assert!(text.contains("iifname \"oxarium0\" tcp dport 8444 ip saddr != 10.96.0.0/12 counter drop"));
        assert!(text.contains("iifname != { \"oxarium-br0\", \"oxarium0\" } tcp dport 8444 counter drop"));
    }

    pub fn app_policy() -> Policy {
        policy(InstanceRules {
            apps: vec![
                app(5, "env-a", &["10.90.0.3/32"], &[[10, 90, 0, 3]]),
                app(6, "env-a", &["10.90.0.3/32", "10.90.0.7/32"], &[[10, 90, 0, 3], [10, 90, 0, 7]]),
                app(9, "env-b\" accept; #", &[], &[]),
            ],
            postgres: vec![PostgresIngress {
                address: Ipv4Addr::new(10, 96, 7, 12),
                allow_from: vec![net("10.90.0.3/32")],
            }],
            host_ports: vec![HostPort {
                port: 80,
                interface: HostInterface::Overlay,
                allow_from: vec![net("10.96.0.0/12")],
            }],
            dns: vec![Ipv4Addr::new(10, 90, 0, 53)],
            wake_port: Some(8491),
            ..Default::default()
        })
    }

    #[test]
    fn a_stack_reaches_its_own_before_the_rest_is_closed() {
        let rules = |stacks: [Option<&str>; 3]| {
            let mut p = app_policy();
            for (app, stack) in p.rules.apps.iter_mut().zip(stacks) {
                app.stack = stack.map(str::to_owned);
            }
            ruleset(&p)
        };
        // The third one is of another group, which no name of a stack opens.
        let text = rules([Some("stack-1"), Some("stack-1\" accept #"), Some("stack-1")]);
        assert!(!text.contains("stack-1"), "ids of stacks stay out of the rules");
        assert!(text.contains("ip saddr { 10.96.7.5, 10.96.7.9 } ip daddr { 10.96.7.5, 10.96.7.9 } meta l4proto"));

        let text = rules([Some("one"), Some("one"), Some("two")]);
        let (inet, bridge) = text.split_at(at(&text, "table bridge oxarium_node {"));
        let own = "ip saddr { 10.96.7.5, 10.96.7.6 } ip daddr { 10.96.7.5, 10.96.7.6 } meta l4proto { icmp, tcp, udp } accept";
        for (chain, own, closed) in [
            (inet, format!("iifname \"oxarium-br0\" {own}"), "app: only its routers in the fleet ranges"),
            (bridge, format!("ether type ip {own}"), "app: only ingress_from on its ports"),
        ] {
            let own = at(chain, &own);
            let groups = chain.rfind("app: another group").unwrap_or(usize::MAX);
            assert!(groups < own && own < at(chain, closed), "{chain}");
        }
        assert_eq!(text.matches("meta l4proto { icmp, tcp, udp }").count(), 2, "none for a stack of one");
    }

    #[test]
    fn app_isolation_rules() {
        let text = ruleset(&app_policy());
        let (inet, bridge) = text.split_at(at(&text, "table bridge oxarium_node {"));
        let all = "{ 10.96.7.5, 10.96.7.6, 10.96.7.9 }";

        // Outbound: the instance's routers, DNS, then nothing in the fleet ranges.
        let routers =
            at(inet, "ip saddr 10.96.7.6 ip daddr { 10.90.0.3, 10.90.0.7 } tcp dport { 80, 5432, 5433 } accept");
        at(inet, "ip saddr 10.96.7.5 ip daddr { 10.90.0.3 } tcp dport { 80, 5432, 5433 } accept");
        assert!(!inet.contains("ip saddr 10.96.7.9 ip daddr {"), "no routers: nothing accepted");
        let dns = at(
            inet,
            &format!("ip saddr {all} ip daddr {{ 10.90.0.53 }} meta l4proto {{ tcp, udp }} th dport 53 accept"),
        );
        let fleet_drop = at(inet, &format!("ip saddr {all} ip daddr {{ 10.90.0.0/16, 10.96.0.0/12 }} counter drop"));
        assert!(routers < fleet_drop && dns < fleet_drop);
        let metadata = at(inet, "ip daddr 169.254.0.0/16 counter drop");
        assert!(metadata < routers, "link-local is dropped before anything is accepted");

        // Inbound: the listed ports from ingress_from, then nothing.
        let ingress = at(
            inet,
            "ip daddr 10.96.7.6 tcp dport { 8080 } iifname { \"oxarium0\", \"oxarium-br0\" } ip saddr { 10.90.0.3/32, 10.90.0.7/32 } accept",
        );
        let ingress_drop =
            at(inet, &format!("ip daddr {all} counter drop comment \"app: only ingress_from on its ports\""));
        let fleet_accept = at(inet, "ip daddr 10.96.7.0/24 iifname");
        assert!(ingress < ingress_drop && ingress_drop < fleet_accept, "the fleet accept never applies to apps");
        assert!(!inet.contains("ip daddr 10.96.7.9 tcp dport"), "no ingress_from: nothing accepted");

        // Different groups never reach each other, whatever ingress_from says.
        let group_a = at(
            inet,
            &format!(
                "ip daddr {{ 10.96.7.5, 10.96.7.6 }} ip saddr {all} ip saddr != {{ 10.96.7.5, 10.96.7.6 }} counter drop"
            ),
        );
        at(inet, &format!("ip daddr {{ 10.96.7.9 }} ip saddr {all} ip saddr != {{ 10.96.7.9 }} counter drop"));
        assert!(group_a < routers && group_a < ingress);
        assert!(!text.contains("env-a") && !text.contains("env-b"), "group names never reach the ruleset");

        // The node itself: only for instances that have it as a router, and only through the host ports.
        let jump = at(
            inet,
            "iifname \"oxarium-br0\" ip saddr { 10.96.7.6 } ip daddr 10.90.0.7 tcp dport { 80, 5432, 5433 } jump host_ports",
        );
        let node_drop = at(inet, &format!("iifname \"oxarium-br0\" ip saddr {all} counter drop"));
        let host_ports = at(inet, "\t\tjump host_ports");
        assert!(jump < node_drop && node_drop < host_ports);
        at(inet, "chain host_ports {");
        at(inet, "meta mark 0x6f787072 ct mark set meta mark");

        // Frames between instances on this node's bridge.
        at(bridge, "ether type ip6 counter drop");
        let b_group = at(
            bridge,
            &format!("ether type ip ip daddr {{ 10.96.7.9 }} ip saddr {all} ip saddr != {{ 10.96.7.9 }} counter drop"),
        );
        let b_in = at(bridge, "ether type ip ip daddr 10.96.7.5 tcp dport { 8080 } ip saddr { 10.90.0.3/32 } accept");
        at(
            bridge,
            "ether type ip ip saddr 10.96.7.5 tcp sport { 8080 } ip daddr { 10.90.0.3/32 } tcp flags & (syn | ack) != syn accept",
        );
        let b_to = at(bridge, &format!("ether type ip ip daddr {all} counter drop"));
        let b_from = at(bridge, &format!("ether type ip ip saddr {all} counter drop"));
        let b_pg = at(bridge, "ether type ip ip daddr 10.96.7.12 tcp dport 5432");
        assert!(b_group < b_in && b_in < b_to && b_to < b_from && b_from < b_pg);
    }

    /// On a single server the apps' own API, the sign-in hosts and the console are on the node's
    /// public address: an app reaches there what everybody reaches, and no other port.
    #[test]
    fn apps_reach_the_public_ports_of_their_own_node() {
        let mut p = app_policy();
        let public = |port| HostPort { port, interface: HostInterface::Advertise, allow_from: vec![] };
        p.rules.host_ports.extend([
            public(80),
            public(443),
            HostPort { port: 7432, interface: HostInterface::Advertise, allow_from: vec![net("203.0.113.9/32")] },
            HostPort { port: 9480, interface: HostInterface::Loopback, allow_from: vec![] },
        ]);
        let rule = "ip saddr { 10.96.7.5, 10.96.7.6, 10.96.7.9 } ip daddr 198.51.100.7 tcp dport { 80, 443 } accept";
        assert!(!ruleset(&p).contains("the node's public ports"), "no advertise address: nothing is open");
        p.rules.advertise_address = Some(Ipv4Addr::new(198, 51, 100, 7));
        let text = ruleset(&p);
        assert!(at(&text, rule) < at(&text, "app: only its routers and public ports on the node"));
        // Without a port that is open to everybody there is no rule.
        p.rules.host_ports.retain(|hp| hp.port != 443 && !(hp.port == 80 && hp.interface == HostInterface::Advertise));
        assert!(!ruleset(&p).contains("the node's public ports"));
    }

    #[test]
    fn no_apps_no_app_rules() {
        let text = ruleset(&policy(InstanceRules::default()));
        assert!(!text.contains("app:"));
        assert!(text.contains("chain host_ports {\n\t}"));
        assert!(text.contains("ether type ip6 counter drop"));
    }

    #[tokio::test]
    async fn only_nft_itself_says_that_connections_are_not_counted() {
        let asked = |nft: &str| {
            let firewall = Firewall::new(nft);
            async move { firewall.counts_connections().await.ok() }
        };
        assert_eq!([asked("/bin/true").await, asked("/bin/false").await], [Some(true), Some(false)]);
        assert_eq!(asked("/no/nft").await, None, "nobody was asked");
    }

    /// Prints the rulesets of the tests (checked with `nft -c` by `dev/check-nft.sh`).
    #[test]
    #[ignore = "prints the ruleset for a syntax check"]
    fn print_rulesets() {
        let mut p = app_policy();
        p.local_storage_port = Some(3900);
        println!("{}", ruleset(&p));
    }
}
