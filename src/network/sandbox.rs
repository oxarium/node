//! The network of a sandbox (fleet-protocol.md "Sandboxes", `network`). Out: TCP to the internet, and questions to the
//! node's own DNS servers. In: every TCP port, from those who are named. These rules come before everything that accepts.
//!
//! Its connections are counted in a table of their own, [`LIMITS`]. The agent makes its other tables anew whenever an
//! instance comes or goes, and a count that began at 0 each time would hold nobody. Whoever deletes all tables of the
//! server deletes this one too, and the agent writes it again with the others.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;

use super::firewall::{Policy, addresses, set};
use super::{BRIDGE_INTERFACE, WIREGUARD_INTERFACE};
use crate::sandbox::spec::Network;

pub const LIMITS: &str = "oxarium_sandboxes";

/// Where no sandbox reaches, whatever its spec says: private networks, the fleet's own among them, the provider's metadata,
/// everybody at once.
const CLOSED: &str =
    "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxRules {
    pub address: Ipv4Addr,
    pub network: Arc<Network>,
}

/// What the sandboxes have in the agent's two tables.
#[derive(Default)]
pub(super) struct Rules {
    pub sets: String,
    pub forward: String,
    pub input: String,
    pub output: String,
    pub bridge: String,
}

/// The addresses of those that have the same value of something.
fn by<K: Ord>(sandboxes: &[SandboxRules], of: impl Fn(&Network) -> K) -> BTreeMap<K, Vec<Ipv4Addr>> {
    let mut groups: BTreeMap<K, Vec<Ipv4Addr>> = BTreeMap::new();
    for sandbox in sandboxes {
        groups.entry(of(&sandbox.network)).or_default().push(sandbox.address);
    }
    groups
}

pub(super) fn rules(p: &Policy) -> Rules {
    let Rules { mut sets, mut forward, mut input, mut output, mut bridge } = Rules::default();
    let sandboxes = &p.rules.sandboxes;
    if sandboxes.is_empty() {
        return Rules::default();
    }
    let (br, wg) = (BRIDGE_INTERFACE, WIREGUARD_INTERFACE);
    let all = addresses(sandboxes.iter().map(|s| s.address));

    // In.
    for (from, to) in by(sandboxes, |network| network.ingress_from.clone()) {
        let to = addresses(to);
        if !from.is_empty() {
            let from = set(&from);
            let _ = writeln!(forward, "\t\tip daddr {to} iifname \"{wg}\" ip saddr {from} meta l4proto tcp accept");
        }
        // A connection of the node itself has the bridge's address, whoever on the node opens it.
        if !from.iter().any(|net| net.contains(p.overlay_address)) {
            let _ = writeln!(
                output,
                "\t\tip daddr {to} ct state new counter drop comment \"sandbox: the node is not in ingress_from\""
            );
        }
    }
    let _ =
        writeln!(output, "\t\tip daddr {all} meta l4proto != tcp ct state new counter drop comment \"sandbox: TCP\"");
    let _ = writeln!(forward, "\t\tip daddr {all} counter drop comment \"sandbox: only ingress_from\"");

    // Out.
    let open = by(sandboxes, |network| network.internet).remove(&true).unwrap_or_default();
    if !open.is_empty() {
        let open = addresses(open);
        if !p.rules.dns.is_empty() {
            let dns = addresses(p.rules.dns.iter().copied());
            let rule = format!("ip saddr {open} ip daddr {dns} meta l4proto {{ tcp, udp }} th dport 53 accept");
            let _ = writeln!(forward, "\t\t{rule}");
            let _ = writeln!(input, "\t\tiifname \"{br}\" {rule}");
        }
        let _ = writeln!(forward, "\t\tip saddr {open} ip daddr {CLOSED} counter drop comment \"sandbox: closed\"");
        let lists = by(sandboxes, |network| network.closed.clone());
        for (n, (closed, from)) in lists.into_iter().filter(|(closed, _)| !closed.is_empty()).enumerate() {
            let (closed, from) = (set(&closed), addresses(from));
            let _ = writeln!(
                sets,
                "\tset sandbox_closed_{n} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = {closed}\n\t}}"
            );
            let _ = writeln!(
                forward,
                "\t\tip saddr {from} ip daddr @sandbox_closed_{n} counter drop comment \"sandbox: a server of this fleet\""
            );
        }
        let _ = writeln!(forward, "\t\tip saddr {open} oifname != {{ \"{br}\", \"{wg}\" }} tcp dport != 25 accept");
    }
    let _ = writeln!(forward, "\t\tip saddr {all} counter drop comment \"sandbox: nothing else\"");
    let _ =
        writeln!(input, "\t\tiifname \"{br}\" ip saddr {all} counter drop comment \"sandbox: nothing of the node's\"");
    for side in ["saddr", "daddr"] {
        let _ =
            writeln!(bridge, "\t\tether type ip ip {side} {all} counter drop comment \"sandbox: no other instance\"");
    }
    Rules { sets, forward, input, output, bridge }
}

/// The table that counts. What stands in its sets stays, whatever changes around it. Questions to the DNS are counted
/// beside the rest, with twice as many of each: a page on the internet asks some hundred of them, and each stays in the
/// kernel's table for half a minute.
///
/// What is too much is dropped and not refused, so a program tries again a moment later.
pub(super) fn limits(p: &Policy) -> String {
    let mut open: Vec<SandboxRules> = p.rules.sandboxes.clone();
    open.retain(|sandbox| sandbox.network.internet);
    if open.is_empty() {
        return format!("table inet {LIMITS}\ndelete table inet {LIMITS}\n");
    }
    let (mut sets, mut rules) = (BTreeSet::new(), String::new());
    for ((most, a_second), from) in by(&open, |network| (network.connections, network.connections_per_s)) {
        let from = addresses(from);
        let dns = "meta l4proto { tcp, udp } th dport 53";
        for (what, of, times) in [("tcp", "tcp dport != 53", 1), ("dns", dns, 2)] {
            let (most, a_second) = (most * times, a_second * times);
            let (rate, count) = (format!("{what}_rate_{a_second}"), format!("{what}_count_{most}"));
            let at_first = a_second * 2;
            let _ = writeln!(
                rules,
                "\t\tip saddr {from} {of} add @{rate} {{ ip saddr limit rate over {a_second}/second burst {at_first} packets }} counter drop"
            );
            let _ = writeln!(
                rules,
                "\t\tip saddr {from} {of} add @{count} {{ ip saddr ct count over {most} }} counter drop"
            );
            sets.extend([rate, count]);
        }
    }
    // As many as an instance subnet has addresses, and more.
    let sets = sets.iter().fold(String::new(), |mut text, name| {
        let _ = writeln!(text, "\tset {name} {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic\n\t}}");
        text
    });
    // Before the other table's chains: a drop is the last word there is, and what is accepted here goes on to those.
    format!(
        "table inet {LIMITS} {{
{sets}	chain limits {{
	}}
	chain forward {{
		type filter hook forward priority -1; policy accept;
	}}
	chain input {{
		type filter hook input priority -1; policy accept;
	}}
}}
flush table inet {LIMITS}
table inet {LIMITS} {{
	chain limits {{
{rules}	}}
	chain forward {{
		ct state new jump limits
	}}
	chain input {{
		ct state new jump limits
	}}
}}
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::InstanceRules;
    use crate::network::firewall::{TABLE, ruleset};
    use crate::validate::Ipv4Net;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    fn sandbox(last: u8, internet: bool, ingress_from: &[&str]) -> SandboxRules {
        let network = Network {
            internet,
            closed: vec![net("203.0.113.5/32")],
            ingress_from: ingress_from.iter().copied().map(net).collect(),
            connections: 512,
            connections_per_s: 100,
        };
        SandboxRules { address: Ipv4Addr::new(10, 96, 7, last), network: Arc::new(network) }
    }

    fn policy(sandboxes: Vec<SandboxRules>) -> Policy {
        Policy {
            overlay_cidr: net("10.90.0.0/16"),
            instance_cidr: net("10.96.0.0/12"),
            instance_subnet: net("10.96.7.0/24"),
            overlay_address: Ipv4Addr::new(10, 90, 0, 7),
            rules: InstanceRules { sandboxes, dns: vec![Ipv4Addr::new(10, 96, 7, 1)], ..Default::default() },
            local_storage_port: None,
        }
    }

    /// The place of a line in the text.
    fn at(text: &str, line: &str) -> usize {
        text.find(line).unwrap_or_else(|| panic!("no {line:?} in\n{text}"))
    }

    #[test]
    fn a_sandbox_is_closed_before_anything_is_open() {
        let text = ruleset(&policy(vec![sandbox(20, true, &["10.90.0.3/32"]), sandbox(21, false, &["10.90.0.7/32"])]));
        let main = &text[at(&text, &format!("table inet {TABLE} {{"))..];
        let order = [
            "ct state established,related accept",
            "ip daddr { 10.96.7.20 } iifname \"oxarium0\" ip saddr { 10.90.0.3/32 } meta l4proto tcp accept",
            "ip daddr { 10.96.7.20, 10.96.7.21 } counter drop",
            "ip saddr { 10.96.7.20 } ip daddr { 10.96.7.1 } meta l4proto { tcp, udp } th dport 53 accept",
            "ip saddr { 10.96.7.20 } ip daddr { 0.0.0.0/8, 10.0.0.0/8",
            "ip saddr { 10.96.7.20, 10.96.7.21 } ip daddr @sandbox_closed_0 counter drop",
            "ip saddr { 10.96.7.20 } oifname != { \"oxarium-br0\", \"oxarium0\" } tcp dport != 25 accept",
            "ip saddr { 10.96.7.20, 10.96.7.21 } counter drop comment \"sandbox: nothing else\"",
            "ip saddr 10.96.7.0/24 ip daddr 169.254.0.0/16",
        ];
        let places: Vec<usize> = order.iter().map(|line| at(main, line)).collect();
        assert!(places.is_sorted(), "{places:?} in\n{main}");
        assert!(main.contains("elements = { 203.0.113.5/32 }"), "{main}");
        // The router of this node reaches the second one, and nobody on it the first.
        assert!(main.contains("ip daddr { 10.96.7.20 } ct state new counter drop"), "{main}");
        assert!(!main.contains("ip daddr { 10.96.7.21 } ct state new counter drop"), "{main}");
    }

    #[test]
    fn a_count_goes_on_whatever_changes_around_it() {
        let text = ruleset(&policy(vec![sandbox(20, true, &[]), sandbox(21, false, &[]), sandbox(22, true, &[])]));
        for line in [
            "set tcp_count_512 {",
            "set dns_rate_200 {",
            "ip saddr { 10.96.7.20, 10.96.7.22 } tcp dport != 53 add @tcp_count_512 { ip saddr ct count over 512 } counter drop",
            "th dport 53 add @dns_rate_200 { ip saddr limit rate over 200/second burst 400 packets } counter drop",
        ] {
            at(&text, line);
        }
        assert!(at(&text, "flush table inet oxarium_sandboxes") < at(&text, "ct state new jump limits"));
        assert!(!text.contains("delete table inet oxarium_sandboxes"), "{text}");
        // Nobody left to count for: the table goes.
        for nobody in [vec![], vec![sandbox(21, false, &[])]] {
            assert!(ruleset(&policy(nobody)).contains("delete table inet oxarium_sandboxes"));
        }
    }
}
