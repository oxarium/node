//! The agent's firewall on a real kernel, seen from inside an instance: a Data API instance
//! (`identity: "data"`, `egress_to`) reaches the listed destinations and nothing else (no
//! internet, no DNS, no other instance, no `control`, none of the agent's own ports), only the
//! nodes reach it, and only it reaches the DB router's `data` listener (contract "Data API
//! service"). And the instances of a stack reach each other on every port, and no other
//! instance reaches them (contract "Containers of a compose file"). And a build reaches the sites
//! of its own server at their public address, like anybody, and nothing else of the fleet. And a
//! sandbox reaches the internet by TCP and the node's DNS servers, or nothing at all, and only so
//! many of its connections are open at once (contract "Sandboxes"). Whoever has its address next
//! begins without them.
//!
//! The node, its instances, another node and the internet are network namespaces wired as the
//! agent wires them (bridge `oxarium-br0`, overlay interface `oxarium0`); the ruleset is the
//! one the agent applies (`firewall::ruleset`), loaded with `nft -f -`. An instance's network
//! namespace is all of its network a container has. Needs root, `ip`, `nft` and `python3`, so
//! it is ignored by default; CI runs it as root (`.github/workflows/ci.yml`, "Firewall on a
//! real kernel").

use std::collections::HashSet;
use std::fmt::Display;
use std::fs::File;
use std::io::{BufRead, BufReader, Write as _};
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use nix::sched::{CloneFlags, setns};
use oxarium_node::network::firewall::{Firewall, Policy, ruleset};
use oxarium_node::network::{AppRules, InstanceRules, RestrictedRules, SandboxRules, conntrack};
use oxarium_node::sandbox::spec::Network;
use oxarium_node::validate::{EgressTarget, HostInterface, HostPort, Ipv4Net};

const NODE: &str = "oxafw-node";
const DATA: &str = "oxafw-data";
const OTHER: &str = "oxafw-other";
const PEER: &str = "oxafw-peer";
const INET: &str = "oxafw-inet";

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn net(s: &str) -> Ipv4Net {
    ok(s.parse(), s)
}

/// `ip netns exec <ns> <args…>` (or plain `<args…>` without a namespace), which must succeed.
fn run(ns: Option<&str>, args: &[&str]) {
    let mut cmd = match ns {
        Some(ns) => {
            let mut c = Command::new("ip");
            c.args(["netns", "exec", ns]);
            c.args(args);
            c
        }
        None => {
            let mut c = Command::new(args[0]);
            c.args(&args[1..]);
            c
        }
    };
    let out = ok(cmd.output(), &args.join(" "));
    assert!(out.status.success(), "{ns:?} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
}

fn ip(ns: &str, line: &str) {
    let args: Vec<&str> = line.split_whitespace().collect();
    run(Some(ns), &[&["ip"][..], args.as_slice()].concat());
}

/// Does this in the network of the node, as the agent would.
fn on_the_node<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> T {
    // A network belongs to a thread. This one ends with it.
    let there = std::thread::spawn(move || {
        let node = ok(File::open(format!("/run/netns/{NODE}")), "the node's network");
        ok(setns(node, CloneFlags::CLONE_NEWNET), "setns");
        job()
    });
    there.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
}

/// An instance's network, wired to the node's bridge by `port`.
fn instance(ns: &str, port: &str, address: &str) {
    run(None, &["ip", "netns", "add", ns]);
    ip(ns, "link set lo up");
    run(None, &["ip", "-n", NODE, "link", "add", port, "type", "veth", "peer", "name", "eth0", "netns", ns]);
    ip(NODE, &format!("link set {port} master oxarium-br0 up"));
    ip(ns, &format!("addr add {address} dev eth0"));
    ip(ns, "link set eth0 up");
    ip(ns, "route add default via 10.96.7.1");
}

/// The namespaces and the processes in them; all gone on drop.
struct Lab {
    listeners: Vec<Child>,
}

impl Lab {
    fn remove() {
        for ns in [NODE, DATA, OTHER, PEER, INET] {
            let _ = Command::new("ip").args(["netns", "del", ns]).stderr(Stdio::null()).status();
        }
    }

    fn build() -> Self {
        Self::remove();
        // Built first, so a step that fails still removes what was made.
        let mut lab = Self { listeners: Vec::new() };
        for ns in [NODE, PEER, INET] {
            run(None, &["ip", "netns", "add", ns]);
            ip(ns, "link set lo up");
        }
        // The node: its bridge, its overlay interface, its way out.
        ip(NODE, "link add oxarium-br0 type bridge");
        ip(NODE, "addr add 10.96.7.1/24 dev oxarium-br0");
        ip(NODE, "link set oxarium-br0 up");
        instance(DATA, "oxafw-d0", "10.96.7.20/24");
        instance(OTHER, "oxafw-o0", "10.96.7.21/24");
        // Another node behind the overlay: its overlay address, the control plane's agent
        // listener, an instance of its own.
        run(None, &["ip", "-n", NODE, "link", "add", "oxarium0", "type", "veth", "peer", "name", "wg0", "netns", PEER]);
        ip(NODE, "addr add 10.90.0.7/16 dev oxarium0");
        ip(NODE, "link set oxarium0 up");
        ip(NODE, "route add 10.96.8.0/24 via 10.90.0.3");
        for address in ["10.90.0.3/16", "10.90.0.1/32", "10.96.8.5/32"] {
            ip(PEER, &format!("addr add {address} dev wg0"));
        }
        ip(PEER, "link set wg0 up");
        ip(PEER, "route add 10.96.7.0/24 via 10.90.0.7");
        // The internet, with a DNS server.
        run(None, &["ip", "-n", NODE, "link", "add", "eth-out", "type", "veth", "peer", "name", "eth0", "netns", INET]);
        ip(NODE, "addr add 203.0.113.1/24 dev eth-out");
        ip(NODE, "link set eth-out up");
        ip(NODE, "route add default via 203.0.113.2");
        ip(INET, "addr add 203.0.113.2/24 dev eth0");
        ip(INET, "link set eth0 up");
        // Routes back to the fleet ranges, so that a closed destination is the firewall's
        // doing and not a missing route (instances reach the internet masqueraded anyway).
        ip(INET, "route add 10.90.0.0/16 via 203.0.113.1");
        ip(INET, "route add 10.96.0.0/12 via 203.0.113.1");
        run(Some(NODE), &["sysctl", "-qw", "net.ipv4.ip_forward=1"]);

        // Something listens behind every destination, so a closed one is the firewall's doing.
        lab.listen(
            NODE,
            &[
                "tcp:10.90.0.7:7433",   // the DB router's data listener
                "tcp:10.90.0.7:5432",   // its pg listener
                "tcp:203.0.113.1:7432", // its control listener
                "tcp:10.90.0.7:8491",   // the wake API
                "tcp:0.0.0.0:9480",     // a health listener on every address
                "udp:10.96.7.1:53",     // DNS on the node
                "tcp:10.96.7.1:53",
            ],
        );
        lab.listen(DATA, &["tcp:10.96.7.20:8080"]);
        lab.listen(OTHER, &["tcp:10.96.7.21:8080"]);
        lab.listen(PEER, &["tcp:10.90.0.1:8443", "tcp:10.90.0.3:7433", "tcp:10.90.0.3:22", "tcp:10.96.8.5:8080"]);
        lab.listen(INET, &["tcp:203.0.113.2:443", "udp:203.0.113.2:53"]);
        lab
    }

    fn listen(&mut self, ns: &str, specs: &[&str]) {
        let mut child = ok(
            Command::new("ip")
                .args(["netns", "exec", ns, "python3", "-I", "-c", LISTENER])
                .args(specs)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn(),
            "listener",
        );
        let mut line = String::new();
        if let Some(out) = child.stdout.take() {
            let _ = BufReader::new(out).read_line(&mut line);
        }
        let ready = line.trim() == "ready";
        self.listeners.push(child);
        assert!(ready, "listener in {ns} did not start: {line:?}");
    }

    /// Tries every `(source, proto:address:port)` from `ns` at once: open, refused or timeout.
    fn probe(&self, ns: &str, checks: &[(&str, &str)]) -> Vec<String> {
        let args: Vec<String> = checks.iter().map(|(from, to)| format!("{from}>{to}")).collect();
        let out = ok(
            Command::new("ip").args(["netns", "exec", ns, "python3", "-I", "-c", PROBE]).args(&args).output(),
            "probe",
        );
        assert!(out.status.success(), "probe in {ns}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).lines().map(str::to_owned).collect()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for c in &mut self.listeners {
            let _ = c.kill();
            let _ = c.wait();
        }
        Self::remove();
    }
}

/// Binds every `proto:address:port`, prints `ready`, then accepts (TCP) or echoes (UDP).
const LISTENER: &str = r#"
import socket, sys, threading
def tcp(s):
    while True:
        c, _ = s.accept()
        c.close()
def udp(s):
    while True:
        data, peer = s.recvfrom(512)
        s.sendto(data, peer)
socks = []
for spec in sys.argv[1:]:
    proto, addr, port = spec.split(":")
    if proto == "tcp":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, int(port)))
        s.listen(64)
        socks.append((tcp, s))
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((addr, int(port)))
        socks.append((udp, s))
for f, s in socks:
    threading.Thread(target=f, args=(s,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"#;

/// `source>proto:address:port` each, in parallel; one line per check, in order.
const PROBE: &str = r#"
import socket, sys, threading
def check(i, arg, out):
    src, dst = arg.split(">")
    proto, addr, port = dst.split(":")
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    s = socket.socket(socket.AF_INET, kind)
    s.settimeout(1.5)
    try:
        s.bind((src, 0))
        if proto == "tcp":
            s.connect((addr, int(port)))
        else:
            s.sendto(b"oxa", (addr, int(port)))
            s.recvfrom(512)
        out[i] = "open"
    except ConnectionRefusedError:
        out[i] = "refused"
    except (socket.timeout, TimeoutError):
        out[i] = "timeout"
    except OSError as e:
        out[i] = "error " + str(e.errno)
    finally:
        s.close()
args = sys.argv[1:]
out = [None] * len(args)
threads = [threading.Thread(target=check, args=(i, a, out)) for i, a in enumerate(args)]
for t in threads: t.start()
for t in threads: t.join()
for r in out: print(r)
"#;

/// Opens connections to `address:port` until one more is not answered within a second, says how many there are, and holds
/// them until its input ends.
const HOLDER: &str = r#"
import socket, sys
address, port = sys.argv[1].split(":")
held = []
while len(held) < 100:
    try:
        held.append(socket.create_connection((address, int(port)), timeout=1))
    except OSError:
        break
print(len(held), flush=True)
sys.stdin.read()
"#;

fn policy() -> Policy {
    let fleet = vec![net("10.90.0.0/16"), net("10.96.0.0/12")];
    let target = |a: [u8; 4], port| EgressTarget { address: Ipv4Addr::from(a), port };
    Policy {
        overlay_cidr: net("10.90.0.0/16"),
        instance_cidr: net("10.96.0.0/12"),
        instance_subnet: net("10.96.7.0/24"),
        overlay_address: Ipv4Addr::new(10, 90, 0, 7),
        rules: InstanceRules {
            restricted: vec![RestrictedRules {
                address: Ipv4Addr::new(10, 96, 7, 20),
                egress_to: vec![
                    target([10, 90, 0, 1], 8443),
                    target([10, 90, 0, 3], 7433),
                    target([10, 90, 0, 7], 7433),
                ],
                data_ports: Some(vec![8080]),
            }],
            // What the control plane gives the DB router: its listeners open to the fleet.
            host_ports: vec![
                HostPort { port: 5432, interface: HostInterface::Overlay, allow_from: fleet.clone() },
                HostPort { port: 7433, interface: HostInterface::Overlay, allow_from: fleet },
                HostPort { port: 7432, interface: HostInterface::Advertise, allow_from: vec![] },
                HostPort { port: 9480, interface: HostInterface::Loopback, allow_from: vec![] },
            ],
            dns: vec![Ipv4Addr::new(10, 96, 7, 1)],
            wake_port: Some(8491),
            advertise_address: Some(Ipv4Addr::new(203, 0, 113, 1)),
            ..Default::default()
        },
        local_storage_port: None,
    }
}

fn load(policy: &Policy) {
    let mut nft = ok(
        Command::new("ip")
            .args(["netns", "exec", NODE, "nft", "-f", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
        "nft",
    );
    if let Some(mut stdin) = nft.stdin.take() {
        ok(stdin.write_all(ruleset(policy).as_bytes()), "nft stdin");
    }
    let out = ok(nft.wait_with_output(), "nft");
    assert!(out.status.success(), "nft: {}", String::from_utf8_lossy(&out.stderr));
}

fn expect(lab: &Lab, ns: &str, cases: &[(&str, &str, bool, &str)]) -> Vec<String> {
    let checks: Vec<(&str, &str)> = cases.iter().map(|(from, to, _, _)| (*from, *to)).collect();
    let got = lab.probe(ns, &checks);
    let mut wrong = Vec::new();
    for ((from, to, open, what), result) in cases.iter().zip(&got) {
        // Closed means dropped: a refusal would mean the packet got through.
        let want = if *open { "open" } else { "timeout" };
        if result != want {
            wrong.push(format!("{ns} {from} -> {to} ({what}): {result}, want {want}"));
        }
    }
    assert_eq!(got.len(), cases.len(), "{got:?}");
    wrong
}

#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn a_data_instance_reaches_what_it_lists_and_nothing_else() {
    let lab = Lab::build();
    // Before the rules: the instance reaches everything (the lab is wired right).
    let wrong = expect(
        &lab,
        DATA,
        &[
            ("10.96.7.20", "tcp:203.0.113.2:443", true, "internet without rules"),
            ("10.96.7.20", "tcp:10.96.7.21:8080", true, "another instance without rules"),
            ("10.96.7.20", "tcp:10.90.0.7:5432", true, "pg without rules"),
            ("10.96.7.20", "tcp:10.96.8.5:8080", true, "another node's instance without rules"),
        ],
    );
    assert!(wrong.is_empty(), "the lab itself is wired wrong:\n{}", wrong.join("\n"));

    load(&policy());
    let d = "10.96.7.20";
    let mut wrong = expect(
        &lab,
        DATA,
        &[
            (d, "tcp:10.90.0.1:8443", true, "the control plane's agent listener"),
            (d, "tcp:10.90.0.7:7433", true, "this node's DB router, data listener"),
            (d, "tcp:10.90.0.3:7433", true, "another node's DB router, data listener"),
            (d, "tcp:203.0.113.2:443", false, "the internet"),
            (d, "udp:203.0.113.2:53", false, "DNS on the internet"),
            (d, "udp:10.96.7.1:53", false, "DNS on the node"),
            (d, "tcp:10.96.7.1:53", false, "DNS on the node over TCP"),
            (d, "tcp:10.96.7.21:8080", false, "another instance on this node"),
            (d, "tcp:10.96.8.5:8080", false, "an instance of another node"),
            (d, "tcp:10.90.0.3:22", false, "another node, a port not listed"),
            (d, "tcp:10.90.0.7:5432", false, "this node's DB router, pg listener"),
            (d, "tcp:203.0.113.1:7432", false, "the DB router's control listener"),
            (d, "tcp:10.90.0.7:8491", false, "the agent's wake API"),
            (d, "tcp:10.96.7.1:9480", false, "a node port on every address"),
        ],
    );
    // The default policy still holds for an instance without egress_to, and the data
    // listener is not open to it.
    let o = "10.96.7.21";
    wrong.extend(expect(
        &lab,
        OTHER,
        &[
            (o, "tcp:10.90.0.7:5432", true, "pg, as before"),
            (o, "tcp:203.0.113.2:443", true, "the internet, as before"),
            (o, "tcp:10.90.0.7:7433", false, "the data listener"),
            (o, "tcp:10.96.7.20:8080", false, "the Data API instance"),
        ],
    ));
    // Another node: its HTTP router reaches the instance, its Data API instances reach the
    // data listener (their own agent lets nothing else out to a node), the node itself does not.
    wrong.extend(expect(
        &lab,
        PEER,
        &[
            ("10.90.0.3", "tcp:10.96.7.20:8080", true, "an HTTP router on another node"),
            ("10.90.0.3", "tcp:10.96.7.21:8080", true, "an ordinary instance, as before"),
            ("10.90.0.3", "tcp:10.90.0.7:7433", false, "the data listener from a node"),
            ("10.96.8.5", "tcp:10.90.0.7:7433", true, "the data listener from another node's instance"),
            ("10.96.8.5", "tcp:10.96.7.20:8080", false, "the Data API instance from another node's instance"),
        ],
    ));
    wrong.extend(expect(
        &lab,
        INET,
        &[("203.0.113.2", "tcp:10.90.0.7:7433", false, "the data listener from the internet")],
    ));
    assert!(wrong.is_empty(), "\n{}\n\nruleset:\n{}", wrong.join("\n"), ruleset(&policy()));
}

#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn a_stack_reaches_its_own_on_every_port_and_nothing_else_does() {
    let mut lab = Lab::build();
    // Two of one stack, one of another in the same group, and one of another group.
    let (web, db, neighbour, stranger) = ("10.96.7.20", "10.96.7.21", "10.96.7.22", "10.96.7.23");
    for address in [neighbour, stranger] {
        ip(OTHER, &format!("addr add {address}/24 dev eth0"));
    }
    let to = |address: &str, proto: &str| format!("{proto}:{address}:6379");
    for (ns, addresses) in [(DATA, vec![web]), (OTHER, vec![db, neighbour, stranger])] {
        let ports: Vec<String> = addresses.iter().flat_map(|a| [to(a, "tcp"), to(a, "udp")]).collect();
        lab.listen(ns, &ports.iter().map(String::as_str).collect::<Vec<_>>());
    }
    let wrong = |open: &dyn Fn(&str, &str) -> bool| {
        let mut wrong = Vec::new();
        for (ns, pairs) in [
            (DATA, [(web, db), (web, neighbour), (web, stranger)]),
            (OTHER, [(db, web), (neighbour, web), (stranger, web)]),
        ] {
            let mut cases = Vec::new();
            for (from, address) in pairs {
                for proto in ["tcp", "udp"] {
                    cases.push((from, to(address, proto), open(from, address)));
                }
            }
            let cases: Vec<_> = cases.iter().map(|(from, to, open)| (*from, to.as_str(), *open, "")).collect();
            wrong.extend(expect(&lab, ns, &cases));
        }
        wrong.join("\n")
    };
    assert_eq!(wrong(&|_, _| true), "", "the lab itself is wired wrong");

    let app = |address: &str, group: &str, stack: &str| AppRules {
        address: ok(address.parse(), address),
        tcp_ports: vec![6379],
        udp_ports: vec![],
        group: group.to_owned(),
        stack: Some(stack.to_owned()),
        ingress_from: vec![],
        egress_routers: vec![],
    };
    let mut policy = policy();
    policy.rules.restricted.clear();
    policy.rules.apps =
        vec![app(web, "a", "one"), app(db, "a", "one"), app(neighbour, "a", "two"), app(stranger, "b", "one")];
    load(&policy);
    let of_stack = |address: &str| address == web || address == db;
    assert_eq!(wrong(&|from, to| of_stack(from) && of_stack(to)), "", "ruleset:\n{}", ruleset(&policy));
    let mut rest = expect(&lab, DATA, &[(web, "tcp:203.0.113.2:443", true, "the internet, as before")]);
    rest.extend(expect(&lab, PEER, &[("10.90.0.3", "tcp:10.96.7.21:6379", false, "a stack from another node")]));
    assert!(rest.is_empty(), "{}", rest.join("\n"));
}

#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn a_build_reaches_the_sites_of_its_own_server_and_nothing_else_of_the_fleet() {
    let mut lab = Lab::build();
    // The HTTP router, which has every site of the server: a repository may lie in one of them.
    lab.listen(NODE, &["tcp:203.0.113.1:443", "tcp:203.0.113.1:80"]);
    let mut policy = policy();
    policy.rules.restricted.clear();
    for port in [80, 443] {
        let public = HostPort { port, interface: HostInterface::Advertise, allow_from: vec![] };
        policy.rules.host_ports.push(public);
    }
    let build = "10.96.7.21";
    let app = |address: &str, group: &str| AppRules {
        address: ok(address.parse(), address),
        tcp_ports: vec![8080],
        udp_ports: vec![],
        group: group.to_owned(),
        stack: None,
        ingress_from: vec![],
        egress_routers: vec![],
    };
    policy.rules.apps = vec![app(build, "build"), app("10.96.7.20", "a project")];
    load(&policy);
    let mut wrong = expect(
        &lab,
        OTHER,
        &[
            (build, "tcp:203.0.113.1:443", true, "an app of its own server"),
            (build, "tcp:203.0.113.1:80", true, "the same without TLS"),
            (build, "tcp:203.0.113.2:443", true, "the internet"),
            (build, "udp:10.96.7.1:53", true, "DNS"),
            (build, "tcp:10.96.7.20:8080", false, "an app past the router"),
            (build, "tcp:10.96.8.5:8080", false, "an app of another node"),
            (build, "tcp:10.90.0.7:5432", false, "the databases"),
            (build, "tcp:10.90.0.7:7433", false, "the Data API's way to them"),
            (build, "tcp:10.90.0.7:8491", false, "the agent"),
            (build, "tcp:10.90.0.1:8443", false, "the control plane"),
            (build, "tcp:10.90.0.3:22", false, "another node"),
            (build, "tcp:10.96.7.1:9480", false, "the router's own state"),
        ],
    );
    wrong.extend(expect(&lab, DATA, &[("10.96.7.20", "tcp:10.96.7.21:8080", false, "a build from an app")]));
    wrong.extend(expect(&lab, PEER, &[("10.90.0.3", "tcp:10.96.7.21:8080", false, "a build from another node")]));
    assert!(wrong.is_empty(), "\n{}\n\nruleset:\n{}", wrong.join("\n"), ruleset(&policy));
}

/// Before it takes a sandbox the agent asks the kernel whether that can be held to a number of connections.
#[tokio::test]
#[ignore = "needs root and nft: CI runs it as root"]
async fn a_kernel_says_whether_it_counts_connections_and_keeps_nothing_of_the_question() {
    assert!(ok(Firewall::new("/usr/sbin/nft").counts_connections().await, "the question"), "this kernel does");
    let tables = ok(Command::new("nft").args(["list", "tables"]).output(), "nft list tables");
    assert!(tables.status.success(), "{}", String::from_utf8_lossy(&tables.stderr));
    assert!(!String::from_utf8_lossy(&tables.stdout).contains("question"), "nothing is left of it");
}

/// The namespace `DATA` has a sandbox in it, and `OTHER` an ordinary instance.
fn with_sandbox(network: Network) -> Policy {
    let address = Ipv4Addr::new(10, 96, 7, 20);
    let mut policy = policy();
    policy.rules.restricted.clear();
    policy.rules.sandboxes = vec![SandboxRules { address, network: Arc::new(network) }];
    policy
}

fn sandbox_network() -> Network {
    Network {
        internet: true,
        closed: vec![net("203.0.113.64/26")],
        ingress_from: vec![net("10.90.0.3/32")],
        connections: 512,
        connections_per_s: 100,
    }
}

#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn a_sandbox_reaches_the_internet_and_nothing_near_it() {
    let mut lab = Lab::build();
    // A server of the fleet at its public address, mail, and something that is no DNS server.
    ip(INET, "addr add 203.0.113.77/24 dev eth0");
    lab.listen(INET, &["tcp:203.0.113.77:443", "tcp:203.0.113.2:25", "udp:203.0.113.2:443"]);
    let s = "10.96.7.20";
    let from_it = |internet: bool, dns: bool| {
        [
            (s, "tcp:203.0.113.2:443", internet, "the internet"),
            (s, "udp:10.96.7.1:53", dns, "the node's DNS server"),
            (s, "tcp:10.96.7.1:53", dns, "the same over TCP"),
            (s, "udp:203.0.113.2:53", false, "another DNS server"),
            (s, "udp:203.0.113.2:443", false, "UDP"),
            (s, "tcp:203.0.113.2:25", false, "mail"),
            (s, "tcp:203.0.113.77:443", false, "a server of this fleet at its public address"),
            (s, "tcp:203.0.113.1:7432", false, "this node at its public address"),
            (s, "tcp:10.90.0.7:5432", false, "this node's DB router"),
            (s, "tcp:10.96.7.1:9480", false, "a node port on every address"),
            (s, "tcp:10.96.7.21:8080", false, "another instance of this node"),
            (s, "tcp:10.96.8.5:8080", false, "an instance of another node"),
            (s, "tcp:10.90.0.1:8443", false, "the control plane"),
        ]
    };
    let policy = with_sandbox(sandbox_network());
    load(&policy);
    let mut wrong = expect(&lab, DATA, &from_it(true, true));
    wrong.extend(expect(&lab, OTHER, &[("10.96.7.21", "tcp:10.96.7.20:8080", false, "another instance of the node")]));
    wrong.extend(expect(
        &lab,
        OTHER,
        &[("10.96.7.21", "tcp:203.0.113.2:443", true, "an instance beside it, as before")],
    ));
    let router = [
        ("10.90.0.3", "tcp:10.96.7.20:8080", true, "a router on another node"),
        ("10.96.8.5", "tcp:10.96.7.20:8080", false, "another node's instance"),
    ];
    wrong.extend(expect(&lab, PEER, &router));
    let node = |open| [("10.96.7.1", "tcp:10.96.7.20:8080", open, "the node itself")];
    wrong.extend(expect(&lab, NODE, &node(false)));
    assert!(wrong.is_empty(), "\n{}\n\nruleset:\n{}", wrong.join("\n"), ruleset(&policy));

    // A router on this node, and no way out.
    let policy =
        with_sandbox(Network { internet: false, ingress_from: vec![net("10.90.0.7/32")], ..sandbox_network() });
    load(&policy);
    let mut wrong = expect(&lab, DATA, &from_it(false, false));
    wrong.extend(expect(&lab, NODE, &node(true)));
    let others = router.map(|(from, to, _, what)| (from, to, false, what));
    wrong.extend(expect(&lab, PEER, &others));
    assert!(wrong.is_empty(), "\n{}\n\nruleset:\n{}", wrong.join("\n"), ruleset(&policy));
}

/// How many connections a program in the sandbox gets to open at once, and the program, which holds them.
fn held(to: &str) -> (usize, Child) {
    held_in(DATA, to)
}

fn held_in(ns: &str, to: &str) -> (usize, Child) {
    let mut holder = ok(
        Command::new("ip")
            .args(["netns", "exec", ns, "python3", "-I", "-c", HOLDER, to])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn(),
        "holder",
    );
    let mut line = String::new();
    if let Some(out) = holder.stdout.take() {
        ok(BufReader::new(out).read_line(&mut line), "holder");
    }
    (ok(line.trim().parse(), &line), holder)
}

fn end(mut holder: Child) {
    drop(holder.stdin.take());
    ok(holder.wait(), "holder");
}

#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn a_sandbox_has_so_many_connections_and_no_more() {
    let _lab = Lab::build();
    let (web, few) = ("203.0.113.2:443", Network { connections: 7, ..sandbox_network() });
    let mut policy = with_sandbox(few);
    load(&policy);
    let (count, holder) = held(web);
    assert_eq!(count, 7, "\n{}", ruleset(&policy));
    // An instance comes, and the rules are written anew. Those that it has count all the same.
    policy.rules.host_ports.push(HostPort { port: 81, interface: HostInterface::Overlay, allow_from: vec![] });
    load(&policy);
    let (more, another) = held(web);
    assert_eq!(more, 0, "it began to count at 0 again");
    end(another);
    // Its DNS questions have a number of their own.
    let (questions, asker) = held("10.96.7.1:53");
    assert_eq!(questions, 14);
    end(asker);
    end(holder);
    let (again, holder) = held(web);
    assert_eq!(again, 7, "what is closed counts no more");
    end(holder);
}

/// Nobody closes the connections of an instance that is ended, and the kernel does not see that it is gone.
#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn who_has_the_address_next_begins_without_the_connections_of_the_one_before() {
    let _lab = Lab::build();
    let web = "203.0.113.2:443";
    let policy = with_sandbox(Network { connections: 7, ..sandbox_network() });
    load(&policy);
    let (others, beside) = held_in(OTHER, web);
    let (count, holder) = held(web);
    assert_eq!((others, count), (100, 7), "\n{}", ruleset(&policy));

    // Its wire goes first, so that no word of its end gets out.
    ip(NODE, "link del oxafw-d0");
    end(holder);
    run(None, &["ip", "netns", "del", DATA]);
    instance(DATA, "oxafw-d0", "10.96.7.20/24");
    let (left, next) = held(web);
    assert_eq!(left, 0, "they count for the next one");
    end(next);

    let forget = |address: [u8; 4]| {
        let addresses = HashSet::from([Ipv4Addr::from(address)]);
        ok(on_the_node(move || conntrack::forget(&addresses)), "the kernel's table")
    };
    assert_eq!(forget([10, 96, 7, 20]), 7);
    assert_eq!(forget([10, 96, 7, 20]), 0, "they are gone");
    let (whole, next) = held(web);
    assert_eq!(whole, 7, "\n{}", ruleset(&policy));
    end(next);
    // What the one beside it has is still there, and goes by the other side's address as well.
    assert_eq!(forget([203, 0, 113, 2]), 100 + 7);
    end(beside);
}

#[test]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
fn a_sandbox_opens_only_so_many_connections_in_a_second() {
    let lab = Lab::build();
    let policy = with_sandbox(Network { connections_per_s: 3, ..sandbox_network() });
    load(&policy);
    let checks = [("10.96.7.20", "tcp:203.0.113.2:443"); 40];
    let open = lab.probe(DATA, &checks).iter().filter(|result| *result == "open").count();
    // 6 at once, and in the second and a half that each of them waits, 3 more in each second.
    assert!((6..=13).contains(&open), "{open} of 40\n{}", ruleset(&policy));
}
