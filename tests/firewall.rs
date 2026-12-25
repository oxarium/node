//! The agent's firewall on a real kernel, seen from inside an instance: a Data API instance
//! (`identity: "data"`, `egress_to`) reaches the listed destinations and nothing else (no
//! internet, no DNS, no other instance, no `control`, none of the agent's own ports), only the
//! nodes reach it, and only it reaches the DB router's `data` listener (contract "Data API
//! service"). And an app that an earlier agent process left, and that is not wanted any more, is
//! closed while it goes, beside one that stays and answers; one whose entry is refused runs on and
//! speaks with the nodes only.
//!
//! The node, its instances, another node and the internet are network namespaces wired as the
//! agent wires them (bridge `oxarium-br0`, overlay interface `oxarium0`); the ruleset is the
//! one the agent applies (`firewall::ruleset`), loaded with `nft -f -`. An instance's network
//! namespace is all of its network a container has. Needs root, `ip`, `nft` and `python3`, so
//! it is ignored by default; CI runs it as root (`.github/workflows/ci.yml`, "Firewall on a
//! real kernel").

mod common;

use std::fmt::Display;
use std::io::{BufRead, BufReader, Write as _};
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use common::agent::{app_instance, control_plane, join_node, node_config, start_agent, stop_agent};
use common::{FakeNetwork, FakeRuntime, eventually};
use oxarium_node::network::firewall::{Policy, ruleset};
use oxarium_node::network::{InstanceRules, RestrictedRules};
use oxarium_node::runtime::WorkloadKind;
use oxarium_node::validate::{EgressTarget, HostInterface, HostPort, Ipv4Net};
use serde_json::{Value, json};

const NODE: &str = "oxafw-node";
const DATA: &str = "oxafw-data";
const OTHER: &str = "oxafw-other";
const APP: &str = "oxafw-app";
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

/// The namespaces and the processes in them; all gone on drop.
struct Lab {
    listeners: Vec<Child>,
}

impl Lab {
    fn remove() {
        for ns in [NODE, DATA, OTHER, APP, PEER, INET] {
            let _ = Command::new("ip").args(["netns", "del", ns]).stderr(Stdio::null()).status();
        }
    }

    fn build() -> Self {
        Self::remove();
        // Built first, so a step that fails still removes what was made.
        let mut lab = Self { listeners: Vec::new() };
        for ns in [NODE, DATA, OTHER, APP, PEER, INET] {
            run(None, &["ip", "netns", "add", ns]);
            ip(ns, "link set lo up");
        }
        // The node: its bridge, its overlay interface, its way out.
        ip(NODE, "link add oxarium-br0 type bridge");
        ip(NODE, "addr add 10.96.7.1/24 dev oxarium-br0");
        ip(NODE, "link set oxarium-br0 up");
        for (ns, port, address) in [
            (DATA, "oxafw-d0", "10.96.7.20/24"),
            (OTHER, "oxafw-o0", "10.96.7.21/24"),
            (APP, "oxafw-a0", "10.96.7.22/24"),
        ] {
            run(None, &["ip", "-n", NODE, "link", "add", port, "type", "veth", "peer", "name", "eth0", "netns", ns]);
            ip(NODE, &format!("link set {port} master oxarium-br0 up"));
            ip(ns, &format!("addr add {address} dev eth0"));
            ip(ns, "link set eth0 up");
            ip(ns, "route add default via 10.96.7.1");
        }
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
        lab.listen(APP, &["tcp:10.96.7.22:8080"]);
        lab.listen(
            PEER,
            &[
                "tcp:10.90.0.1:8443",
                "tcp:10.90.0.3:7433",
                "tcp:10.90.0.3:5432",
                "tcp:10.90.0.3:22",
                "tcp:10.96.8.5:8080",
            ],
        );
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

    /// Loads the ruleset the agent would, into the node's kernel.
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

    Lab::load(&policy());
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

fn id(n: u8) -> String {
    format!("0193eeee-0000-7000-8000-0000000000{n}")
}

/// An app that is wanted, with its port 8080 open to 10.90.0.3.
fn serving(n: u8) -> Value {
    let port = json!([{ "name": "http", "container_port": 8080, "protocol": "tcp" }]);
    app_instance(&id(n), 1, json!({ "ports": port }))
}

/// An agent starts where an earlier one left containers of these kinds, at 10.96.7.20 and on, and is
/// told what to run; what is to go takes two seconds to stop. Every set of rules it applies until
/// the step that `seen` names.
async fn rules_where_one_left(
    kinds: [WorkloadKind; 3],
    wanted: Vec<Value>,
    seen: impl Fn(&FakeRuntime, &FakeNetwork) -> Option<u64>,
) -> Vec<InstanceRules> {
    let tmp = ok(tempfile::tempdir(), "tempdir");
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let (runtime, network) = (Arc::new(FakeRuntime::default()), Arc::new(FakeNetwork::default()));
    for (n, kind) in (20..).zip(kinds) {
        runtime.left(kind, &id(n), Ipv4Addr::new(10, 96, 7, n));
    }
    runtime.drain_for(Duration::from_secs(2));
    cp.set_instances(&node, wanted);
    let agent = start_agent(&config, &runtime, &network);
    let step = eventually("the agent's rules", Duration::from_secs(20), || seen(&runtime, &network)).await;
    stop_agent(agent).await;
    network.rules_until(step)
}

/// Until the first of two containers of this kind that nobody wants is gone, beside a wanted app.
async fn rules_while_two_go(kind: WorkloadKind) -> Vec<InstanceRules> {
    rules_where_one_left([kind, kind, WorkloadKind::App], vec![serving(22)], |runtime, _| {
        Some(runtime.removed_at(&id(20))?.min(runtime.removed_at(&id(21))?))
    })
    .await
}

/// Apps and plain containers (the Data API's) that an earlier agent process left, and that are not
/// wanted any more, reach nobody and nobody reaches them, from the first rules of the new process
/// on until they are gone. The app that is wanted answers all the time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
async fn what_an_earlier_agent_left_is_closed_while_it_goes() {
    let apps = rules_while_two_go(WorkloadKind::App).await;
    assert!(apps.len() > 2, "the pass that begins it and later ones: {apps:?}");
    let plain = rules_while_two_go(WorkloadKind::Container).await;
    assert!(!plain.is_empty(), "no rules before the plain ones were removed");
    let mut given: Vec<_> = apps.into_iter().map(|rules| (rules, true)).collect();
    given.extend(plain.into_iter().map(|rules| (rules, false)));
    given.dedup();

    let lab = Lab::build();
    let (one, two, router, elsewhere) = ("10.96.7.20", "10.96.7.21", "10.90.0.3", "10.96.8.5");
    let (to_one, to_two, to_app) = ("tcp:10.96.7.20:8080", "tcp:10.96.7.21:8080", "tcp:10.96.7.22:8080");
    let wrong = expect(&lab, DATA, &[(one, to_two, true, "without rules"), (one, to_app, true, "without rules")]);
    assert!(wrong.is_empty(), "the lab itself is wired wrong:\n{}", wrong.join("\n"));
    for (rules, internet) in given {
        let mut policy = policy();
        policy.rules.apps = rules.apps;
        policy.rules.restricted = rules.restricted;
        Lab::load(&policy);
        let mut wrong = expect(
            &lab,
            DATA,
            &[
                (one, to_two, false, "the other one that goes"),
                (one, to_app, false, "the app that stays"),
                (one, "tcp:10.96.8.5:8080", false, "another node's instance"),
                (one, "tcp:10.90.0.7:5432", false, "this node's DB router"),
                (one, "tcp:203.0.113.2:443", internet, "the internet: open to every app, not to a plain one"),
            ],
        );
        wrong.extend(expect(&lab, OTHER, &[(two, to_one, false, "the other one that goes")]));
        wrong.extend(expect(&lab, APP, &[("10.96.7.22", to_one, false, "one that goes, from the app that stays")]));
        wrong.extend(expect(
            &lab,
            PEER,
            &[
                (router, to_one, false, "one that goes, from another node"),
                (elsewhere, to_two, false, "one that goes, from another node's instance"),
                (router, to_app, true, "the app that stays, from the node that asks it"),
            ],
        ));
        let InstanceRules { apps, restricted, .. } = policy.rules;
        assert!(wrong.is_empty(), "under {apps:?} and {restricted:?}:\n{}", wrong.join("\n"));
    }
}

/// An app that an earlier agent process left and whose entry is refused now runs on. Nobody knows its
/// ports and its routers: the nodes reach it, it reaches the DB routers on them, and there is
/// nothing between it and any other instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, ip, nft and python3; CI runs it as root"]
async fn a_refused_app_that_an_earlier_agent_left_speaks_with_the_nodes_only() {
    let refused = app_instance(&id(20), 1, json!({ "isolation": 7 }));
    let wanted = vec![refused, serving(21), serving(22)];
    let mut given = rules_where_one_left([WorkloadKind::App; 3], wanted, |runtime, network| {
        assert!(runtime.removed_at(&id(20)).is_none(), "it runs on");
        (network.rules_until(u64::MAX).len() > 2).then_some(u64::MAX)
    })
    .await;
    given.dedup();

    let lab = Lab::build();
    let (app, to_app) = ("10.96.7.20", "tcp:10.96.7.20:8080");
    for rules in given {
        let mut policy = policy();
        policy.rules.apps = rules.apps;
        policy.rules.restricted = rules.restricted;
        Lab::load(&policy);
        let mut wrong = expect(
            &lab,
            DATA,
            &[
                (app, "tcp:10.90.0.7:5432", true, "this node's DB router"),
                (app, "tcp:10.90.0.3:5432", true, "another node's DB router"),
                (app, "udp:10.96.7.1:53", true, "DNS"),
                (app, "tcp:203.0.113.2:443", true, "the internet"),
                (app, "tcp:10.90.0.7:7433", false, "another port of this node"),
                (app, "tcp:10.90.0.3:22", false, "another port of another node"),
                (app, "tcp:10.96.7.22:8080", false, "another app here"),
                (app, "tcp:10.96.8.5:8080", false, "another node's instance"),
            ],
        );
        wrong.extend(expect(&lab, NODE, &[("10.96.7.1", to_app, true, "from the edge on this node")]));
        wrong.extend(expect(&lab, APP, &[("10.96.7.22", to_app, false, "from another app here")]));
        wrong.extend(expect(
            &lab,
            PEER,
            &[
                ("10.90.0.3", to_app, true, "from the edge on another node"),
                ("10.96.8.5", to_app, false, "from another node's instance"),
            ],
        ));
        assert!(wrong.is_empty(), "under {:?}:\n{}", policy.rules.apps, wrong.join("\n"));
    }
}
