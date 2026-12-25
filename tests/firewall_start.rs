//! The agent's firewall on a real kernel. A restarted agent never opens it: while a client tries a
//! database port it may not reach, in a loop, the agent starts again (the node's network first,
//! the instances' rules a moment later, as a pass does) and no attempt gets through. And when
//! another program deletes the agent's tables, they are back at once. A storage on the node is
//! reached by its databases and its builds, and by nobody else.
//!
//! The node and its instances are network namespaces wired as the agent wires them (bridge
//! `oxarium-br0`), and somebody outside is one more; the agent's own network driver runs in the
//! node's namespace (this test binary, started again there). Needs root, `ip`, `nft`, `python3` and
//! WireGuard, so it is ignored by default; CI runs it as root (`.github/workflows/ci.yml`,
//! "Firewall on a real kernel").

use std::fmt::Display;
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_node::identity::WireguardKey;
use oxarium_node::network::host::HostNetwork;
use oxarium_node::network::{AppRules, InstanceRules, NetworkDriver, PostgresIngress};
use oxarium_node::validate::{Ipv4Net, NetworkConfig};

const NODE: &str = "oxafs-node";
const CLIENT: &str = "oxafs-client";
const DATABASE: &str = "oxafs-db";
const BUILD: &str = "oxafs-build";
const OUTSIDE: &str = "oxafs-out";
/// The node on the instances' bridge, and what listens there: its storage, and something else.
const GATEWAY: &str = "10.96.7.1";
const STORAGE_PORT: u16 = 3900;
const OTHER_PORT: u16 = 3901;
/// Set in the copy of this binary that plays the agent: `first`, `restart`, `stay` or `storage`.
const CHILD: &str = "OXA_TEST_FIREWALL_START";

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn net(s: &str) -> Ipv4Net {
    ok(s.parse(), s)
}

fn run(args: &[&str]) {
    let out = ok(Command::new(args[0]).args(&args[1..]).output(), &args.join(" "));
    assert!(out.status.success(), "{}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
}

fn ip(ns: &str, line: &str) {
    let mut args = vec!["ip", "-n", ns];
    args.extend(line.split_whitespace());
    run(&args);
}

/// `nft` in the node's namespace; whether it went well.
fn nft(line: &str) -> bool {
    let mut args = vec!["netns", "exec", NODE, "nft"];
    args.extend(line.split_whitespace());
    let status = Command::new("ip").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status();
    ok(status, "nft").success()
}

fn both_tables_within(limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        if ["inet", "bridge"].iter().all(|family| nft(&format!("list table {family} oxarium_node"))) {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A process that ends with the test.
struct Background(Child);

impl Drop for Background {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Lab {
    listeners: Vec<Background>,
}

impl Lab {
    fn remove() {
        for ns in [NODE, CLIENT, DATABASE, BUILD, OUTSIDE] {
            let _ = Command::new("ip").args(["netns", "del", ns]).stderr(Stdio::null()).status();
        }
    }

    fn build() -> Self {
        Self::remove();
        let mut lab = Self { listeners: Vec::new() };
        for ns in [NODE, CLIENT, DATABASE, BUILD, OUTSIDE] {
            run(&["ip", "netns", "add", ns]);
            ip(ns, "link set lo up");
        }
        // The agent never loads br_netfilter: bridged frames meet only the bridge table here.
        let _ = Command::new("ip")
            .args(["netns", "exec", NODE, "sysctl", "-qw", "net.bridge.bridge-nf-call-iptables=0"])
            .stderr(Stdio::null())
            .status();
        ip(NODE, "link add oxarium-br0 type bridge");
        ip(NODE, "addr add 10.96.7.1/24 dev oxarium-br0");
        ip(NODE, "link set oxarium-br0 up");
        for (ns, port, address) in [
            (CLIENT, "oxafs-c0", "10.96.7.21/24"),
            (DATABASE, "oxafs-d0", "10.96.7.12/24"),
            (BUILD, "oxafs-b0", "10.96.7.31/24"),
        ] {
            run(&["ip", "-n", NODE, "link", "add", port, "type", "veth", "peer", "name", "eth0", "netns", ns]);
            ip(NODE, &format!("link set {port} master oxarium-br0 up"));
            ip(ns, &format!("addr add {address} dev eth0"));
            ip(ns, "link set eth0 up");
            ip(ns, "route add default via 10.96.7.1");
        }
        // The node's public side.
        run(&["ip", "-n", NODE, "link", "add", "oxafs-o0", "type", "veth", "peer", "name", "eth0", "netns", OUTSIDE]);
        ip(NODE, "addr add 198.51.100.7/24 dev oxafs-o0");
        ip(NODE, "link set oxafs-o0 up");
        ip(OUTSIDE, "addr add 198.51.100.9/24 dev eth0");
        ip(OUTSIDE, "link set eth0 up");
        ip(OUTSIDE, "route add default via 198.51.100.7");
        lab.listen(DATABASE, "10.96.7.12", &[5432]);
        lab.listen(NODE, GATEWAY, &[STORAGE_PORT, OTHER_PORT]);
        lab
    }

    /// Accepts connections on these ports for as long as the lab stands.
    fn listen(&mut self, ns: &str, address: &str, ports: &[u16]) {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", ns, "python3", "-I", "-c", LISTENER, address]);
        command.args(ports.iter().map(u16::to_string)).stdin(Stdio::null()).stdout(Stdio::null());
        self.listeners.push(Background(ok(command.spawn(), "listener")));
    }

    /// Whether a connection from `ns` is taken within a second.
    fn reaches(ns: &str, address: &str, port: u16) -> bool {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", ns, "python3", "-I", "-c", CONNECT, address, &port.to_string()]);
        ok(command.status(), "connect").success()
    }

    /// Tries `10.96.7.12:5432` from the client every few milliseconds for `seconds`:
    /// `(attempts, connected)`.
    fn try_database(seconds: f64) -> Child {
        ok(
            Command::new("ip")
                .args(["netns", "exec", CLIENT, "python3", "-I", "-c", PROBE, &seconds.to_string()])
                .stdout(Stdio::piped())
                .spawn(),
            "probe",
        )
    }

    fn result(probe: Child) -> (u64, u64) {
        let out = ok(probe.wait_with_output(), "probe");
        let text = String::from_utf8_lossy(&out.stdout);
        let mut numbers = text.split_whitespace().map(|n| n.parse::<u64>().unwrap_or(0));
        (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
    }

    fn agent_command(phase: &str) -> Command {
        let exe = ok(std::env::current_exe(), "current_exe");
        let exe = exe.to_string_lossy().into_owned();
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NODE, &exe, "--ignored", "--exact", "agent_start_in_the_lab", "--nocapture"])
            .env(CHILD, phase);
        command
    }

    /// Plays the agent's start in the node's namespace.
    fn agent(phase: &str) {
        let out = ok(Self::agent_command(phase).output(), "agent");
        assert!(
            out.status.success(),
            "agent ({phase}): {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.listeners.clear();
        Self::remove();
    }
}

const LISTENER: &str = r#"
import selectors, socket, sys
ready = selectors.DefaultSelector()
for port in sys.argv[2:]:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[1], int(port)))
    s.listen(128)
    ready.register(s, selectors.EVENT_READ)
while True:
    for key, _ in ready.select():
        c, _ = key.fileobj.accept()
        c.close()
"#;

const CONNECT: &str = r#"
import socket, sys
s = socket.socket()
s.settimeout(1)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
except OSError:
    sys.exit(1)
"#;

const PROBE: &str = r#"
import socket, sys, time
end = time.monotonic() + float(sys.argv[1])
attempts = connected = 0
while time.monotonic() < end:
    s = socket.socket()
    s.settimeout(0.05)
    try:
        s.connect(("10.96.7.12", 5432))
        connected += 1
    except OSError:
        pass
    finally:
        s.close()
    attempts += 1
    time.sleep(0.005)
print(attempts, connected)
"#;

#[test]
#[ignore = "needs root, ip, nft, python3 and WireGuard; CI runs it as root"]
fn a_restarted_agent_never_opens_the_firewall() {
    let _lab = Lab::build();
    std::thread::sleep(Duration::from_millis(300));
    // Without the agent's rules the client reaches the database (the lab is wired right).
    let (attempts, connected) = Lab::result(Lab::try_database(1.0));
    assert!(connected > 0, "the lab is wired wrong: {connected} of {attempts}");

    Lab::agent("first");
    let (attempts, connected) = Lab::result(Lab::try_database(1.0));
    assert_eq!(connected, 0, "the first start's rules: {connected} of {attempts} got through");

    // The agent starts again while the client keeps trying.
    let probe = Lab::try_database(5.0);
    std::thread::sleep(Duration::from_millis(500));
    Lab::agent("restart");
    let (attempts, connected) = Lab::result(probe);
    assert!(attempts > 50, "the probe hardly ran: {attempts}");
    assert_eq!(connected, 0, "during the restart {connected} of {attempts} attempts got through");
}

#[test]
#[ignore = "needs root, ip, nft, python3 and WireGuard; CI runs it as root"]
fn a_firewall_deleted_by_another_program_is_back_at_once() {
    let _lab = Lab::build();
    let _agent = Background(ok(Lab::agent_command("stay").stdout(Stdio::null()).spawn(), "agent"));
    assert!(both_tables_within(Duration::from_secs(20)), "the agent wrote no firewall");
    std::thread::sleep(Duration::from_millis(500));
    // As a reload of Debian's nftables.conf does it, twice in a row; one family; one table.
    for deletion in
        ["flush ruleset", "flush ruleset", "flush ruleset inet", "delete table bridge oxarium_node", "flush ruleset"]
    {
        assert!(nft(deletion), "nft {deletion}");
        let deleted = Instant::now();
        assert!(both_tables_within(Duration::from_secs(5)), "not back 5 s after nft {deletion}");
        println!("back {} ms after nft {deletion}", deleted.elapsed().as_millis());
        let (attempts, connected) = Lab::result(Lab::try_database(0.5));
        assert!(attempts > 5, "the probe hardly ran: {attempts}");
        assert_eq!(connected, 0, "after nft {deletion} {connected} of {attempts} attempts got through");
    }
    // Written once each time, not again and again: the kernel has nothing more to tell.
    let told =
        ok(Command::new("timeout").args(["2", "ip", "netns", "exec", NODE, "nft", "monitor"]).output(), "nft monitor");
    let told = String::from_utf8_lossy(&told.stdout);
    assert!(told.trim().is_empty(), "the firewall keeps changing:\n{told}");
}

#[test]
#[ignore = "needs root, ip, nft, python3 and WireGuard; CI runs it as root"]
fn only_databases_and_builds_reach_the_storage() {
    let _lab = Lab::build();
    std::thread::sleep(Duration::from_millis(300));
    for ns in [DATABASE, BUILD, CLIENT, OUTSIDE] {
        for port in [STORAGE_PORT, OTHER_PORT] {
            assert!(Lab::reaches(ns, GATEWAY, port), "the lab is wired wrong: {ns} to port {port}");
        }
    }
    assert!(Lab::reaches(BUILD, "10.96.7.12", 5432), "the lab is wired wrong: a build to the database");

    Lab::agent("storage");
    for (ns, address, port, may) in [
        (DATABASE, GATEWAY, STORAGE_PORT, true),
        (BUILD, GATEWAY, STORAGE_PORT, true),
        // An app, and somebody whose packets for the gateway's address come in from outside.
        (CLIENT, GATEWAY, STORAGE_PORT, false),
        (OUTSIDE, GATEWAY, STORAGE_PORT, false),
        // A build runs anybody's code: nothing else of the node, and no database.
        (BUILD, GATEWAY, OTHER_PORT, false),
        (BUILD, "10.96.7.12", 5432, false),
    ] {
        assert_eq!(Lab::reaches(ns, address, port), may, "{ns} to {address}:{port}");
    }
}

/// The agent's side, run by [`Lab::agent_command`] in the node's namespace: the network driver of a
/// fresh process, the node's network first, the instances' rules after a pause (a pass lists the
/// containers between the two).
#[tokio::test]
#[ignore = "run by the tests above"]
async fn agent_start_in_the_lab() {
    let Ok(phase) = std::env::var(CHILD) else { return };
    let dir = ok(tempfile::tempdir(), "tempdir");
    let cni = dir.path().join("cni");
    ok(std::fs::create_dir_all(&cni), "cni dir");
    for plugin in ["bridge", "static", "loopback"] {
        ok(std::fs::write(cni.join(plugin), "#!/bin/sh\nexit 1\n"), "plugin");
        ok(
            std::fs::set_permissions(cni.join(plugin), std::os::unix::fs::PermissionsExt::from_mode(0o755)),
            "plugin mode",
        );
    }
    let nft = ok(which("nft"), "nft");
    let key = ok(WireguardKey::generate(), "key");
    let storage = (phase == "storage").then_some(STORAGE_PORT);
    let network = Arc::new(ok(HostNetwork::new(dir.path(), &cni, &nft, key, storage), "network"));
    if phase == "stay" {
        tokio::spawn(network.clone().guard_firewall());
    }
    let config = NetworkConfig {
        overlay_cidr: net("10.90.0.0/16"),
        overlay_address: Ipv4Addr::new(10, 90, 0, 7),
        instance_cidr: net("10.96.0.0/12"),
        instance_subnet: net("10.96.7.0/24"),
        listen_port: 51820,
        peers: vec![],
    };
    let app = |last, group: &str| AppRules {
        address: Ipv4Addr::new(10, 96, 7, last),
        tcp_ports: vec![],
        udp_ports: vec![],
        group: group.to_owned(),
        ingress_from: vec![],
        egress_routers: vec![],
        local_storage: group == "build",
    };
    let rules = InstanceRules {
        postgres: vec![PostgresIngress {
            address: Ipv4Addr::new(10, 96, 7, 12),
            allow_from: vec![net("10.90.0.3/32")],
        }],
        apps: if storage.is_some() { vec![app(21, "app"), app(31, "build")] } else { vec![] },
        ..Default::default()
    };
    ok(network.apply(&config).await, "apply");
    if phase == "restart" {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    ok(network.set_rules(&rules).await, "set_rules");
    if phase == "stay" {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

fn which(name: &str) -> Result<std::path::PathBuf, String> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| std::path::Path::new(d).join(name))
        .find(|p| p.exists())
        .ok_or_else(|| format!("{name} not found"))
}
