//! The agent's firewall on a real kernel. A restarted agent never opens it: while a client tries a
//! database port it may not reach, in a loop, the agent starts again (the node's network first,
//! the instances' rules a moment later, as a pass does) and no attempt gets through. And when
//! another program deletes the agent's tables, they are back at once, or if no agent runs then, as
//! soon as one does, whatever else that has to wait for. What a sandbox has begun without them ends.
//!
//! The node and three instances are network namespaces wired as the agent wires them (bridge
//! `oxarium-br0`); the agent's own network driver runs in the node's namespace (this test binary,
//! started again there). Needs root, `ip`, `nft`, `python3` and WireGuard, so it is ignored by
//! default; CI runs it as root (`.github/workflows/ci.yml`, "Firewall on a real kernel").

use std::fmt::Display;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_node::identity::WireguardKey;
use oxarium_node::network::host::HostNetwork;
use oxarium_node::network::{InstanceRules, NetworkDriver, PostgresIngress, SandboxRules};
use oxarium_node::sandbox::spec::Network;
use oxarium_node::validate::{Ipv4Net, NetworkConfig};

const NODE: &str = "oxafs-node";
const CLIENT: &str = "oxafs-client";
const DATABASE: &str = "oxafs-db";
const SANDBOX: &str = "oxafs-box";
/// Set in the copy of this binary that plays the agent: `first`, `restart`, `stay`, `waits` or `leaves`.
const CHILD: &str = "OXA_TEST_FIREWALL_START";
/// The folder that one start of the agent finds as the one before has left it.
const FOLDER: &str = "OXA_TEST_FIREWALL_FOLDER";
/// So long an agent that `waits` finds no containerd.
const WAITS: Duration = Duration::from_secs(4);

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
    folder: tempfile::TempDir,
}

impl Lab {
    fn remove() {
        for ns in [NODE, CLIENT, DATABASE, SANDBOX] {
            let _ = Command::new("ip").args(["netns", "del", ns]).stderr(Stdio::null()).status();
        }
    }

    fn build() -> Self {
        Self::remove();
        let mut lab = Self { listeners: Vec::new(), folder: ok(tempfile::tempdir(), "a folder") };
        for ns in [NODE, CLIENT, DATABASE, SANDBOX] {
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
            (SANDBOX, "oxafs-b0", "10.96.7.30/24"),
        ] {
            run(&["ip", "-n", NODE, "link", "add", port, "type", "veth", "peer", "name", "eth0", "netns", ns]);
            ip(NODE, &format!("link set {port} master oxarium-br0 up"));
            ip(ns, &format!("addr add {address} dev eth0"));
            ip(ns, "link set eth0 up");
            ip(ns, "route add default via 10.96.7.1");
        }
        for (ns, program) in [(DATABASE, LISTENER), (NODE, ECHO)] {
            let listener = Command::new("ip")
                .args(["netns", "exec", ns, "python3", "-I", "-c", program])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn();
            lab.listeners.push(Background(ok(listener, "listener")));
        }
        lab
    }

    /// Talks with a port of the node from the sandbox for `seconds`. It prints after how many milliseconds it was
    /// answered last.
    fn talk_to_the_node(seconds: u32) -> Child {
        ok(
            Command::new("ip")
                .args(["netns", "exec", SANDBOX, "python3", "-I", "-c", TALKER, &seconds.to_string()])
                .stdout(Stdio::piped())
                .spawn(),
            "talker",
        )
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

    fn agent_command(&self, phase: &str) -> Command {
        let exe = ok(std::env::current_exe(), "current_exe");
        let exe = exe.to_string_lossy().into_owned();
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", NODE, &exe, "--ignored", "--exact", "agent_start_in_the_lab", "--nocapture"])
            .env(CHILD, phase)
            .env(FOLDER, self.folder.path());
        command
    }

    /// Plays the agent's start in the node's namespace.
    fn agent(&self, phase: &str) {
        let out = ok(self.agent_command(phase).output(), "agent");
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
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.96.7.12", 5432))
s.listen(128)
while True:
    c, _ = s.accept()
    c.close()
"#;

/// Says everything again that it is told.
const ECHO: &str = r#"
import socket, threading
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.96.7.1", 8000))
s.listen(128)
def answer(c):
    while said := c.recv(16):
        c.sendall(said)
while True:
    threading.Thread(target=answer, args=(s.accept()[0],), daemon=True).start()
"#;

const TALKER: &str = r#"
import socket, sys, time
s = socket.create_connection(("10.96.7.1", 8000), 2)
s.settimeout(0.5)
began = last = time.monotonic()
while time.monotonic() < began + float(sys.argv[1]):
    try:
        s.sendall(b"x")
        if s.recv(1):
            last = time.monotonic()
    except OSError:
        pass
    time.sleep(0.02)
print(round((last - began) * 1000))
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
    let lab = Lab::build();
    std::thread::sleep(Duration::from_millis(300));
    // Without the agent's rules the client reaches the database (the lab is wired right).
    let (attempts, connected) = Lab::result(Lab::try_database(1.0));
    assert!(connected > 0, "the lab is wired wrong: {connected} of {attempts}");

    lab.agent("first");
    let (attempts, connected) = Lab::result(Lab::try_database(1.0));
    assert_eq!(connected, 0, "the first start's rules: {connected} of {attempts} got through");

    // The agent starts again while the client keeps trying.
    let probe = Lab::try_database(5.0);
    std::thread::sleep(Duration::from_millis(500));
    lab.agent("restart");
    let (attempts, connected) = Lab::result(probe);
    assert!(attempts > 50, "the probe hardly ran: {attempts}");
    assert_eq!(connected, 0, "during the restart {connected} of {attempts} attempts got through");
}

#[test]
#[ignore = "needs root, ip, nft, python3 and WireGuard; CI runs it as root"]
fn a_firewall_deleted_by_another_program_is_back_at_once() {
    let lab = Lab::build();
    let _agent = Background(ok(lab.agent_command("stay").stdout(Stdio::null()).spawn(), "agent"));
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
fn a_firewall_deleted_while_no_agent_ran_is_back_before_all_else() {
    let lab = Lab::build();
    lab.agent("first");
    assert!(nft("flush ruleset"), "nft flush ruleset");
    // Another program's rules, for which the kernel goes on keeping its table of connections.
    assert!(nft("add table inet others"));
    assert!(nft("add chain inet others input { type filter hook input priority 10 ; }"));
    assert!(nft("add rule inet others input ct state established accept"));
    let (attempts, connected) = Lab::result(Lab::try_database(0.5));
    assert!(connected > 0, "without a firewall {connected} of {attempts} attempts got through");
    let talk = Lab::talk_to_the_node(12);
    std::thread::sleep(Duration::from_millis(500));

    let began = Instant::now();
    let agent = ok(lab.agent_command("waits").stdout(Stdio::null()).spawn(), "agent");
    assert!(both_tables_within(WAITS - Duration::from_secs(1)), "not back while the agent waits");
    println!("back {} ms after the agent's start", began.elapsed().as_millis());
    let (attempts, connected) = Lab::result(Lab::try_database(7.0));
    assert!(attempts > 50, "the probe hardly ran: {attempts}");
    assert_eq!(connected, 0, "from then on {connected} of {attempts} attempts got through");
    let done = ok(agent.wait_with_output(), "agent");
    assert!(done.status.success(), "the agent failed");

    // The rules allow what has begun before them, until the agent knows which instances are sandboxes.
    let answered = ok(talk.wait_with_output(), "talker");
    let answered: u128 = ok(String::from_utf8_lossy(&answered.stdout).trim().parse(), "the talker's last answer");
    println!("the node answered the sandbox for {answered} ms");
    let known = (WAITS + Duration::from_secs(1)).as_millis();
    assert!((known - 1000..known + 4000).contains(&answered), "{answered} ms, and the rules were known after {known}");
}

#[test]
#[ignore = "needs root, ip, nft, python3 and WireGuard; CI runs it as root"]
fn a_node_that_has_left_has_no_firewall() {
    let lab = Lab::build();
    lab.agent("leaves");
    for family in ["inet", "bridge"] {
        assert!(!nft(&format!("list table {family} oxarium_node")), "{family}");
    }
    let run = lab.folder.path().join("run");
    let left: Vec<_> = ok(std::fs::read_dir(&run), "its folder").flatten().map(|entry| entry.file_name()).collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The agent's side, run by [`Lab::agent_command`] in the node's namespace: the network driver of a
/// fresh process, the node's network first, the instances' rules after a pause (a pass lists the
/// containers between the two).
#[tokio::test]
#[ignore = "run by the tests above"]
async fn agent_start_in_the_lab() {
    let Ok(phase) = std::env::var(CHILD) else { return };
    let dir = PathBuf::from(ok(std::env::var(FOLDER), "the folder"));
    let (cni, run) = (dir.join("cni"), dir.join("run"));
    for folder in [&cni, &run] {
        ok(std::fs::create_dir_all(folder), "a folder");
    }
    for plugin in ["bridge", "static", "loopback"] {
        ok(std::fs::write(cni.join(plugin), "#!/bin/sh\nexit 1\n"), "plugin");
        ok(
            std::fs::set_permissions(cni.join(plugin), std::os::unix::fs::PermissionsExt::from_mode(0o755)),
            "plugin mode",
        );
    }
    let nft = ok(which("nft"), "nft");
    let key = ok(WireguardKey::generate(), "key");
    let network = Arc::new(ok(HostNetwork::new(&run, &cni, &nft, key, None), "network"));
    if ["stay", "waits", "leaves"].contains(&phase.as_str()) {
        tokio::spawn(network.clone().guard_firewall());
    }
    if phase == "waits" {
        tokio::time::sleep(WAITS).await;
    }
    let config = NetworkConfig {
        overlay_cidr: net("10.90.0.0/16"),
        overlay_address: Ipv4Addr::new(10, 90, 0, 7),
        instance_cidr: net("10.96.0.0/12"),
        instance_subnet: net("10.96.7.0/24"),
        listen_port: 51820,
        peers: vec![],
    };
    let rules = InstanceRules {
        postgres: vec![PostgresIngress {
            address: Ipv4Addr::new(10, 96, 7, 12),
            allow_from: vec![net("10.90.0.3/32")],
        }],
        sandboxes: vec![SandboxRules {
            address: Ipv4Addr::new(10, 96, 7, 30),
            network: Arc::new(Network {
                internet: true,
                closed: vec![],
                ingress_from: vec![],
                connections: 512,
                connections_per_s: 100,
            }),
        }],
        ..Default::default()
    };
    ok(network.apply(&config).await, "apply");
    match phase.as_str() {
        "restart" => tokio::time::sleep(Duration::from_secs(2)).await,
        "waits" => tokio::time::sleep(Duration::from_secs(1)).await,
        _ => {}
    }
    ok(network.set_rules(&rules).await, "set_rules");
    match phase.as_str() {
        "stay" => tokio::time::sleep(Duration::from_secs(60)).await,
        "leaves" => {
            ok(network.teardown().await, "teardown");
            // Long enough for whoever looks after the firewall.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        _ => {}
    }
}

fn which(name: &str) -> Result<std::path::PathBuf, String> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| std::path::Path::new(d).join(name))
        .find(|p| p.exists())
        .ok_or_else(|| format!("{name} not found"))
}
