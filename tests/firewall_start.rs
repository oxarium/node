//! A restarted agent never opens the firewall, on a real kernel: while a client tries a
//! database port it may not reach, in a loop, the agent starts again (the node's network first,
//! the instances' rules a moment later, as a pass does) and no attempt gets through.
//!
//! The node and two instances are network namespaces wired as the agent wires them (bridge
//! `oxarium-br0`); the agent's own network driver runs in the node's namespace (this test binary,
//! started again there). Needs root, `ip`, `nft`, `python3` and WireGuard, so it is ignored by
//! default; CI runs it as root (`.github/workflows/ci.yml`, "Firewall on a real kernel").

use std::fmt::Display;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::Duration;

use oxarium_node::identity::WireguardKey;
use oxarium_node::network::host::HostNetwork;
use oxarium_node::network::{InstanceRules, NetworkDriver, PostgresIngress};
use oxarium_node::validate::{Ipv4Net, NetworkConfig};

const NODE: &str = "oxafs-node";
const CLIENT: &str = "oxafs-client";
const DATABASE: &str = "oxafs-db";
/// Set in the copy of this binary that plays the agent: `first` or `restart`.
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

struct Lab {
    listener: Option<std::process::Child>,
}

impl Lab {
    fn remove() {
        for ns in [NODE, CLIENT, DATABASE] {
            let _ = Command::new("ip").args(["netns", "del", ns]).stderr(Stdio::null()).status();
        }
    }

    fn build() -> Self {
        Self::remove();
        let mut lab = Self { listener: None };
        for ns in [NODE, CLIENT, DATABASE] {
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
        for (ns, port, address) in [(CLIENT, "oxafs-c0", "10.96.7.21/24"), (DATABASE, "oxafs-d0", "10.96.7.12/24")] {
            run(&["ip", "-n", NODE, "link", "add", port, "type", "veth", "peer", "name", "eth0", "netns", ns]);
            ip(NODE, &format!("link set {port} master oxarium-br0 up"));
            ip(ns, &format!("addr add {address} dev eth0"));
            ip(ns, "link set eth0 up");
            ip(ns, "route add default via 10.96.7.1");
        }
        let listener = ok(
            Command::new("ip")
                .args(["netns", "exec", DATABASE, "python3", "-I", "-c", LISTENER])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn(),
            "listener",
        );
        lab.listener = Some(listener);
        lab
    }

    /// Tries `10.96.7.12:5432` from the client every few milliseconds for `seconds`:
    /// `(attempts, connected)`.
    fn try_database(seconds: f64) -> std::process::Child {
        ok(
            Command::new("ip")
                .args(["netns", "exec", CLIENT, "python3", "-I", "-c", PROBE, &seconds.to_string()])
                .stdout(Stdio::piped())
                .spawn(),
            "probe",
        )
    }

    fn result(probe: std::process::Child) -> (u64, u64) {
        let out = ok(probe.wait_with_output(), "probe");
        let text = String::from_utf8_lossy(&out.stdout);
        let mut numbers = text.split_whitespace().map(|n| n.parse::<u64>().unwrap_or(0));
        (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
    }

    /// Plays the agent's start in the node's namespace.
    fn agent(phase: &str) {
        let exe = ok(std::env::current_exe(), "current_exe");
        let exe = exe.to_string_lossy().into_owned();
        let out = ok(
            Command::new("ip")
                .args(["netns", "exec", NODE, &exe, "--ignored", "--exact", "agent_start_in_the_lab", "--nocapture"])
                .env(CHILD, phase)
                .output(),
            "agent",
        );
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
        if let Some(mut c) = self.listener.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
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

/// The agent's side, run by [`Lab::agent`] in the node's namespace: the network driver of a
/// fresh process, the node's network first, the instances' rules after a pause (a pass lists the
/// containers between the two).
#[tokio::test]
#[ignore = "run by a_restarted_agent_never_opens_the_firewall"]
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
    let network = ok(HostNetwork::new(dir.path(), &cni, &nft, key, None), "network");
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
        ..Default::default()
    };
    ok(network.apply(&config).await, "apply");
    if phase == "restart" {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    ok(network.set_rules(&rules).await, "set_rules");
}

fn which(name: &str) -> Result<std::path::PathBuf, String> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
        .iter()
        .map(|d| std::path::Path::new(d).join(name))
        .find(|p| p.exists())
        .ok_or_else(|| format!("{name} not found"))
}
