//! Containers of apps on a real kernel: the whole agent against the fake control plane, with
//! containerd, gVisor and the CNI plugins as the installer pins them, and nftables.
//!
//! - a database's volume outlives its container: a new version finds the data, and an agent that
//!   restarts finds the container;
//! - an image that runs as a user of its own writes into a new volume;
//! - the user, the groups, the host name, the directory, the memory file systems, the memory and
//!   the signal that a compose file gives are what the container has;
//! - files that come with the spec are the container's user's to read and nobody's to change;
//! - a health command runs as the container does, and one that does not end, or prints without
//!   end, costs the node nothing;
//! - a service that may come to an end is started again until it has, and then by no agent;
//! - the services of a stack talk to each other by name, and no other stack does;
//! - the disks of an app that writes all the time are saved as they were at one moment, by a program
//!   that has them and little else of the node, and come back on others.
//!
//! Needs root, cgroup v2, a containerd at `$OXA_TEST_CONTAINERD_SOCKET` whose PATH has runsc and
//! its shim (`$OXA_TEST_SHIM_DIR`, with runc), the plugins in `$OXA_TEST_CNI_DIR`, nft, and the
//! agent as a program without libraries, `$OXA_TEST_PROGRAM`; ignored by default. CI runs it as
//! root (`.github/workflows/ci.yml`, "gVisor on a real kernel"). The tests share the node's bridge
//! and firewall: one after the other.

#[path = "common/bucket.rs"]
mod bucket;
mod common;
#[path = "common/look.rs"]
mod look;

use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::AgentError;
use oxarium_node::agent::daemon::{Exit, run_with};
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::network::NetworkDriver;
use oxarium_node::network::host::HostNetwork;
use oxarium_node::runtime::RuntimeDriver;
use oxarium_node::runtime::containerd::{Containerd, ContainerdConfig};
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const MARIADB: &str =
    "docker.io/library/mariadb:11@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8";
const KUMA: &str =
    "docker.io/louislam/uptime-kuma:2@sha256:d4cc60d8f4f2b103425ae4206ddbb2f2cc8f01b3280c7b9f9b4f1a5dc9eb279e";
const N8N: &str = "docker.io/n8nio/n8n:latest@sha256:159f0a34add1ebc16dfc788997f2c2d7efafc505527ce735564245520df7d7b4";
const BUSYBOX: &str =
    "docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";
const MIB: u64 = 1 << 20;

fn ok<T, E: std::fmt::Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn setting(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| default.into(), Into::into)
}

/// The id of the `n`th thing of a kind.
fn id(kind: &str, n: u8) -> String {
    format!("0193{kind}-0000-7000-8000-0000000000{n:02x}")
}

/// An app's container; `n` tells it and its service from the others of a test.
fn app(n: u8, generation: u64, image: &str, extra: &Value) -> Value {
    let mut spec = json!({
        "image": image,
        "sandbox": "gvisor",
        "env": {},
        "resources": { "cpu_millis": 2000, "memory_bytes": 1024 * MIB },
        "ports": [],
        "health": null,
        "restart": "always",
        "stop_grace_s": 30,
        "service": { "id": id("5555", n), "environment_id": id("eeee", 1), "kind": "worker" },
        "isolation": { "group": id("eeee", 1), "ingress_from": [], "egress_routers": [] }
    });
    if let (Some(spec), Some(extra)) = (spec.as_object_mut(), extra.as_object()) {
        spec.extend(extra.clone());
    }
    json!({ "id": id("aaaa", n), "workload_id": id("5555", n), "generation": generation, "kind": "container",
            "desired_state": "running", "spec": spec })
}

fn tcp(port: u16) -> Value {
    json!([{ "name": "main", "container_port": port, "protocol": "tcp" }])
}

fn volume(n: u8, path: &str) -> Value {
    json!({ "id": id("cccc", n), "path": path })
}

struct Agent {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<Exit, AgentError>>,
}

struct Node {
    cp: Handle,
    id: String,
    config: Config,
    runtime: Arc<Containerd>,
    network: Arc<HostNetwork>,
    agent: Agent,
    _dir: tempfile::TempDir,
}

fn start_agent(config: &Config) -> (Arc<Containerd>, Arc<HostNetwork>, Agent) {
    let runtime = ok(
        Containerd::new(ContainerdConfig {
            socket: config.containerd_socket.clone(),
            namespace: config.containerd_namespace.clone(),
            snapshotter: config.snapshotter.clone(),
            log_dir: config.log_dir.clone(),
            run_dir: config.run_dir.clone(),
            shim_search_path: config.shim_search_path.clone(),
            cgroup_root: "/sys/fs/cgroup".into(),
            insecure_registries: Vec::new(),
            registry_hosts_dir: None,
            direct_runc: None,
            program: setting("OXA_TEST_PROGRAM", "/usr/local/bin/oxarium-node"),
        }),
        "containerd",
    );
    let state = ok(StateDir::open(&config.state_dir), "state");
    let key = ok(state.read_limited(&state.wireguard_key_path(), 4096), "WireGuard key");
    let key = ok(WireguardKey::from_base64(String::from_utf8_lossy(&key).trim()), "WireGuard key");
    let public = key.public_bytes();
    let network = ok(HostNetwork::new(&config.run_dir, &config.cni_bin_dir, &config.nft_binary, key, None), "network");
    let (runtime, network) = (Arc::new(runtime), Arc::new(network));
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(run_with(config.clone(), state, runtime.clone(), network.clone(), public, async {
        let _ = stopped.await;
    }));
    (runtime, network, Agent { stop, task })
}

impl Node {
    async fn start() -> Self {
        common::init_logs();
        let dir = ok(tempfile::tempdir(), "tempdir");
        let at = |name: &str| dir.path().join(name);
        let config = Config {
            state_dir: at("state"),
            run_dir: at("run"),
            log_dir: at("log"),
            storage_dir: at("volumes"),
            build_dir: at("builds"),
            disk_path: dir.path().to_path_buf(),
            containerd_socket: setting("OXA_TEST_CONTAINERD_SOCKET", "/run/containerd/containerd.sock"),
            containerd_namespace: "oxarium-containers-test".into(),
            shim_search_path: vec![setting("OXA_TEST_SHIM_DIR", "/usr/local/bin")],
            cni_bin_dir: setting("OXA_TEST_CNI_DIR", "/opt/cni/bin"),
            advertise_address: Some(Ipv4Addr::LOCALHOST.into()),
            wake_port: 0,
            ..Config::default()
        };
        for sub in [&config.log_dir, &config.run_dir] {
            ok(std::fs::create_dir_all(sub), "directory");
        }
        let options = Options { state_path: Some(at("cp.json")), report_interval_seconds: 1, ..Default::default() };
        let cp = ok(oxarium_fakecp::start(options).await, "fake control plane");
        let args = JoinArgs {
            server: format!("https://127.0.0.1:{}", cp.agent_addr.port()),
            token: cp.create_token("compute", 900),
            ca_pin: cp.ca_pin.clone(),
        };
        let id = ok(join(&config, args).await, "join").node_id;
        let (runtime, network, agent) = start_agent(&config);
        assert!(runtime.sandbox_available(oxarium_node::validate::Sandbox::Gvisor), "no runsc shim");
        Self { cp, id, config, runtime, network, agent, _dir: dir }
    }

    /// The agent ends and another one takes over what it left.
    async fn restart(&mut self) {
        let reports = self.cp.node(&self.id).map_or(0, |n| n.reports);
        let (runtime, network, agent) = {
            let (stop, _) = oneshot::channel();
            let ended =
                std::mem::replace(&mut self.agent, Agent { stop, task: tokio::spawn(async { Ok(Exit::Shutdown) }) });
            let _ = ended.stop.send(());
            let exit = ok(ok(ended.task.await, "the agent's task"), "the agent");
            assert_eq!(exit, Exit::Shutdown);
            start_agent(&self.config)
        };
        (self.runtime, self.network, self.agent) = (runtime, network, agent);
        self.until("a report of the new agent", 30, || self.cp.node(&self.id).filter(|n| n.reports > reports + 1))
            .await;
    }

    fn set(&self, instances: Vec<Value>) {
        self.cp.set_instances(&self.id, instances);
    }

    fn reported(&self, list: &str, id: &str) -> Option<Value> {
        let report = self.cp.node(&self.id)?.last_report?;
        report[list].as_array()?.iter().find(|entry| entry["id"] == id).cloned()
    }

    /// Polls `check` until it has an answer. Without one it says what the agent knew last.
    async fn until<T>(&self, what: &str, seconds: u64, check: impl Fn() -> Option<T>) -> T {
        let began = Instant::now();
        loop {
            if let Some(found) = check() {
                println!("{what}: after {} ms", began.elapsed().as_millis());
                return found;
            }
            if began.elapsed() > Duration::from_secs(seconds) {
                let report = self.cp.node(&self.id).and_then(|n| n.last_report).unwrap_or_default();
                for entry in std::fs::read_dir(&self.config.log_dir).into_iter().flatten().flatten() {
                    println!("== {}\n{}", entry.file_name().to_string_lossy(), last_lines(&entry.path(), 40));
                }
                let log = common::captured_logs();
                let tail: Vec<&str> = log.lines().rev().take(60).collect();
                println!("== agent\n{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
                panic!("{what}: not within {seconds} s; reported: {report:#}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Waits until instance `n` runs in this generation.
    async fn running(&self, n: u8, generation: u64, seconds: u64) -> Value {
        let id = id("aaaa", n);
        self.until(&format!("instance {n} runs in generation {generation}"), seconds, || {
            self.reported("instances", &id).filter(|i| i["generation"] == generation && i["state"] == "running")
        })
        .await
    }

    async fn pid(&self, n: u8) -> Option<u32> {
        let id = id("aaaa", n);
        let list = ok(self.runtime.list().await, "list");
        list.into_iter().find(|w| w.key.instance_id == id && w.is_running())?.task.map(|t| t.pid)
    }

    /// Runs an operation and returns what was reported of its end.
    async fn ended(&self, n: u8, kind: &str, params: Value) -> Value {
        let id = id("dddd", n);
        self.cp.set_operations(&self.id, vec![json!({ "id": id, "kind": kind, "params": params })]);
        self.until(kind, 60, || self.reported("operations", &id).filter(|o| o["state"] != "running")).await
    }

    /// Runs an operation and returns the message it failed with, if it did.
    async fn operate(&self, n: u8, kind: &str, params: Value) -> Option<String> {
        let done = self.ended(n, kind, params).await;
        (done["state"] != "succeeded").then(|| done["message"].as_str().unwrap_or_default().to_owned())
    }

    fn data(&self, volume: u8) -> PathBuf {
        self.config.storage_dir.join(id("cccc", volume)).join("data")
    }

    async fn end(self) {
        self.set(vec![]);
        self.until("everything is gone", 90, || {
            let gone = std::fs::read_dir(self.config.run_dir.join("instances")).map_or(0, Iterator::count) == 0;
            (gone && self.reported("instances", &id("aaaa", 1)).is_none()).then_some(())
        })
        .await;
        let _ = self.agent.stop.send(());
        let _ = self.agent.task.await;
        ok(self.network.teardown().await, "teardown");
        let left = ok(self.runtime.list().await, "list");
        assert!(left.is_empty(), "{left:?}");
    }
}

fn last_lines(path: &Path, count: usize) -> String {
    let text = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(count)..].join("\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_database_finds_its_data_after_a_new_version_and_an_agent_restart() {
    let mut node = Node::start().await;
    let database = |generation, name: &str| {
        app(
            1,
            generation,
            MARIADB,
            &json!({
                "env": { "MARIADB_ROOT_PASSWORD": "for-this-test-only", "MARIADB_DATABASE": name },
                "ports": tcp(3306),
                "volumes": [volume(1, "/var/lib/mysql")]
            }),
        )
    };
    node.set(vec![database(1, "first")]);
    node.running(1, 1, 300).await;
    let data = node.data(1);
    assert!(data.join("first").is_dir(), "the database of its first start");
    let owner = ok(std::fs::metadata(&data), "volume");
    assert_ne!(owner.uid(), 0, "the image's directory is the database user's, and the volume is as well");
    let above = ok(std::fs::metadata(node.config.storage_dir.join(id("cccc", 1))), "volume");
    assert_eq!((above.uid(), above.mode() & 0o777), (0, 0o700), "closed to everybody but root");

    let pid = node.pid(1).await;
    node.restart().await;
    node.running(1, 1, 30).await;
    assert_eq!((node.pid(1).await, pid.is_some()), (pid, true), "the container went on");

    // It would make the other database only in an empty volume.
    node.set(vec![database(2, "second")]);
    node.running(1, 2, 120).await;
    assert!(data.join("first").is_dir() && !data.join("second").exists(), "the data of the version before");

    let id = json!({ "volume_id": id("cccc", 1) });
    assert_eq!(node.operate(1, "volume.delete", id.clone()).await.as_deref(), Some("volume_attached"));
    node.set(vec![]);
    let instance = node.config.run_dir.join("instances");
    node.until("the database is gone", 60, || {
        (std::fs::read_dir(&instance).map_or(0, Iterator::count) == 0).then_some(())
    })
    .await;
    assert_eq!(node.operate(2, "volume.delete", id).await, None);
    assert!(!data.exists());
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn an_image_with_a_user_of_its_own_writes_into_a_new_volume() {
    let node = Node::start().await;
    let n8n = json!({ "ports": tcp(5678), "volumes": [volume(1, "/home/node/.n8n")] });
    let kuma = json!({ "ports": tcp(3001), "volumes": [volume(2, "/app/data")] });
    node.set(vec![app(1, 1, N8N, &n8n), app(2, 1, KUMA, &kuma)]);
    node.running(1, 1, 600).await;
    node.running(2, 1, 600).await;
    // Its settings, which it could not keep in a directory of root's.
    let settings = ok(std::fs::metadata(node.data(1).join("config")), "n8n's settings");
    assert_eq!(settings.uid(), 1000);
    assert_eq!(ok(std::fs::metadata(node.data(1)), "volume").uid(), 1000);
    assert!(node.data(2).join("upload").is_dir());
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_container_has_what_its_compose_file_says() {
    let node = Node::start().await;
    let script = "trap 'echo asked >> /out/said; exit 0' INT\n\
                  { hostname; cat /etc/hostname; id -u; id -G; pwd\n\
                  for dir in /dev/shm /run/own; do df -k $dir | tail -1 | awk '{ print $2 }'; done\n\
                  stat -c %a /run/own; } > /out/said 2>&1\n\
                  grep MemTotal /proc/meminfo > /out/memory\n\
                  touch /out/ready\n\
                  while :; do sleep 60 & wait; done";
    let fields = json!({
        "command": ["sh", "-c", script],
        "hostname": "own.name",
        "user": "www-data",
        "group_add": ["4242", "root"],
        "working_dir": "/srv/app",
        "stop_signal": "SIGINT",
        "resources": { "cpu_millis": 250, "cpu_max_millis": 0,
                       "memory_bytes": 64 * MIB, "memory_max_bytes": 768 * MIB },
        "shm_bytes": 256 * MIB,
        "tmpfs": [{ "path": "/run/own", "bytes": 8 * MIB }],
        "volumes": [volume(1, "/out")]
    });
    node.set(vec![app(1, 1, BUSYBOX, &fields)]);
    node.running(1, 1, 120).await;
    let out = node.data(1);
    node.until("the script's answers", 30, || out.join("ready").exists().then_some(())).await;
    let said = || std::fs::read_to_string(out.join("said")).unwrap_or_default();
    let expected = "own.name\nown.name\n33\n33 0 4242\n/srv/app\n262144\n8192\n1777\n";
    assert_eq!(said(), expected);
    let list = ok(node.runtime.list().await, "list");
    let cgroup = list.first().and_then(|w| node.runtime.cgroup_dir(&w.container_id)).unwrap_or_default();
    let limit = std::fs::read_to_string(cgroup.join("memory.max")).unwrap_or_default();
    assert_eq!(limit.trim(), (768 * MIB).to_string(), "it may take more than it counts");
    println!("it sees {}", std::fs::read_to_string(out.join("memory")).unwrap_or_default());
    // Its shell alone is asked, and by its own signal: `sleep` would not end from it by itself.
    let began = Instant::now();
    node.set(vec![]);
    node.until("it was asked to end", 20, || said().ends_with("asked\n").then_some(())).await;
    println!("ended after {} ms", began.elapsed().as_millis());
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn files_of_the_spec_are_in_the_container_and_nowhere_else() {
    let node = Node::start().await;
    let script = "#!/bin/sh\n\
                  { cat /etc/app/secret; stat -c '%a %u' /etc/app/secret\n\
                  cat /out/inside; echo changed > /out/inside || echo refused; } > /out/said 2>/dev/null\n\
                  touch /out/ready\n\
                  while :; do sleep 60 & wait; done\n";
    let file = |path: &str, content: &str, mode: &str| json!({ "path": path, "content": data_encoding::BASE64.encode(content.as_bytes()), "mode": mode });
    let fields = json!({
        // One of them is the program itself, another one lies in a volume.
        "command": ["/entry.sh"],
        "user": "www-data",
        "files": [
            file("/entry.sh", script, "0555"),
            file("/etc/app/secret", "for its user\n", "0400"),
            file("/out/inside", "in a volume\n", "0644")
        ],
        "volumes": [volume(1, "/out")]
    });
    node.set(vec![app(1, 1, BUSYBOX, &fields)]);
    node.running(1, 1, 120).await;
    let out = node.data(1);
    node.until("the script's answers", 30, || out.join("ready").exists().then_some(())).await;
    let read = |name: &str| std::fs::read_to_string(out.join(name)).unwrap_or_default();
    assert_eq!(read("said"), "for its user\n400 33\nin a volume\nrefused\n");
    assert_eq!(read("inside"), "", "the volume has the place, not what is mounted there");
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_health_command_tells_when_an_app_is_ready() {
    let mut node = Node::start().await;
    let checked = |n: u8, command: Value, extra: Value| {
        let mut health = json!({ "command": command, "interval_s": 1, "timeout_s": 2, "start_timeout_s": 8 });
        if let (Some(health), Some(extra)) = (health.as_object_mut(), extra.as_object()) {
            health.extend(extra.clone());
        }
        let fields = json!({
            "command": ["sh", "-c", "sleep 4; touch /tmp/up; echo up; exec sleep 3600"],
            "env": { "OWN": "its word" },
            "user": "www-data",
            "working_dir": "/srv",
            "stop_grace_s": 1,
            "volumes": [volume(n, "/out")],
            "health": health
        });
        app(n, 1, BUSYBOX, &fields)
    };
    // Ready after a while, and asked as the container's own user, in its directory. It prints something, as `curl`
    // does, which fails when nothing takes it.
    let own = json!([
        "sh",
        "-c",
        "echo up && echo up >&2 && { id -u; pwd; echo $OWN; } > /tmp/as; cat /tmp/as > /out/as; test -e /tmp/up"
    ]);
    // The agent ends while this one is asked. The next agent asks anew, and gets an answer.
    let first = json!(["sh", "-c", "echo asked >> /out/asked; test -e /out/go || exec sleep 3600"]);
    let long = json!({ "timeout_s": 3600, "start_timeout_s": 600 });
    let began = Instant::now();
    node.set(vec![
        checked(1, own, json!({ "start_timeout_s": 60 })),
        checked(2, json!(["sleep", "3600"]), json!({})),
        checked(3, json!(["yes", "a line without end"]), json!({})),
        checked(4, json!(["/no/such/program"]), json!({})),
        checked(5, first, long),
    ]);
    let ready = node.running(1, 1, 120).await;
    assert!(began.elapsed() > Duration::from_secs(4) && ready["healthy"] == true, "{ready}");
    let read = |n: u8, name: &str| std::fs::read_to_string(node.data(n).join(name)).unwrap_or_default();
    assert_eq!(read(1, "as"), "33\n/srv\nits word\n");
    for (n, why) in [(2, "did not end within 2 s"), (3, "did not end within 2 s"), (4, "its command cannot start: ")] {
        let id = id("aaaa", n);
        let said = |m: &str| m.starts_with("start_timeout: ") && m.contains(why);
        let message = node.until(why, 60, || {
            let message = node.reported("instances", &id)?["message"].as_str()?.to_owned();
            said(&message).then_some(message)
        });
        println!("{}", message.await);
    }
    // What it printed went nowhere.
    let logs = std::fs::read_dir(&node.config.log_dir).into_iter().flatten().flatten();
    let bytes: u64 = logs.filter_map(|entry| entry.metadata().ok()).map(|m| m.len()).sum();
    assert!(bytes < 64 * 1024, "{bytes} bytes of logs");

    node.until("the long one was asked", 30, || (read(5, "asked") == "asked\n").then_some(())).await;
    ok(std::fs::write(node.data(5).join("go"), ""), "go");
    let pids = (node.pid(1).await, node.pid(5).await);
    node.restart().await;
    for n in [1, 5] {
        let id = id("aaaa", n);
        let well = || node.reported("instances", &id).filter(|i| i["healthy"] == true && i["state"] == "running");
        node.until("well for the next agent", 60, well).await;
    }
    let asked = std::fs::read_to_string(node.data(5).join("asked")).unwrap_or_default();
    assert_eq!(asked, "asked\nasked\n");
    assert!(pids.0.is_some() && pids.1.is_some());
    assert_eq!((node.pid(1).await, node.pid(5).await), pids);
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_service_that_may_end_is_started_again_until_it_has() {
    let mut node = Node::start().await;
    // The first try fails.
    let work = "echo try >> /data/tries; [ $(wc -l < /data/tries) -ge 2 ]";
    let extra = json!({ "command": ["/bin/sh", "-c", work], "restart": "on_failure", "volumes": [volume(1, "/data")] });
    node.set(vec![app(1, 1, BUSYBOX, &extra)]);
    let ended = |node: &Node| node.reported("instances", &id("aaaa", 1)).filter(|i| i["state"] == "stopped");
    let i = node.until("it has ended", 120, || ended(&node)).await;
    assert_eq!((&i["app"]["exit_code"], &i["restarts"], &i["message"]), (&json!(0), &json!(1), &Value::Null), "{i}");

    node.restart().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(ended(&node).is_some() && node.pid(1).await.is_none());
    assert_eq!(ok(std::fs::read_to_string(node.data(1).join("tries")), "its tries"), "try\ntry\n");
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn services_of_a_stack_talk_by_name_and_another_stack_gets_nothing() {
    let node = Node::start().await;
    let stack = |n: u8, name: &str| json!({ "id": id("eeee", n), "names": [name] });
    let server = |n: u8, text: &str| {
        let content = data_encoding::BASE64.encode(text.as_bytes());
        let fields = json!({
            "command": ["httpd", "-f", "-p", "9000", "-h", "/www"],
            "files": [{ "path": "/www/index.html", "content": content }],
            "ports": tcp(9000),
            "stop_grace_s": 1,
            "stack": stack(1, "db")
        });
        app(n, 1, BUSYBOX, &fields)
    };
    let client = |n: u8, generation: u64, stack: Value, hosts: Value| {
        let script = "while :; do\n\
                      wget -q -T 2 -O /out/new http://db:9000/ || echo nothing > /out/new\n\
                      mv /out/new /out/said; sleep 1; done\n";
        let fields = json!({
            "command": ["/bin/sh", "-c", script],
            "volumes": [volume(n, "/out")],
            "stop_grace_s": 1,
            "stack": stack,
            "hosts": hosts
        });
        app(n, generation, BUSYBOX, &fields)
    };
    let said = |n: u8| std::fs::read_to_string(node.data(n).join("said")).unwrap_or_default();
    let says = |n: u8, text: &str| (said(n) == text).then_some(());

    let (first, web) = (server(1, "one"), client(2, 1, stack(1, "web"), json!({})));
    node.set(vec![first.clone(), web.clone()]);
    let address = node.running(1, 1, 120).await["address"].clone();
    node.until("an answer by name", 60, || says(2, "one")).await;

    // Another stack of the same group, which was told the address.
    let other = |generation, stack| client(3, generation, stack, json!({ "db": address }));
    node.set(vec![first.clone(), web.clone(), other(1, stack(2, "web"))]);
    node.until("another stack tried", 60, || (!said(3).is_empty()).then_some(())).await;
    assert_eq!(said(3), "nothing\n");
    let pids = (node.pid(2).await, node.pid(3).await);
    // In the stack the same container gets it.
    node.set(vec![first.clone(), web.clone(), other(2, stack(1, "late"))]);
    node.until("an answer once it is in the stack", 60, || says(3, "one")).await;

    // The name goes over to a new version of the service, and the others run on.
    let next = server(4, "four");
    node.set(vec![first, web.clone(), other(2, stack(1, "late")), next.clone()]);
    node.running(4, 1, 60).await;
    node.set(vec![web, other(2, stack(1, "late")), next]);
    node.until("an answer of the new version", 60, || says(2, "four")).await;
    assert!(pids.0.is_some() && pids.1.is_some());
    assert_eq!((node.pid(2).await, node.pid(3).await), pids);
    node.end().await;
}

/// A few entries that a program without all of root's rights could not bring back.
fn things_of_others(dir: &Path) {
    let file = dir.join("file");
    ok(std::fs::create_dir(dir), "a directory");
    ok(std::fs::write(&file, "of somebody"), "a file");
    let note = rustix::fs::setxattr(&file, "user.note", b"kept", rustix::fs::XattrFlags::empty());
    ok(note, "an attribute");
    ok(std::fs::hard_link(&file, dir.join("same file")), "a name");
    ok(symlink("/nowhere", dir.join("link")), "a link");
    ok(nix::unistd::mkfifo(&dir.join("pipe"), nix::sys::stat::Mode::S_IRUSR), "a pipe");
    ok(std::os::unix::fs::lchown(dir.join("link"), Some(33), Some(33)), "an owner");
    ok(chown(&file, Some(1000), Some(1001)), "an owner");
    ok(std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o6750)), "a mode");
    ok(chown(dir, Some(999), Some(999)), "an owner");
    ok(std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o2700)), "a mode");
}

/// What the program of an operation has of the node.
async fn is_shut_in(node: &Node, operation: u8) {
    let cgroup = Path::new("/sys/fs/cgroup/oxarium").join(format!("disks-{}", id("dddd", operation)));
    let read = |path: PathBuf| String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned();
    let of = |file: &str| read(cgroup.join(file)).trim().to_owned();
    let program = || {
        let of = Path::new("/proc").join(of("cgroup.procs").lines().next()?);
        read(of.join("cmdline")).starts_with("/oxarium-node\0disks").then_some(of)
    };
    let program = node.until("its program", 30, program).await;
    let (status, mounts) = (read(program.join("status")), read(program.join("mountinfo")));
    for (name, value) in
        [("CapEff", "000000000000001f"), ("CapBnd", "000000000000001f"), ("Seccomp", "2"), ("NoNewPrivs", "1")]
    {
        let found = status.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':')).map(str::trim);
        assert_eq!(found, Some(value), "{name} of\n{status}");
    }
    assert_eq!((read(program.join("oom_score_adj")).trim(), of("pids.max").as_str()), ("1000", "64"));
    let memory: u64 = of("memory.max").parse().unwrap_or_default();
    assert!(memory >= 128 * MIB, "{memory}");
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let (at, options) = (fields[4], fields[5]);
        let writable = options.split(',').any(|option| option == "rw");
        let is_its =
            ["/disks/0", "/disks/1", "/work", "/agent", "/oxarium-node", "/etc/resolv.conf", "/etc/hosts", "/dev", "/"];
        assert!(is_its.contains(&at) || at.starts_with("/proc"), "{line}");
        assert!(!writable || at == "/work" || at.starts_with("/proc") || at == "/dev", "{line}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn the_disks_of_an_app_that_writes_are_saved_as_of_one_moment() {
    let node = Node::start().await;
    let shop = Arc::new(bucket::Shop::default());
    let at = shop.open();
    let set = id("5e75", 1);
    // It counts on one disk and then on the other: the first is at most one ahead, at any moment. What
    // it writes when it ends nobody has seen before.
    let count = "n=0; trap 'echo $n >/a/last; exit 0' TERM\n\
                 while :; do n=$((n+1)); for disk in /a /b; do echo $n >$disk/new; mv $disk/new $disk/n; done; done";
    let fields = json!({ "command": ["sh", "-c", count], "volumes": [volume(1, "/a"), volume(2, "/b")] });
    node.set(vec![app(1, 1, BUSYBOX, &fields)]);
    node.running(1, 1, 120).await;
    let number = |volume: u8, name: &str| {
        let text = std::fs::read_to_string(node.data(volume).join(name)).unwrap_or_default();
        text.trim().parse::<u64>().unwrap_or_default()
    };
    node.until("it counts", 30, || (number(2, "n") > 0).then_some(())).await;
    things_of_others(&node.data(1).join("things"));
    ok(std::fs::write(node.data(2).join("film"), bucket::noise(1, 100 * MIB as usize)), "a file");
    let pid = node.pid(1).await;

    let disks = |a: u8, b: u8| json!([{ "name": "a", "volume_id": id("cccc", a) }, { "name": "b", "volume_id": id("cccc", b) }]);
    let ask = |more: Value| {
        let mut params = bucket::params(at, &set);
        for (name, value) in more.as_object().into_iter().flatten() {
            params[name] = value.clone();
        }
        params
    };
    let backup = |n: u8, stop_app: bool| {
        ask(json!({ "backup_id": id("bbbb", n), "why": "night", "disks": disks(1, 2), "stop_app": stop_app,
                    "keep": { "days": 40_000, "weeks": 4 } }))
    };
    for n in 1..=5 {
        let before = number(2, "n");
        let looked = async {
            if n == 1 {
                is_shut_in(&node, n).await;
            }
        };
        let (saved, ()) = tokio::join!(node.ended(n, "disks.backup", backup(n, n == 5)), looked);
        let saved = &saved["result"];
        println!("{} ms still, {} new bytes", saved["stood_still_ms"], saved["new_bytes"]);
        assert_eq!(saved["whole"], json!(true), "{saved}");
        let (a, b) = (10 + n, 20 + n);
        let failed = node.operate(30 + n, "disks.restore", ask(json!({ "newest": true, "disks": disks(a, b) }))).await;
        assert_eq!(failed, None);
        let (first, then) = (number(a, "n"), number(b, "n"));
        println!("{before} before it, {first} and {then} in it, {} now", number(1, "n"));
        assert!(before <= then && (then..=then + 1).contains(&first));
        let [was, is] = [1, a].map(|volume| look::tree(&node.data(volume).join("things")));
        assert!(was.len() == 5 && was == is, "{} of them: {}", was.len(), look::differences(&was, &is).join("\n"));
        if n < 5 {
            assert!(first <= number(1, "n"));
            assert_eq!(node.pid(1).await, pid, "it was not ended");
        } else {
            // It may have counted once more, and ended before it wrote that to its disk.
            let last = number(a, "last");
            assert!((first..=first + 1).contains(&last), "at its end it wrote {last}, and the disk had {first}");
        }
    }
    let known = number(1, "n");
    node.until("it goes on", 60, || (number(1, "n") != known).then_some(())).await;
    let checked = node.ended(40, "disks.check", ask(json!({ "newest": true }))).await;
    assert_eq!(checked["result"]["damaged"], json!([]), "{checked}");
    node.end().await;
}
