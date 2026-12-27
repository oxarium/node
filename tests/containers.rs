//! Containers of apps on a real kernel: the whole agent against the fake control plane, with
//! containerd, gVisor and the CNI plugins as the installer pins them, and nftables.
//!
//! - a database's volume outlives its container: a new version finds the data, and an agent that
//!   restarts finds the container;
//! - an image that runs as a user of its own writes into a new volume;
//! - the user, the groups, the host name, the directory, the memory file systems, the memory and
//!   the signal that a compose file gives are what the container has;
//! - an app that writes faster than the disk waits for it at its memory limit, however long that
//!   takes, and one that takes more and more memory, fast or slowly, ends soon and says why;
//! - files that come with the spec are the container's user's to read and nobody's to change;
//! - a health command runs as the container does, and one that does not end, or prints without
//!   end, costs the node nothing;
//! - an app that is asked now and then stays awake however short its answers are, and sleeps when
//!   only its health is asked for;
//! - a service that may come to an end is started again until it has, and then by no agent;
//! - an image comes although its registry was away for a moment;
//! - the services of a stack talk to each other by name, and no other stack does;
//! - the disks of an app that writes all the time are saved as they were at one moment, by a program
//!   that has them and little else of the node, and come back on others;
//! - a command that a person asks for runs as the container's own program does, under runc and gVisor,
//!   once at most whenever the agent is killed, and what is secret in it stays in memory;
//! - one with a client in front of it has a terminal that follows the client's window, passes on all
//!   that the two write, however slow they are, and ends with its client, with the agent and with its
//!   container.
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

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Client, Mortal};
use data_encoding::BASE64;
use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::AgentError;
use oxarium_node::agent::daemon::{Exit, run_with};
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::cgroup::memory_look;
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::network::NetworkDriver;
use oxarium_node::network::host::HostNetwork;
use oxarium_node::runtime::containerd::{Containerd, ContainerdConfig, Tmp};
use oxarium_node::runtime::{Puller, RuntimeDriver, RuntimeError};
use oxarium_node::state::StateDir;
use oxarium_node::validate::ImageRef;
use serde_json::{Value, json};
use sha2::Digest as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const MARIADB: &str =
    "docker.io/library/mariadb:11@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8";
const KUMA: &str =
    "docker.io/louislam/uptime-kuma:2@sha256:d4cc60d8f4f2b103425ae4206ddbb2f2cc8f01b3280c7b9f9b4f1a5dc9eb279e";
const N8N: &str = "docker.io/n8nio/n8n:latest@sha256:159f0a34add1ebc16dfc788997f2c2d7efafc505527ce735564245520df7d7b4";
const BUSYBOX: &str =
    "docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";
/// One program and nothing beside it.
const WHOAMI: &str =
    "docker.io/traefik/whoami:v1.11@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab";
/// Only the test of a registry that is away has it.
const HELLO: &str =
    "docker.io/library/hello-world:linux@sha256:5e22040d441e5fb3aed38368acbe8486b575d7018df38dbdfbc7311fbb2ef3a9";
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
    _log: Log,
}

/// Prints what the agent said last when a test breaks off.
struct Log;

impl Drop for Log {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = common::captured_logs();
            let tail: Vec<&str> = log.lines().rev().take(120).collect();
            println!("== agent\n{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
        }
    }
}

fn containerd(config: &Config) -> Containerd {
    ok(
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
            tmp: Some(Tmp::below(&config.state_dir)),
        }),
        "containerd",
    )
}

fn start_agent(config: &Config) -> (Arc<Containerd>, Arc<HostNetwork>, Agent) {
    let runtime = containerd(config);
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
        // Of a test that broke off. This one would take them for its own.
        let runtime = containerd(&config);
        for left in ok(runtime.list().await, "list") {
            println!("{} was left", left.container_id);
            ok(runtime.remove(&left.container_id, Duration::from_secs(5)).await, "remove");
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
        Self { cp, id, config, runtime, network, agent, _dir: dir, _log: Log }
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
    let limits = || {
        ["memory.high", "memory.max"].map(|name| {
            let text = std::fs::read_to_string(cgroup.join(name)).unwrap_or_default();
            text.trim().parse::<u64>().unwrap_or_default() / MIB
        })
    };
    // It may keep more than it counts, and files have their room above that once the kernel has told.
    node.until("its limits", 10, || (limits() == [768, 832]).then_some(())).await;
    println!("it sees {}", std::fs::read_to_string(out.join("memory")).unwrap_or_default());
    // Its shell alone is asked, and by its own signal: `sleep` would not end from it by itself.
    let began = Instant::now();
    node.set(vec![]);
    node.until("it was asked to end", 20, || said().ends_with("asked\n").then_some(())).await;
    println!("ended after {} ms", began.elapsed().as_millis());
    node.end().await;
}

/// Each app here may use 128 MiB and writes more than that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn an_app_has_its_tmp_on_the_disk_and_keeps_what_it_brings_itself() {
    let node = Node::start().await;
    let script = "{ stat -c '%a %u' /tmp; id -u; df -k /tmp | tail -1 | awk '{ print $2 }'; ls -A /tmp\n\
                  dd if=/dev/zero of=/tmp/large bs=1M count=300 2>/dev/null\n\
                  stat -c %s /tmp/large; } > /out/said 2>&1\n\
                  touch /out/ready\n\
                  while :; do sleep 60 & wait; done";
    let an_app = |n: u8, more: Value| {
        let mut fields = json!({
            "command": ["sh", "-c", script],
            "user": "www-data",
            "resources": { "cpu_millis": 1000, "memory_bytes": 128 * MIB },
            "volumes": [volume(10 + n, "/out")]
        });
        if let (Some(fields), Some(more)) = (fields.as_object_mut(), more.as_object()) {
            fields.extend(more.clone());
        }
        app(n, 1, BUSYBOX, &fields)
    };
    let init = json!({ "path": "/tmp/init.sh", "content": BASE64.encode(b"true"), "mode": "0555" });
    node.set(vec![
        an_app(1, json!({})),
        an_app(2, json!({ "tmpfs": [{ "path": "/tmp", "bytes": 8 * MIB }] })),
        an_app(3, json!({ "volumes": [volume(13, "/out"), volume(3, "/tmp")] })),
        an_app(4, json!({ "files": [init] })),
    ]);
    let mut said = Vec::new();
    for n in 1..=4 {
        node.running(n, 1, 120).await;
        let out = node.data(10 + n);
        node.until(&format!("the answers of app {n}"), 120, || out.join("ready").exists().then_some(())).await;
        said.push(std::fs::read_to_string(out.join("said")).unwrap_or_default());
    }
    println!("tmp: {said:#?}");
    let Tmp { dir, bytes } = Tmp::below(&node.config.state_dir);
    let size = bytes.div_ceil(4096) * 4;
    assert_eq!(said[0], format!("1777 0\n33\n{size}\n{}\n", 300 * MIB), "on the disk");
    assert_eq!(said[1], format!("1777 0\n33\n8192\n{}\n", 8 * MIB), "its own, in memory");
    assert!(said[2].ends_with(&format!("\n{}\n", 300 * MIB)), "its volume");
    assert_eq!(ok(std::fs::metadata(node.data(3).join("large")), "the file in the volume").len(), 300 * MIB);
    assert!(said[3].ends_with(&format!("\ninit.sh\n{}\n", 300 * MIB)), "a part of its root");
    let folders = || std::fs::read_dir(&dir).into_iter().flatten().flatten();
    let files: Vec<_> = folders().filter_map(|folder| std::fs::read_dir(folder.path()).ok()).flatten().collect();
    assert_eq!(files.len(), 1, "of the first one alone: {files:?}");
    node.set(vec![]);
    node.until("the folders went with the apps", 60, || (folders().count() == 0).then_some(())).await;
    node.end().await;
}

/// Lets a cgroup write this many bytes a second to the disk that `path` lies on.
fn slow_disk(cgroup: &Path, path: &Path, bytes: u64) {
    let dev = ok(std::fs::metadata(path), "its file system").dev();
    let (major, minor) = ((dev >> 8) & 0xfff, (dev & 0xff) | ((dev >> 12) & 0xf_ff00));
    // A partition has no limits of its own, its disk has.
    let block = ok(std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")), "its disk");
    let disk = if block.join("partition").exists() { block.join("..") } else { block };
    let number = ok(std::fs::read_to_string(disk.join("dev")), "the disk's number");
    ok(std::fs::write(cgroup.join("io.max"), format!("{} wbps={bytes}", number.trim())), "io.max");
}

/// Until a file is on the disk it is memory of the app that writes it. The disk here takes 20 MiB a second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn an_app_at_its_memory_limit_waits_for_the_disk_and_ends_when_it_takes_more() {
    let node = Node::start().await;
    let of = |n: u8, sandbox: &str, command: Value| {
        let fields = json!({
            "command": command,
            "sandbox": sandbox,
            "resources": { "cpu_millis": 1000, "cpu_max_millis": 0, "memory_bytes": 128 * MIB },
            "volumes": [volume(n, "/data")]
        });
        app(n, 1, BUSYBOX, &fields)
    };
    let writes = "until [ -e /data/go ]; do sleep 1; done\n\
                  dd if=/dev/zero of=/data/large bs=1M count=500 2>/dev/null && touch /data/ready\n\
                  while :; do sleep 60 & wait; done";
    let writes = |n, sandbox| of(n, sandbox, json!(["sh", "-c", writes]));
    let ways = [(1, "gvisor"), (2, "runc")];
    node.set(ways.map(|(n, sandbox)| writes(n, sandbox)).to_vec());
    let mut cgroups = Vec::new();
    for (n, _) in ways {
        node.running(n, 1, 120).await;
        let list = ok(node.runtime.list().await, "list");
        let own = list.iter().find(|w| w.key.instance_id == id("aaaa", n));
        let cgroup = own.and_then(|w| node.runtime.cgroup_dir(&w.container_id)).unwrap_or_default();
        slow_disk(&cgroup, &node.data(n), 20 * MIB);
        cgroups.push(cgroup);
    }
    let began = Instant::now();
    for (n, _) in ways {
        ok(std::fs::write(node.data(n).join("go"), ""), "go");
    }
    for ((n, sandbox), cgroup) in ways.into_iter().zip(&cgroups) {
        let ready = node.data(n).join("ready");
        node.until(&format!("app {n} has written"), 180, || ready.exists().then_some(())).await;
        let stalled = memory_look(cgroup).and_then(|m| m.memory_us).unwrap_or_default() / 1000;
        println!("{sandbox}: 500 MiB in {} ms, waiting for {stalled} ms of them", began.elapsed().as_millis());
        assert!(began.elapsed() > Duration::from_secs(12), "its disk is not slow");
        let report = node.running(n, 1, 10).await;
        assert_eq!(
            (&report["restarts"], &report["app"]["last_exit"]),
            (&json!(0), &Value::Null),
            "{sandbox}: {report}"
        );
        let told = report["app"]["memory_bytes"].as_u64();
        assert!(told.is_some_and(|bytes| bytes <= 128 * MIB), "nobody sees more than its limit: {report}");
    }

    let takes = "touch /data/began; exec awk 'BEGIN { s = \"0123456789abcdef\"; while (1) s = s s }'";
    node.set([(3, "gvisor"), (4, "runc")].map(|(n, sandbox)| of(n, sandbox, json!(["sh", "-c", takes]))).to_vec());
    for n in 3..=4 {
        let began = node.data(n).join("began");
        node.until(&format!("app {n} takes memory"), 120, || began.exists().then_some(())).await;
        node.until(&format!("app {n} was out of memory"), 30, || {
            node.reported("instances", &id("aaaa", n)).filter(|i| i["app"]["last_exit"] == "oom")
        })
        .await;
    }
    node.end().await;
}

/// The usual looks of the agent are 15 seconds apart. The kernel tells as soon as an app has taken all of its limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn an_app_that_takes_more_little_by_little_ends_at_its_limit_too() {
    const LIMIT: u64 = 64 * MIB;
    let node = Node::start().await;
    // Four mebibytes a second.
    let takes = "while :; do head -c 1048576 /dev/zero >> /takes/all; sleep 0.25; done";
    for (n, sandbox) in [(1, "gvisor"), (2, "runc")] {
        let fields = json!({
            "command": ["sh", "-c", takes],
            "sandbox": sandbox,
            "resources": { "cpu_millis": 1000, "cpu_max_millis": 0, "memory_bytes": LIMIT },
            "tmpfs": [{ "path": "/takes", "bytes": 512 * MIB }]
        });
        node.set(vec![app(n, 1, BUSYBOX, &fields)]);
        node.running(n, 1, 120).await;
        let list = ok(node.runtime.list().await, "list");
        let own = list.iter().find(|w| w.key.instance_id == id("aaaa", n));
        let cgroup = own.and_then(|w| node.runtime.cgroup_dir(&w.container_id)).unwrap_or_default();
        let most = Cell::new(0u64);
        node.until(&format!("app {n} was out of memory"), 90, || {
            most.set(most.get().max(memory_look(&cgroup).map_or(0, |look| look.own)));
            node.reported("instances", &id("aaaa", n)).filter(|i| i["app"]["last_exit"] == "oom")
        })
        .await;
        println!("{sandbox}: it kept {} KiB more than its limit", most.get().saturating_sub(LIMIT) >> 10);
        assert!(most.get() > LIMIT - 8 * MIB, "{sandbox}: the test proves nothing");
        assert!(most.get() < LIMIT + 12 * MIB, "{sandbox}: three seconds of it");
    }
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
    let file = |path: &str, content: &str, mode: &str| json!({ "path": path, "content": BASE64.encode(content.as_bytes()), "mode": mode });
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

/// Every connection that root opens to a registry is refused, until this is dropped.
struct Away;

impl Away {
    fn new() -> Self {
        let table = "add table inet oxarium_test_away";
        let chain = "add chain inet oxarium_test_away out { type filter hook output priority 0; }";
        let rule = "add rule inet oxarium_test_away out meta skuid 0 tcp dport 443 reject with tcp reset";
        for line in [table, chain, rule] {
            assert!(ok(Command::new("nft").arg(line).status(), "nft").success(), "{line}");
        }
        Self
    }
}

impl Drop for Away {
    fn drop(&mut self) {
        let _ = Command::new("nft").arg("delete table inet oxarium_test_away").status();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn an_image_comes_although_its_registry_was_away() {
    let node = Node::start().await;
    let image: ImageRef = ok(HELLO.parse(), "image");
    let away = Away::new();
    // What containerd says of it is told from a registry's answer.
    let once = node.runtime.pull(&image, None).await;
    assert!(matches!(once, Err(RuntimeError::Transfer(_))), "{once:?}");
    let back = async {
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(away);
    };
    let puller = Arc::new(Puller::new(node.runtime.clone()));
    let (came, ()) = tokio::join!(puller.ensure(&image, None), back);
    ok(came, "the image after its registry is back");
    assert!(ok(node.runtime.image_ready(&image).await, "image"));
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn services_of_a_stack_talk_by_name_and_another_stack_gets_nothing() {
    let node = Node::start().await;
    let stack = |n: u8, name: &str| json!({ "id": id("eeee", n), "names": [name] });
    let server = |n: u8, text: &str| {
        let content = BASE64.encode(text.as_bytes());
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

/// The id of the `n`th command of a test.
fn asked(n: u16) -> String {
    format!("0193dddd-0000-7000-8000-00000000{n:04x}")
}

impl Node {
    /// The agent is killed, and the next one takes over at once. Only the first of all is asked to end.
    async fn kill(&mut self, own: &mut Option<Mortal>) {
        let (stop, _) = oneshot::channel();
        let nobody = Agent { stop, task: tokio::spawn(async { Ok(Exit::Shutdown) }) };
        let before = std::mem::replace(&mut self.agent, nobody);
        match own.take() {
            Some(own) => drop(own),
            None => {
                let _ = before.stop.send(());
                let _ = before.task.await;
            }
        }
        let next = Mortal::start();
        let entered = next.handle.enter();
        (self.runtime, self.network, self.agent) = start_agent(&self.config);
        drop(entered);
        *own = Some(next);
    }

    fn ask(&self, commands: Vec<Value>) {
        self.cp.set_operations(&self.id, commands);
    }

    /// The first end of a command that was told: its exit code or the word for it, and what it wrote.
    async fn answer(&self, command: u16) -> (Value, String, String) {
        let id = asked(command);
        let told = || self.cp.node(&self.id)?.operation_results.get(&id).cloned();
        let end = self.until(&format!("the end of command {command}"), 60, told).await;
        let text = |name: &str| {
            let bytes = BASE64.decode(end["result"][name].as_str().unwrap_or_default().as_bytes());
            String::from_utf8_lossy(&ok(bytes, "base64")).into_owned()
        };
        let how = if end["state"] == "succeeded" { &end["result"]["exit_code"] } else { &end["message"] };
        (how.clone(), text("stdout"), text("stderr"))
    }

    /// Whether it was told that a part of what the command wrote is missing.
    fn cut(&self, command: u16) -> bool {
        let told = self.cp.node(&self.id).and_then(|node| node.operation_results.get(&asked(command)).cloned());
        told.is_some_and(|told| told["result"]["truncated"] == true)
    }

    fn out(&self, n: u8, name: &str) -> String {
        std::fs::read_to_string(self.data(n).join(name)).unwrap_or_default()
    }

    /// How often this line stands in a file of instance `n`.
    fn times(&self, n: u8, name: &str, line: &str) -> usize {
        self.out(n, name).lines().filter(|found| *found == line).count()
    }

    /// No file that the agent, the shims or containerd may have written has one of these in it.
    fn nowhere(&self, secrets: &[&str]) {
        let of_containerd = |name: &str| self.config.containerd_socket.with_file_name(name);
        let mut paths =
            vec![PathBuf::from("/run"), "/tmp".into(), of_containerd("state"), of_containerd("containerd.log")];
        paths.extend([self.config.log_dir.clone(), self.config.state_dir.clone(), self.config.run_dir.clone()]);
        let mut looked = 0;
        while let Some(path) = paths.pop() {
            let Ok(file) = std::fs::symlink_metadata(&path) else { continue };
            if file.is_dir() {
                paths.extend(std::fs::read_dir(&path).into_iter().flatten().flatten().map(|entry| entry.path()));
            // The fake control plane keeps what it asks for.
            } else if file.is_file() && file.len() < 64 * MIB && path.file_stem().is_none_or(|name| name != "cp") {
                let bytes = std::fs::read(&path).unwrap_or_default();
                let content = String::from_utf8_lossy(&bytes);
                looked += 1;
                for secret in secrets {
                    assert!(!content.contains(secret), "{secret} is in {}", path.display());
                }
            }
        }
        println!("looked into {looked} files");
        let log = common::captured_logs();
        assert!(!secrets.iter().any(|secret| log.contains(secret)), "the agent's log");
    }
}

/// The same app under runc and under gVisor: it waits, and has a volume at `/out`.
const SANDBOXES: [(u8, &str); 2] = [(1, "runc"), (2, "gvisor")];

fn waits(n: u8, generation: u64, sandbox: &str) -> Value {
    let fields = json!({
        "command": ["sh", "-c", "trap 'exit 0' TERM; while :; do sleep 60 & wait; done"],
        "sandbox": sandbox,
        "env": { "OWN": format!("generation {generation}") },
        "user": "www-data",
        "working_dir": "/srv",
        "resources": { "cpu_millis": 2000, "memory_bytes": 256 * MIB },
        "stop_grace_s": 1,
        "volumes": [volume(n, "/out")]
    });
    app(n, generation, BUSYBOX, &fields)
}

async fn both_wait() -> Node {
    let node = Node::start().await;
    node.set(SANDBOXES.map(|(n, sandbox)| waits(n, 1, sandbox)).to_vec());
    for (n, _) in SANDBOXES {
        node.running(n, 1, 120).await;
    }
    node
}

/// A command in the container of instance `n`, as the control plane lists it at first.
fn command(nth: u16, n: u8, words: &[&str], more: &Value) -> Value {
    let mut params = json!({ "instance_id": id("aaaa", n), "command": words, "env": {}, "stdin": null,
                             "terminal": null, "timeout_s": 60, "stream": false });
    if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
        params.extend(more.clone());
    }
    let deadline = ok((OffsetDateTime::now_utc() + Duration::from_secs(30)).format(&Rfc3339), "a time");
    json!({ "id": asked(nth), "kind": "instance.exec", "params": params, "deadline": deadline })
}

fn shell(nth: u16, n: u8, script: &str, more: &Value) -> Value {
    command(nth, n, &["sh", "-c", script], more)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn a_command_runs_as_the_containers_own_program_does() {
    const VALUE: &str = "leaktest-of-a-variable";
    const INPUT: &str = "leaktest-of-an-input";
    let node = both_wait().await;
    let secret = json!({ "env": { "WORD": VALUE }, "stdin": BASE64.encode(INPUT.as_bytes()) });
    let plain = json!({});
    for (n, sandbox) in SANDBOXES {
        println!("== {sandbox}");
        let at = |k: u16| 100 * u16::from(n) + k;
        let pid = node.pid(n).await;
        // It says what is secret only when it was looked for.
        let script = "id -u; pwd; echo $OWN; read=$(cat); touch /out/read; until [ -e /out/go ]; do sleep 0.1; done\n\
                      echo $read; echo $WORD >&2; exit 3";
        let input = json!({ "command": null, "stdin": BASE64.encode(b"echo a shell; exit 4") });
        node.ask(vec![
            shell(at(1), n, script, &secret),
            command(at(2), n, &["no-such-program", "a word"], &secret),
            command(at(3), n, &["/etc/passwd"], &secret),
            command(at(4), n, &[], &input),
            shell(at(5), n, "sleep 300 & echo done", &plain),
            shell(at(6), n, "trap '' TERM; echo begun; while :; do sleep 1; done", &json!({ "timeout_s": 2 })),
            command(at(7), n, &["yes", "a line without end"], &json!({ "timeout_s": 2 })),
            shell(at(8), n, "echo begun; kill -9 $$", &plain),
        ]);
        let said = |how: Value, stdout: &str| (how, stdout.to_owned(), String::new());
        assert_eq!(node.answer(at(2)).await, said(json!("not_found"), ""));
        assert_eq!(node.answer(at(3)).await, said(json!("not_found"), ""));
        assert_eq!(node.answer(at(4)).await, said(json!(4), "a shell\n"));
        assert_eq!(node.answer(at(5)).await, said(json!(0), "done\n"));
        assert_eq!(node.answer(at(8)).await, said(json!(137), "begun\n"));
        assert_eq!(node.answer(at(6)).await, said(json!("timed_out"), "begun\n"));
        let (how, stdout, _) = node.answer(at(7)).await;
        assert_eq!((how, stdout.len()), (json!("timed_out"), 64 * 1024));
        let read = node.data(n).join("read");
        node.until("the first one has read", 10, || read.exists().then_some(())).await;
        node.nowhere(&[VALUE, INPUT]);
        ok(std::fs::write(node.data(n).join("go"), ""), "go");
        let stdout = format!("33\n/srv\ngeneration 1\n{INPUT}\n");
        assert_eq!(node.answer(at(1)).await, (json!(3), stdout, format!("{VALUE}\n")));

        // Each says why it did not start itself, however many there are at once.
        let one = |k: u16| match k % 2 {
            0 => command(at(k), n, &[&format!("no-such-program-{k}")], &plain),
            _ => command(at(k), n, &[], &input),
        };
        node.ask((10..18).map(one).collect());
        for k in 10..18 {
            let expected = if k % 2 == 0 { said(json!("not_found"), "") } else { said(json!(4), "a shell\n") };
            assert_eq!(node.answer(at(k)).await, expected, "command {k}");
        }

        // A child that writes without end after its command has ended.
        node.ask(vec![shell(at(9), n, "yes a line of a child & sleep 1; echo ended >&2", &plain)]);
        let (how, stdout, stderr) = node.answer(at(9)).await;
        assert_eq!((how, stdout.len(), stderr.as_str()), (json!(0), 64 * 1024, "ended\n"));

        let mut took = Vec::new();
        for k in 20..30 {
            let began = Instant::now();
            node.ask(vec![command(at(k), n, &["true"], &plain)]);
            let id = asked(at(k));
            while !node.cp.node(&node.id).is_some_and(|node| node.operation_results.contains_key(&id)) {
                assert!(began.elapsed() < Duration::from_secs(10), "no answer");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            took.push(began.elapsed().as_millis());
        }
        took.sort_unstable();
        println!("{sandbox}: from asking for `true` to its answer: {took:?} ms");
        assert_eq!((node.pid(n).await, pid.is_some()), (pid, true), "the app went on");
    }
    let folders = node.config.run_dir.join("commands");
    let left = || std::fs::read_dir(&folders).map_or(0, Iterator::count);
    node.until("nothing is left of what they wrote", 30, || (left() == 0).then_some(())).await;
    node.nowhere(&[VALUE, INPUT]);
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn a_command_runs_once_whenever_the_agent_is_killed() {
    const VALUE: &str = "leaktest-of-a-crash";
    let mut node = both_wait().await;
    let secret = json!({ "env": { "WORD": VALUE }, "stdin": BASE64.encode(VALUE.as_bytes()) });
    let mut own = None;
    node.kill(&mut own).await;
    for (n, _) in SANDBOXES {
        node.running(n, 1, 30).await;
    }
    let mut ends = BTreeMap::new();
    let mut told = Vec::new();
    for k in 0..40u16 {
        let ((n, sandbox), after) = (SANDBOXES[usize::from(k % 2)], u64::from(k / 2) * 20);
        let script = format!("[ $(cat) = $WORD ] && echo {k}. >> /out/ran; sleep 0.2; echo done");
        node.ask(vec![shell(k, n, &script, &secret)]);
        tokio::time::sleep(Duration::from_millis(after)).await;
        node.kill(&mut own).await;
        let (how, stdout, _) = node.answer(k).await;
        println!("{sandbox}, killed after {after} ms: {how}, {stdout:?}");
        // The agent that was killed may have read it, and then it says that something is missing.
        assert!(how != json!(0) || stdout == "done\n" || node.cut(k), "command {k}");
        *ends.entry(how.to_string()).or_insert(0) += 1;
        told.push((k, n, how));
    }
    println!("{ends:?}");
    // Looked at when all is over: what was said not to have run did not run later either.
    for (k, n, how) in told {
        let ran = node.times(n, "ran", &format!("{k}."));
        match how.as_str() {
            None => assert_eq!((&how, ran), (&json!(0), 1), "command {k}"),
            Some("not_started") => assert_eq!(ran, 0, "command {k} ran, and nobody says so"),
            Some("unknown_end") => assert!(ran <= 1, "command {k} ran {ran} times"),
            Some(word) => panic!("command {k}: {word}"),
        }
    }
    node.nowhere(&[VALUE]);
    // The last of them hands over to one that ends as asked.
    node.restart().await;
    drop(own);
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn a_command_ends_with_its_container_and_not_with_containerd() {
    let node = both_wait().await;
    let plain = json!({});
    let long = |k: u16, n: u8, end: &str| shell(k, n, &format!("echo begun >> /out/{k}; echo begun; {end}"), &plain);
    let begun = async |k: u16, n: u8| {
        let wrote = || (node.out(n, &k.to_string()) == "begun\n").then_some(());
        node.until("it runs", 30, wrote).await;
    };
    let ended = || (json!("container_ended"), "begun\n".to_owned(), String::new());

    // containerd ends and comes again, as when an update brings another one.
    node.ask(vec![long(1, 1, "sleep 6; echo done"), long(2, 2, "sleep 6; echo done")]);
    let mut pids = Vec::new();
    for (n, _) in SANDBOXES {
        begun(n.into(), n).await;
        pids.push(node.pid(n).await);
    }
    restart_containerd(&node.config.containerd_socket).await;
    for ((n, sandbox), before) in SANDBOXES.into_iter().zip(pids) {
        assert_eq!(node.answer(n.into()).await, (json!(0), "begun\ndone\n".to_owned(), String::new()), "{sandbox}");
        let pid = node.pid(n).await;
        assert!(pid.is_some() && pid == before, "{sandbox}: the app went on");
    }

    // Their containers are replaced, while others come.
    node.ask(vec![long(3, 1, "exec sleep 300"), long(4, 2, "exec sleep 300")]);
    begun(3, 1).await;
    begun(4, 2).await;
    node.set(SANDBOXES.map(|(n, sandbox)| waits(n, 2, sandbox)).to_vec());
    for k in 10..40u16 {
        let (n, sandbox) = SANDBOXES[usize::from(k % 2)];
        node.ask(vec![shell(k, n, &format!("echo {k}. >> /out/then; echo $OWN"), &plain)]);
        let (how, stdout, _) = node.answer(k).await;
        let ran = node.times(n, "then", &format!("{k}."));
        println!("{sandbox}, being replaced: {how}, ran {ran} times, {stdout:?}");
        match how.as_str() {
            None => assert_eq!((&how, ran), (&json!(0), 1)),
            Some("not_started" | "not_running") => assert_eq!(ran, 0),
            Some("container_ended" | "unknown_end") => assert!(ran <= 1),
            Some(word) => panic!("{word}"),
        }
    }
    for (n, sandbox) in SANDBOXES {
        assert_eq!(node.answer(2 + u16::from(n)).await, ended(), "{sandbox}");
        node.running(n, 2, 60).await;
    }

    // It takes all the memory that its app may have, and the app with it.
    let greedy = "exec dd if=/dev/zero of=/dev/null bs=512M count=1";
    node.ask(vec![long(5, 1, greedy), long(6, 2, greedy)]);
    for (n, sandbox) in SANDBOXES {
        let (how, stdout, _) = node.answer(4 + u16::from(n)).await;
        assert_eq!((how, stdout), (ended().0, ended().1), "{sandbox}");
        node.running(n, 2, 60).await;
    }
    node.end().await;
}

/// Ends the containerd of this socket and starts it again as it was started.
async fn restart_containerd(socket: &Path) {
    let program = socket.with_file_name("bin").join("containerd");
    let is_it = |of: &PathBuf| std::fs::read_link(of.join("exe")).is_ok_and(|exe| exe == program);
    let found = std::fs::read_dir("/proc").into_iter().flatten().flatten().map(|entry| entry.path()).find(is_it);
    let Some(of) = found else { panic!("no {}", program.display()) };
    let words = |name: &str| {
        let text = String::from_utf8_lossy(&ok(std::fs::read(of.join(name)), name)).into_owned();
        text.split('\0').filter(|word| !word.is_empty()).map(str::to_owned).collect::<Vec<_>>()
    };
    let (args, env) = (words("cmdline"), words("environ"));
    let began = Instant::now();
    let pid = of.file_name().unwrap_or_default();
    ok(Command::new("kill").arg(pid).status(), "kill");
    while of.exists() {
        assert!(began.elapsed() < Duration::from_secs(20), "containerd does not end");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let log = || std::fs::OpenOptions::new().append(true).open(socket.with_file_name("containerd.log"));
    let mut next = Command::new(&program);
    next.args(&args[1..]).env_clear().envs(env.iter().filter_map(|entry| entry.split_once('=')));
    // It stays when this program ends, as the one before it did.
    next.stdin(Stdio::null()).stdout(ok(log(), "log")).stderr(ok(log(), "log")).process_group(0);
    let mut next = ok(next.spawn(), "containerd");
    std::thread::spawn(move || next.wait());
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(began.elapsed() < Duration::from_secs(20), "containerd does not come again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("containerd was away for {} ms", began.elapsed().as_millis());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn a_command_does_not_begin_while_its_app_stands_still_for_a_backup() {
    let node = both_wait().await;
    let shop = Arc::new(bucket::Shop::default());
    let (at, plain) = (shop.open(), json!({}));
    let mut asked = 0;
    for (n, sandbox) in SANDBOXES {
        ok(std::fs::write(node.data(n).join("film"), bucket::noise(n.into(), 100 * MIB as usize)), "a file");
        for nth in 1..=3 {
            let mut params = bucket::params(at, &id("5e75", n));
            params["backup_id"] = json!(id("bbbb", 10 * n + nth));
            params["why"] = json!("night");
            params["disks"] = json!([{ "name": "out", "volume_id": id("cccc", n) }]);
            params["stop_app"] = json!(false);
            params["keep"] = json!({ "days": 40_000, "weeks": 4 });
            let backup = id("dada", 10 * n + nth);
            let listed = json!({ "id": backup, "kind": "disks.backup", "params": params });
            let saved = || node.cp.node(&node.id)?.operation_results.get(&backup).cloned();
            let before = asked;
            let saved = loop {
                let these = asked..asked + 4;
                asked += 4;
                let commands = these.clone().map(|k| shell(k, n, "echo ran", &plain));
                node.ask(commands.chain([listed.clone()]).collect());
                for k in these {
                    assert_eq!(node.answer(k).await, (json!(0), "ran\n".to_owned(), String::new()), "{sandbox}");
                }
                if let Some(saved) = saved() {
                    break saved;
                }
            };
            assert_eq!(saved["result"]["whole"], json!(true), "{saved}");
            let still = &saved["result"]["stood_still_ms"];
            println!("{sandbox}: {} commands during a backup that stood still for {still} ms", asked - before);
        }
    }
    assert!(!common::captured_logs().contains("StandsStill"), "one was asked for in that moment");
    node.end().await;
}

/// One with a client in front of it.
fn streamed(nth: u16, n: u8, words: Value, more: &Value) -> Value {
    let mut params = json!({ "command": words, "timeout_s": null, "stream": true });
    if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
        params.extend(more.clone());
    }
    command(nth, n, &[], &params)
}

fn terminal(cols: u16, rows: u16) -> Value {
    json!({ "terminal": { "cols": cols, "rows": rows } })
}

fn script(text: &str) -> Value {
    json!(["sh", "-c", text])
}

impl Node {
    /// Asks for a command, and is its client.
    async fn client(&self, command: Value) -> Client {
        let stream = self.cp.expect_stream(command["id"].as_str().unwrap_or_default(), 0);
        self.ask(vec![command]);
        Client::joined(stream).await
    }

    /// What the report says of the end of a command: with a stream that has no output.
    async fn code(&self, command: u16) -> Value {
        let (how, stdout, stderr) = self.answer(command).await;
        assert_eq!((stdout.as_str(), stderr.as_str()), ("", ""));
        how
    }
}

fn ended_with(code: u32) -> Option<Value> {
    Some(json!({ "exit_code": code, "problem": null }))
}

/// Ends with 5 when it is told that its client has left.
const LISTENS: &str = "trap 'exit 5' HUP; echo begun; while :; do sleep 0.1; done";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn a_shell_in_a_terminal_follows_its_window() {
    let node = both_wait().await;
    for (n, sandbox) in SANDBOXES {
        println!("== {sandbox}");
        let at = |k: u16| 200 + 100 * u16::from(n) + k;
        let mut client = node.client(streamed(at(1), n, Value::Null, &terminal(120, 40))).await;
        let sized = |rows: u16, cols: u16, word: &str| {
            format!("until [ \"$(stty size)\" = '{rows} {cols}' ]; do sleep 0.1; done; echo {word}\n")
        };
        // What is typed comes back on the screen, so no line has the word in it that it prints.
        client.types(&sized(40, 120, "as''ked")).await;
        client.sees("asked").await;
        client.types("[ -t 0 ] && [ -t 1 ] && [ -t 2 ] && echo $TERM, $(id -u), $(pwd)\n").await;
        client.sees("xterm-256color, 33, /srv").await;
        client.says(json!({ "resize": { "cols": 91, "rows": 17 } })).await;
        client.types(&sized(17, 91, "resi''zed")).await;
        client.sees("resized").await;
        // Whoever sits in front there is told of it.
        let program = "sh -c 'trap \"echo to''ld; exit\" WINCH; echo wai''ts; while :; do sleep 0.1; done'\n";
        client.types(program).await;
        client.sees("waits").await;
        client.says(json!({ "resize": { "cols": 100, "rows": 30 } })).await;
        client.sees("told").await;
        // It says itself that it runs: a Ctrl-C before that is the shell's, which waits for it to end.
        client.types("sh -c 'echo slee''ps; exec sleep 300'\n").await;
        client.sees("sleeps").await;
        client.types("\u{3}").await;
        client.types("echo code=$?\n").await;
        client.sees("code=130").await;
        // Ctrl-D is for whoever reads at that moment: the shell, when it has asked for the next line.
        client.types("PS1='ne''xt '; (exit 7)\n").await;
        client.sees("next ").await;
        client.says(json!({ "eof": true })).await;
        assert_eq!((client.end().await, client.stderr.len()), (ended_with(7), 0));
        assert_eq!(node.code(at(1)).await, json!(7));

        // Its client is gone: the shell hangs up, and what runs in front of it too.
        let mut client = node.client(streamed(at(2), n, Value::Null, &terminal(80, 24))).await;
        client.types("trap 'echo hung up > /out/hup' HUP; echo rea''dy; read -r line\n").await;
        client.sees("ready").await;
        drop(client);
        let how = node.code(at(2)).await;
        println!("{sandbox}: a shell whose client has left ended with {how}");
        assert_eq!(node.out(n, "hup"), "hung up\n");

        // Without a terminal there is none.
        let words = script("[ -t 0 ] || [ -t 1 ] || echo no terminal; echo $TERM.");
        let mut client = node.client(streamed(at(3), n, words, &json!({}))).await;
        assert_eq!((client.end().await, client.stdout.as_slice()), (ended_with(0), &b"no terminal\n.\n"[..]));
    }
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn a_command_with_a_client_ends_with_it_and_with_the_agent_and_with_its_container() {
    let mut node = both_wait().await;
    let plain = json!({});
    for (n, sandbox) in SANDBOXES {
        println!("== {sandbox}");
        let at = |k: u16| 200 + 100 * u16::from(n) + k;
        for (k, text, code) in [
            (1, LISTENS, 5),
            (2, "trap '' HUP; echo begun; while :; do sleep 0.1; done", 137),
            (3, "echo begun; exec yes a line without end", 129),
        ] {
            let mut client = node.client(streamed(at(k), n, script(text), &plain)).await;
            client.sees("begun\n").await;
            let left = Instant::now();
            drop(client);
            assert_eq!(node.code(at(k)).await, json!(code), "{text}");
            println!("{sandbox}: {code} after {} ms", left.elapsed().as_millis());
        }
        for (k, words, word) in [(4, json!(["no-such-program"]), "not_found"), (5, json!(["/etc/passwd"]), "not_found")]
        {
            let mut client = node.client(streamed(at(k), n, words, &plain)).await;
            assert_eq!(client.end().await, Some(json!({ "exit_code": null, "problem": word })));
            assert_eq!(node.code(at(k)).await, json!(word));
        }
    }

    // The agent is killed.
    let mut own = None;
    node.kill(&mut own).await;
    for (n, _) in SANDBOXES {
        node.running(n, 1, 30).await;
    }
    let at = |n: u8, k: u16| 200 + 100 * u16::from(n) + k;
    let streams = SANDBOXES.map(|(n, _)| node.cp.expect_stream(&asked(at(n, 10)), 0));
    node.ask(SANDBOXES.map(|(n, _)| streamed(at(n, 10), n, script(LISTENS), &plain)).to_vec());
    let mut clients = Vec::new();
    for stream in streams {
        let mut client = Client::joined(stream).await;
        client.sees("begun\n").await;
        clients.push(client);
    }
    node.kill(&mut own).await;
    for ((n, sandbox), mut client) in SANDBOXES.into_iter().zip(clients) {
        assert_eq!(client.end().await, None, "{sandbox}: nobody has said how it ended");
        assert_eq!(node.code(at(n, 10)).await, json!(5), "{sandbox}");
    }
    node.restart().await;
    drop(own);

    // Their containers are replaced.
    let streams = SANDBOXES.map(|(n, _)| node.cp.expect_stream(&asked(at(n, 11)), 0));
    let sleeps = script("echo begun; exec sleep 300");
    node.ask(SANDBOXES.map(|(n, _)| streamed(at(n, 11), n, sleeps.clone(), &terminal(80, 24))).to_vec());
    let mut clients = Vec::new();
    for stream in streams {
        let mut client = Client::joined(stream).await;
        client.sees("begun").await;
        clients.push(client);
    }
    node.set(SANDBOXES.map(|(n, sandbox)| waits(n, 2, sandbox)).to_vec());
    for ((n, sandbox), mut client) in SANDBOXES.into_iter().zip(clients) {
        let ended = json!({ "exit_code": null, "problem": "container_ended" });
        assert_eq!(client.end().await, Some(ended), "{sandbox}");
        assert_eq!(node.code(at(n, 11)).await, json!("container_ended"), "{sandbox}");
        node.running(n, 2, 60).await;
    }
    node.end().await;
}

/// What this program has in memory now, the agent with it: MiB.
fn resident() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:"));
    let kib: f64 = line.and_then(|line| line.split_whitespace().next()?.parse().ok()).unwrap_or_default();
    kib / 1024.0
}

/// How much of a stream may wait in the kernel for the agent to read it, for each that is open, and how much
/// does of all: KiB.
fn unread(console: u16) -> (Vec<u64>, u64) {
    let to = format!("( dport = :{console} )");
    let shown = ok(Command::new("ss").args(["-tnmH", "state", "established", &to]).output(), "ss");
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    let all = |name: &str| -> Vec<u64> {
        let field = |of: &str| of.split([',', ')']).find_map(|f| f.strip_prefix(name)?.parse::<u64>().ok());
        shown.split("skmem:(").skip(1).filter_map(field).collect()
    };
    // The other connections to the console have what the kernel gives everybody.
    let mut may: Vec<u64> = all("rb").into_iter().map(|bytes| bytes >> 10).filter(|kib| *kib >= 1024).collect();
    may.sort_unstable();
    (may, all("r").iter().sum::<u64>() >> 10)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn all_that_the_two_write_arrives_however_slow_the_other_is() {
    const VALUE: &str = "leaktest-of-a-streams-variable";
    const TYPED: &str = "leaktest-typed-into-a-stream";
    let node = both_wait().await;
    let plain = json!({});
    let all = bucket::noise(7, 100 * MIB as usize);
    let part = &all[..20 * MIB as usize];
    let sum = data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(part));
    for (n, sandbox) in SANDBOXES {
        println!("== {sandbox}");
        let at = |k: u16| 200 + 100 * u16::from(n) + k;

        // Both ways at once.
        let began = Instant::now();
        let client = node.client(streamed(at(1), n, json!(["cat"]), &plain)).await;
        let (mut from, mut to) = client.apart();
        let sends = async {
            for piece in all.chunks(32 * 1024) {
                to.send(0, piece).await;
            }
            to.send(3, br#"{"eof":true}"#).await;
        };
        let ((), said) = tokio::join!(sends, from.end());
        assert_eq!(said, ended_with(0));
        println!("{sandbox}: 100 MiB through `cat` in {} ms", began.elapsed().as_millis());
        assert!(from.stdout == all, "{} bytes came back", from.stdout.len());
        drop((from, to));

        // One that begins to read late, and says itself what it got.
        let mut client = node.client(streamed(at(2), n, script("sleep 3; sha256sum"), &plain)).await;
        for piece in part.chunks(32 * 1024) {
            client.send(0, piece).await;
        }
        client.says(json!({ "eof": true })).await;
        assert_eq!(client.end().await, ended_with(0));
        assert_eq!(String::from_utf8_lossy(&client.stdout), format!("{sum}  -\n"));

        // A client that reads nothing: the command waits, and nothing piles up here.
        let mut client = node.client(streamed(at(3), n, script("echo begun; exec yes"), &plain)).await;
        client.sees("begun\n").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = resident();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let after = resident();
        println!("{sandbox}: {before:.1} MiB, and {after:.1} MiB after 5 s in which nobody read");
        assert!(after - before < 2.0);
        drop(client);
        assert_eq!(node.code(at(3)).await, json!(129));

        // Commands that do not read yet: their clients wait, and the kernel holds little of what they sent.
        let late = script("echo begun; until [ -e /tmp/now ]; do sleep 0.1; done; cat >/dev/null");
        let mut clients = tokio::task::JoinSet::new();
        for k in 40..45 {
            let mut client = node.client(streamed(at(k), n, late.clone(), &plain)).await;
            // One that is not listed any more would not start.
            client.sees("begun\n").await;
            clients.spawn(async move {
                let piece = [b'x'; 32 * 1024];
                for _ in 0..12 * MIB as usize / piece.len() {
                    client.send(0, &piece).await;
                }
                client.says(json!({ "eof": true })).await;
                client.end().await
            });
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (may, holds) = unread(node.cp.agent_addr.port());
        println!("{sandbox}: of 60 MiB for commands that read nothing {holds} KiB wait here, and {may:?} may");
        assert_eq!(may, [1024, 5120, 5120, 5120, 5120]);
        // What was on its way when a room was full is taken too, so it is a little more than that.
        assert!(holds <= may.iter().sum::<u64>() * 5 / 4);
        let mut now = node.client(streamed(at(45), n, json!(["touch", "/tmp/now"]), &plain)).await;
        assert_eq!(now.end().await, ended_with(0));
        while let Some(end) = clients.join_next().await {
            assert_eq!(ok(end, "a client"), ended_with(0));
        }

        // What is typed and what the variables say is in no file.
        let words = script("read -r line; echo $line; echo $WORD >&2; read -r line");
        let mut client = node.client(streamed(at(4), n, words, &json!({ "env": { "WORD": VALUE } }))).await;
        client.types(&format!("{TYPED}\n")).await;
        client.sees(TYPED).await;
        client.sees(VALUE).await;
        node.nowhere(&[VALUE, TYPED]);
        client.types("\n").await;
        assert_eq!(client.end().await, ended_with(0));

        let mut took = Vec::new();
        for k in 20..30 {
            let began = Instant::now();
            let mut client = node.client(streamed(at(k), n, json!(["echo", "begun"]), &plain)).await;
            client.sees("begun\n").await;
            took.push(began.elapsed().as_millis());
            assert_eq!(client.end().await, ended_with(0));
        }
        took.sort_unstable();
        println!("{sandbox}: from asking for a command to its first byte at the client: {took:?} ms");
    }
    node.nowhere(&[VALUE, TYPED]);
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn an_app_without_a_shell_that_sleeps_wakes_and_says_so() {
    let node = Node::start().await;
    let fields = |sandbox: &str| json!({ "sandbox": sandbox, "ports": tcp(80), "sleep_after_s": 10 });
    node.set(SANDBOXES.map(|(n, sandbox)| app(n, 1, WHOAMI, &fields(sandbox))).to_vec());
    for (n, _) in SANDBOXES {
        node.running(n, 1, 120).await;
    }
    for (n, sandbox) in SANDBOXES {
        println!("== {sandbox}");
        let at = |k: u16| 200 + 100 * u16::from(n) + k;
        let sleeps = || self::sleeps(&node, n);
        node.until("it sleeps", 60, sleeps).await;
        let began = Instant::now();
        let mut client = node.client(streamed(at(1), n, Value::Null, &terminal(80, 24))).await;
        assert_eq!(client.end().await, Some(json!({ "exit_code": null, "problem": "no_shell" })));
        println!("{sandbox}: awake, and without a shell, after {} ms", began.elapsed().as_millis());
        assert_eq!(node.code(at(1)).await, json!("no_shell"));
        // What it has can be run, and it does not sleep meanwhile: 12 s without a visitor.
        let mut client = node.client(streamed(at(2), n, json!(["/whoami", "-port", "8080"]), &json!({}))).await;
        client.sees("Starting up on port 8080").await;
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert!(sleeps().is_none(), "it went to sleep under a command");
        drop(client);
        assert_eq!(node.code(at(2)).await, json!(129));
        node.until("it sleeps again", 60, sleeps).await;
    }
    node.end().await;
}

/// Asks an app for its page over a connection that the app closes, and returns the first line of the answer.
async fn visit(address: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let answer = async {
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        stream.write_all(b"GET / HTTP/1.1\r\nHost: app\r\n\r\n").await?;
        let mut said = String::new();
        stream.read_to_string(&mut said).await?;
        Ok::<_, std::io::Error>(said.lines().next().unwrap_or_default().to_owned())
    };
    ok(ok(tokio::time::timeout(Duration::from_secs(5), answer).await, address), address)
}

/// Its connections are open for a moment each: a look every 15 s meets none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, runc, CNI plugins and nft: CI runs it as root"]
async fn an_app_that_closes_after_each_answer_sleeps_only_without_visitors() {
    let node = Node::start().await;
    let page = BASE64.encode(b"here");
    let fields = |sandbox: &str| {
        json!({
            "sandbox": sandbox,
            "command": ["httpd", "-f", "-p", "8080", "-h", "/www"],
            "files": [{ "path": "/www/index.html", "content": page }],
            "ports": tcp(8080),
            "health": { "http_path": "/", "port": 8080, "interval_s": 2, "timeout_s": 2 },
            "stop_grace_s": 1,
            "sleep_after_s": 20
        })
    };
    node.set(SANDBOXES.map(|(n, sandbox)| app(n, 1, BUSYBOX, &fields(sandbox))).to_vec());
    let mut doors = Vec::new();
    for (n, sandbox) in SANDBOXES {
        let address = node.running(n, 1, 120).await["address"].clone();
        doors.push((sandbox, format!("{}:8080", address.as_str().unwrap_or_default())));
    }
    // More than three times as long as it waits for one, with a visit every ten seconds.
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(70) {
        for (sandbox, door) in &doors {
            assert_eq!(visit(door).await, "HTTP/1.1 200 OK", "{sandbox} after {:?}", began.elapsed());
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    // From here on nobody comes but the health check, every two seconds.
    for (n, sandbox) in SANDBOXES {
        assert!(sleeps(&node, n).is_none(), "{sandbox} sleeps ten seconds after a visit");
    }
    for (n, sandbox) in SANDBOXES {
        node.until(&format!("{sandbox} sleeps"), 60, || sleeps(&node, n)).await;
    }
    node.end().await;
}

fn sleeps(node: &Node, n: u8) -> Option<()> {
    let state = node.reported("instances", &id("aaaa", n))?["state"].clone();
    (state == "sleeping").then_some(())
}
