//! The whole agent on a real kernel, against the fake control plane. What it needs stands in `containers.rs`.

use std::net::{Ipv4Addr, SocketAddr};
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
use oxarium_node::runtime::containerd::{Containerd, ContainerdConfig, Tmp};
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::common;

pub const MIB: u64 = 1 << 20;

pub fn ok<T, E: std::fmt::Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

pub fn setting(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| default.into(), Into::into)
}

/// The id of the `n`th thing of a kind.
pub fn id(kind: &str, n: u8) -> String {
    format!("0193{kind}-0000-7000-8000-0000000000{n:02x}")
}

/// An app's container; `n` tells it and its service from the others of a test.
pub fn app(n: u8, generation: u64, image: &str, extra: &Value) -> Value {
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

pub fn tcp(port: u16) -> Value {
    json!([{ "name": "main", "container_port": port, "protocol": "tcp" }])
}

pub fn volume(n: u8, path: &str) -> Value {
    json!({ "id": id("cccc", n), "path": path })
}

pub struct Agent {
    pub stop: oneshot::Sender<()>,
    pub task: JoinHandle<Result<Exit, AgentError>>,
}

pub struct Node {
    pub cp: Handle,
    pub id: String,
    pub config: Config,
    pub runtime: Arc<Containerd>,
    pub network: Arc<HostNetwork>,
    pub agent: Agent,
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

/// The agent's program without libraries.
pub fn program() -> PathBuf {
    setting("OXA_TEST_PROGRAM", "/usr/local/bin/oxarium-node")
}

/// Where a test puts a copy of it that the next agent is to have in its place.
pub fn release(config: &Config) -> PathBuf {
    config.disk_path.join("oxarium-node")
}

pub fn containerd(config: &Config) -> Containerd {
    ok(
        Containerd::new(ContainerdConfig {
            socket: config.containerd_socket.clone(),
            namespace: config.containerd_namespace.clone(),
            snapshotter: config.snapshotter.clone(),
            log_dir: config.log_dir.clone(),
            run_dir: config.run_dir.clone(),
            shim_search_path: config.shim_search_path.clone(),
            cgroup_root: "/sys/fs/cgroup".into(),
            insecure_registries: config.insecure_registries.clone(),
            registry_hosts_dir: None,
            direct_runc: None,
            program: Some(release(config)).filter(|own| own.exists()).unwrap_or_else(program),
            tmp: Some(Tmp::below(&config.state_dir)),
        }),
        "containerd",
    )
}

pub fn start_agent(config: &Config) -> (Arc<Containerd>, Arc<HostNetwork>, Agent) {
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
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// One whose configuration is another one than usual.
    pub async fn start_with(change: impl FnOnce(&mut Config)) -> Self {
        common::init_logs();
        let dir = ok(tempfile::tempdir(), "tempdir");
        let at = |name: &str| dir.path().join(name);
        let mut config = Config {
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
        change(&mut config);
        for sub in [&config.log_dir, &config.run_dir] {
            ok(std::fs::create_dir_all(sub), "directory");
        }
        // Of a test that broke off. This one would take them for its own.
        let runtime = containerd(&config);
        for left in ok(runtime.list().await, "list") {
            println!("{} was left", left.container_id);
            ok(runtime.remove(&left.container_id, Duration::from_secs(5)).await, "remove");
        }
        let options = Options {
            state_path: Some(at("cp.json")),
            admin_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            report_interval_seconds: 1,
            ..Default::default()
        };
        let cp = ok(oxarium_fakecp::start(options).await, "fake control plane");
        // Where the logs go.
        config.insecure_upload_hosts = cp.admin_addr.iter().map(ToString::to_string).collect();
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

    /// The agent ends, and what it has started goes on.
    pub async fn stop(&mut self) {
        let (stop, _) = oneshot::channel();
        let nobody = Agent { stop, task: tokio::spawn(async { Ok(Exit::Shutdown) }) };
        let ended = std::mem::replace(&mut self.agent, nobody);
        let _ = ended.stop.send(());
        let exit = ok(ok(ended.task.await, "the agent's task"), "the agent");
        assert_eq!(exit, Exit::Shutdown);
    }

    /// The agent ends and another one takes over what it left.
    pub async fn restart(&mut self) {
        let reports = self.cp.node(&self.id).map_or(0, |n| n.reports);
        self.stop().await;
        (self.runtime, self.network, self.agent) = start_agent(&self.config);
        self.until("a report of the new agent", 30, || self.cp.node(&self.id).filter(|n| n.reports > reports + 1))
            .await;
    }

    pub fn set(&self, instances: Vec<Value>) {
        self.cp.set_instances(&self.id, instances);
    }

    pub fn reported(&self, list: &str, id: &str) -> Option<Value> {
        let report = self.cp.node(&self.id)?.last_report?;
        report[list].as_array()?.iter().find(|entry| entry["id"] == id).cloned()
    }

    /// Polls `check` until it has an answer. Without one it says what the agent knew last.
    pub async fn until<T>(&self, what: &str, seconds: u64, check: impl Fn() -> Option<T>) -> T {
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
    pub async fn running(&self, n: u8, generation: u64, seconds: u64) -> Value {
        let id = id("aaaa", n);
        self.until(&format!("instance {n} runs in generation {generation}"), seconds, || {
            self.reported("instances", &id).filter(|i| i["generation"] == generation && i["state"] == "running")
        })
        .await
    }

    pub async fn pid(&self, n: u8) -> Option<u32> {
        let id = id("aaaa", n);
        for listed in ok(self.runtime.list().await, "list").into_iter().filter(|w| w.key.instance_id == id) {
            // The list does not say how a sandbox is.
            let found = ok(self.runtime.inspect(&listed.container_id).await, "inspect");
            if let Some(task) = found.filter(|w| w.is_running()).and_then(|w| w.task) {
                return Some(task.pid);
            }
        }
        None
    }

    /// Runs an operation and returns what was reported of its end.
    pub async fn ended(&self, n: u8, kind: &str, params: Value) -> Value {
        let id = id("dddd", n);
        self.cp.set_operations(&self.id, vec![json!({ "id": id, "kind": kind, "params": params })]);
        self.until(kind, 60, || self.reported("operations", &id).filter(|o| o["state"] != "running")).await
    }

    /// Runs an operation and returns the message it failed with, if it did.
    pub async fn operate(&self, n: u8, kind: &str, params: Value) -> Option<String> {
        let done = self.ended(n, kind, params).await;
        (done["state"] != "succeeded").then(|| done["message"].as_str().unwrap_or_default().to_owned())
    }

    pub fn data(&self, volume: u8) -> PathBuf {
        self.config.storage_dir.join(id("cccc", volume)).join("data")
    }

    pub async fn end(self) {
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

pub fn last_lines(path: &Path, count: usize) -> String {
    let text = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(count)..].join("\n")
}

/// Asks an app for its page over a connection that the app closes, and returns the first line of the answer.
pub async fn visit(address: &str) -> String {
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
