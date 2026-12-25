//! An agent of the test's own, against the fake control plane and with the doubles of this folder.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::AgentError;
use oxarium_node::agent::daemon::{Exit, run_with};
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::{FakeNetwork, FakeRuntime};

pub async fn control_plane(state: &Path, port: u16, cert_ttl: Duration) -> Handle {
    super::init_logs();
    oxarium_fakecp::start(Options {
        agent_bind: SocketAddr::from(([127, 0, 0, 1], port)),
        state_path: Some(state.to_path_buf()),
        cert_ttl,
        report_interval_seconds: 1,
        ..Default::default()
    })
    .await
    .unwrap_or_else(|e| panic!("fake control plane: {e}"))
}

pub fn server_url(cp: &Handle) -> String {
    format!("https://127.0.0.1:{}", cp.agent_addr.port())
}

pub fn node_config(dir: &Path) -> Config {
    Config {
        state_dir: dir.join("state"),
        run_dir: dir.join("run"),
        log_dir: dir.join("log"),
        disk_path: dir.to_path_buf(),
        advertise_address: Some(Ipv4Addr::LOCALHOST.into()),
        resync_interval: Duration::from_millis(500),
        storage_dir: dir.join("volumes"),
        build_dir: dir.join("builds"),
        wake_port: 0,
        ..Config::default()
    }
}

pub async fn join_node(cp: &Handle, config: &Config) -> String {
    let token = cp.create_token("compute", 900);
    let node = join(config, JoinArgs { server: server_url(cp), token, ca_pin: cp.ca_pin.clone() })
        .await
        .unwrap_or_else(|e| panic!("join: {e}"));
    node.node_id
}

pub struct Agent {
    pub stop: oneshot::Sender<()>,
    pub task: JoinHandle<Result<Exit, AgentError>>,
}

pub fn start_agent(config: &Config, runtime: &Arc<FakeRuntime>, network: &Arc<FakeNetwork>) -> Agent {
    super::init_logs();
    let state = StateDir::open(&config.state_dir).unwrap_or_else(|e| panic!("{e}"));
    let wg = state.read_limited(&state.wireguard_key_path(), 4096).unwrap_or_default();
    let wg = WireguardKey::from_base64(String::from_utf8_lossy(&wg).trim()).unwrap_or_else(|e| panic!("{e}"));
    let (stop, stop_rx) = oneshot::channel::<()>();
    let task =
        tokio::spawn(run_with(config.clone(), state, runtime.clone(), network.clone(), wg.public_bytes(), async {
            let _ = stop_rx.await;
        }));
    Agent { stop, task }
}

pub async fn stop_agent(agent: Agent) -> Exit {
    let _ = agent.stop.send(());
    agent.task.await.unwrap_or_else(|e| panic!("{e}")).unwrap_or_else(|e| panic!("{e}"))
}

pub const APP_SECRET: &str = "postgres://app:leaktest-app-Pa55w0rd@db.oxarium.internal/app";
pub const APP_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.bGVha3Rlc3QtcHVsbC10b2tlbg.c2lnbmF0dXJl";

pub fn app_image(digest_char: char) -> String {
    format!("registry.example.com/p4k9x2m7qa/api@sha256:{}", digest_char.to_string().repeat(64))
}

/// A tenant app instance without ports (a worker): the fake network has no
/// instance to probe.
pub fn app_instance(id: &str, generation: u64, extra: Value) -> Value {
    let mut v = json!({
        "id": id,
        "workload_id": "0193aaaa-0000-7000-8000-000000000001",
        "generation": generation,
        "kind": "container",
        "desired_state": "running",
        "spec": {
            "image": app_image('a'),
            "image_pull": { "registry": "registry.example.com", "token": APP_TOKEN },
            "sandbox": "runc",
            "env": { "OXARIUM_SERVICE": "worker" },
            "secret_env": { "DATABASE_URL": APP_SECRET },
            "resources": { "cpu_millis": 100, "memory_bytes": 67108864 },
            "ports": [],
            "health": null,
            "restart": "always",
            "stop_grace_s": 5,
            "sleep_after_s": null,
            "service": { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000001",
                         "environment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000002",
                         "deployment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000003", "kind": "worker" },
            "isolation": { "group": "0193aaaa-bbbb-7ccc-8ddd-000000000002", "ingress_from": ["10.90.0.3/32"],
                           "egress_routers": ["10.90.0.3"] },
            "hosts": { "db.oxarium.internal": "10.90.0.3" },
            "schedule": null
        }
    });
    if let (Some(spec), Some(extra)) = (v["spec"].as_object_mut(), extra.as_object()) {
        for (k, value) in extra {
            spec.insert(k.clone(), value.clone());
        }
    }
    v
}
