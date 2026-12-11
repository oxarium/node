//! End-to-end tests of the agent against the fake control plane, with
//! in-memory runtime and network drivers: join (pin, single-use and
//! expiring tokens), long-poll, reports, adoption after an agent restart,
//! offline convergence, generation replacement, at-most-once operations,
//! removal, certificate renewal and fencing on revocation.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{FakeNetwork, FakeRuntime, eventually};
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

const WAIT: Duration = Duration::from_secs(20);

async fn control_plane(state: &Path, port: u16, cert_ttl: Duration) -> Handle {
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

fn server_url(cp: &Handle) -> String {
    format!("https://127.0.0.1:{}", cp.agent_addr.port())
}

fn node_config(dir: &Path) -> Config {
    Config {
        state_dir: dir.join("state"),
        run_dir: dir.join("run"),
        log_dir: dir.join("log"),
        disk_path: dir.to_path_buf(),
        advertise_address: Some(Ipv4Addr::LOCALHOST.into()),
        resync_interval: Duration::from_millis(500),
        ..Config::default()
    }
}

async fn join_node(cp: &Handle, config: &Config) -> String {
    let token = cp.create_token("compute", 900);
    let node = join(config, JoinArgs { server: server_url(cp), token, ca_pin: cp.ca_pin.clone() })
        .await
        .unwrap_or_else(|e| panic!("join: {e}"));
    node.node_id
}

struct Agent {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<Exit, AgentError>>,
}

fn start_agent(config: &Config, runtime: &Arc<FakeRuntime>, network: &Arc<FakeNetwork>) -> Agent {
    common::init_logs();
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

async fn stop_agent(agent: Agent) -> Exit {
    let _ = agent.stop.send(());
    agent.task.await.unwrap_or_else(|e| panic!("{e}")).unwrap_or_else(|e| panic!("{e}"))
}

fn instance(id: &str, generation: u64) -> Value {
    json!({
        "id": id,
        "workload_id": "0193aaaa-0000-7000-8000-000000000001",
        "generation": generation,
        "kind": "container",
        "desired_state": "running",
        "spec": {
            "image": "docker.io/traefik/whoami:v1.10",
            "command": null,
            "args": ["--port", "8080"],
            "env": { "WHOAMI_NAME": "probe" },
            "resources": { "cpu_millis": 100, "memory_bytes": 33554432 },
            "ports": [ { "name": "http", "container_port": 8080, "protocol": "tcp" } ],
            "sandbox": "runc",
            "health": null
        }
    })
}

fn reported_instance(cp: &Handle, node: &str, id: &str) -> Option<Value> {
    let report = cp.node(node)?.last_report?;
    report.get("instances")?.as_array()?.iter().find(|i| i.get("id").and_then(Value::as_str) == Some(id)).cloned()
}

fn reported_operation(cp: &Handle, node: &str, id: &str) -> Option<Value> {
    let report = cp.node(node)?.last_report?;
    report.get("operations")?.as_array()?.iter().find(|i| i.get("id").and_then(Value::as_str) == Some(id)).cloned()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_checks_pin_and_tokens() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;

    // Wrong pin: the TLS handshake fails before the token is sent.
    let config = node_config(&tmp.path().join("a"));
    let token = cp.create_token("compute", 900);
    let wrong_pin = format!("sha256:{}", "00".repeat(32));
    let err = join(&config, JoinArgs { server: server_url(&cp), token: token.clone(), ca_pin: wrong_pin }).await;
    assert!(matches!(err, Err(AgentError::Unreachable(_))), "{err:?}");
    assert!(cp.nodes().is_empty());

    // Same token, right pin: accepted (it was never sent before).
    let node = join(&config, JoinArgs { server: server_url(&cp), token: token.clone(), ca_pin: cp.ca_pin.clone() })
        .await
        .unwrap_or_else(|e| panic!("join: {e}"));
    assert_eq!(cp.nodes().len(), 1);
    let state = StateDir::open(&config.state_dir).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(mode(&state.key_path()), 0o600);
    assert_eq!(mode(&state.wireguard_key_path()), 0o600);
    assert_eq!(mode(&config.state_dir), 0o700);
    assert!(node.instance_subnet.ends_with(".0/24"));

    // Reused token.
    let config_b = node_config(&tmp.path().join("b"));
    let reused = join(&config_b, JoinArgs { server: server_url(&cp), token, ca_pin: cp.ca_pin.clone() }).await;
    assert!(matches!(reused, Err(AgentError::Rejected(_))), "{reused:?}");

    // Expired token.
    let expired = cp.create_token("compute", -1);
    let result = join(&config_b, JoinArgs { server: server_url(&cp), token: expired, ca_pin: cp.ca_pin.clone() }).await;
    assert!(matches!(result, Err(AgentError::Rejected(_))), "{result:?}");
    assert_eq!(cp.nodes().len(), 1);
    assert!(!StateDir::open(&config_b.state_dir).map(|s| s.is_joined()).unwrap_or(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_adoption_offline_replacement_operations_and_fencing() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp_state = tmp.path().join("cp.json");
    let cp = control_plane(&cp_state, 0, Duration::from_secs(3600)).await;
    let port = cp.agent_addr.port();
    let config = node_config(&tmp.path().join("n1"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    // 1. Placed instance runs and gets an address in the node's subnet.
    let id = "0193bbbb-0000-7000-8000-000000000001";
    cp.set_instances(&node, vec![instance(id, 1)]);
    let report =
        eventually("instance running", WAIT, || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running"))
            .await;
    let subnet = cp.node(&node).map(|n| n.instance_subnet).unwrap_or_default();
    let prefix = subnet.trim_end_matches("0/24");
    assert!(report["address"].as_str().is_some_and(|a| a.starts_with(prefix)), "{report} {subnet}");
    assert!(report["started_at"].is_string());
    assert_eq!(runtime.running().len(), 1);
    assert!(network.applied().is_some_and(|n| n.instance_subnet.to_string() == subnet));
    let observed = cp.node(&node).and_then(|n| n.last_report).map(|r| r["observed_generation"].clone());
    assert!(observed.is_some_and(|g| g.as_u64() >= Some(2)));

    // 2. Agent restart adopts the container: no restart.
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    assert_eq!(runtime.running().len(), 1);
    let reports_before = cp.node(&node).map(|n| n.reports).unwrap_or(0);
    let agent = start_agent(&config, &runtime, &network);
    eventually("reports after restart", WAIT, || cp.node(&node).filter(|n| n.reports > reports_before + 1)).await;
    assert_eq!(runtime.running().iter().map(|c| c.starts).collect::<Vec<_>>(), vec![1]);

    // 3. Control plane down: a crashed instance is still restarted.
    cp.shutdown().await;
    let cid = runtime.running()[0].key.container_id();
    runtime.crash(&cid, 137);
    eventually("restart after crash while offline", WAIT, || {
        runtime.running().into_iter().find(|c| c.starts == 2).map(|_| ())
    })
    .await;

    // Control plane back (same port, same state): the agent reconnects.
    let cp = control_plane(&cp_state, port, Duration::from_secs(3600)).await;
    let reports_before = cp.node(&node).map(|n| n.reports).unwrap_or(0);
    eventually("reconnect", WAIT, || cp.node(&node).filter(|n| n.reports > reports_before)).await;
    let restarts = eventually("restart counted", WAIT, || {
        reported_instance(&cp, &node, id).and_then(|i| i["restarts"].as_u64()).filter(|r| *r >= 1)
    })
    .await;
    assert_eq!(restarts, 1);

    // 4. Generation change: replaced (new container, old removed).
    cp.set_instances(&node, vec![instance(id, 2)]);
    eventually("generation 2 running alone", WAIT, || {
        let all = runtime.containers();
        (all.len() == 1 && all[0].key.generation == 2 && runtime.running().len() == 1).then_some(())
    })
    .await;
    eventually("generation 2 reported", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["generation"] == 2 && i["state"] == "running")
    })
    .await;

    // 5. instance.restart runs exactly once, even when listed again.
    let op = json!({ "id": "0193cccc-0000-7000-8000-000000000001", "kind": "instance.restart", "params": { "instance_id": id } });
    let unknown = json!({ "id": "0193cccc-0000-7000-8000-000000000002", "kind": "node.reboot", "params": {} });
    cp.set_operations(&node, vec![op.clone(), unknown]);
    let done = eventually("operation succeeded", WAIT, || {
        reported_operation(&cp, &node, "0193cccc-0000-7000-8000-000000000001").filter(|o| o["state"] == "succeeded")
    })
    .await;
    assert!(done["result"]["started_at"].is_string());
    let unsupported = eventually("unknown operation failed", WAIT, || {
        reported_operation(&cp, &node, "0193cccc-0000-7000-8000-000000000002").filter(|o| o["state"] == "failed")
    })
    .await;
    assert_eq!(unsupported["message"], "unsupported_operation");
    assert_eq!(runtime.running()[0].starts, 2);
    cp.set_operations(&node, vec![op]);
    let reports_before = cp.node(&node).map(|n| n.reports).unwrap_or(0);
    eventually("several reports", WAIT, || cp.node(&node).filter(|n| n.reports > reports_before + 2)).await;
    assert_eq!(runtime.running()[0].starts, 2, "operation must not run twice");

    // 6. Removed from desired state: stopped and removed with its network.
    cp.set_instances(&node, vec![]);
    eventually("instance removed", WAIT, || {
        (runtime.containers().is_empty() && network.attached().is_empty()).then_some(())
    })
    .await;

    // 7. Revocation fences the node.
    cp.set_instances(&node, vec![instance(id, 3)]);
    eventually("running again", WAIT, || (runtime.running().len() == 1).then_some(())).await;
    assert!(cp.revoke(&node));
    let exit = tokio::time::timeout(WAIT, agent.task).await;
    let exit = exit.unwrap_or_else(|_| panic!("agent did not exit after revocation"));
    assert!(matches!(exit, Ok(Ok(Exit::Fenced))), "{exit:?}");
    assert!(runtime.containers().is_empty());
    assert!(network.torn_down());
    let state = StateDir::open(&config.state_dir).unwrap_or_else(|e| panic!("{e}"));
    assert!(!state.is_joined());
    assert!(!state.key_path().exists() && !state.wireguard_key_path().exists() && !state.desired_path().exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_is_renewed_at_two_thirds_of_its_lifetime() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(6)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);
    eventually("renewed twice", WAIT, || cp.node(&node).filter(|n| n.certificates_issued >= 3)).await;
    // Still accepted with the renewed certificate (the first one expired).
    tokio::time::sleep(Duration::from_secs(2)).await;
    let reports = cp.node(&node).map(|n| n.reports).unwrap_or(0);
    eventually("reports with renewed certificate", WAIT, || cp.node(&node).filter(|n| n.reports > reports + 1)).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_instances_are_isolated_and_gvisor_is_never_downgraded() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let good = "0193dddd-0000-7000-8000-000000000001";
    let gvisor = "0193dddd-0000-7000-8000-000000000002";
    let postgres = "0193dddd-0000-7000-8000-000000000003";
    let bad = "0193dddd-0000-7000-8000-000000000004";
    let mut gv = instance(gvisor, 1);
    gv["spec"]["sandbox"] = json!("gvisor");
    let mut pg = instance(postgres, 1);
    pg["kind"] = json!("postgres");
    let mut invalid = instance(bad, 1);
    invalid["spec"]["env"] = json!({ "BAD KEY": "x" });
    cp.set_instances(&node, vec![instance(good, 1), gv, pg, invalid]);

    eventually("good instance running", WAIT, || {
        reported_instance(&cp, &node, good).filter(|i| i["state"] == "running")
    })
    .await;
    let g =
        eventually("gvisor failed", WAIT, || reported_instance(&cp, &node, gvisor).filter(|i| i["state"] == "failed"))
            .await;
    assert_eq!(g["message"], "sandbox_unavailable");
    let p = reported_instance(&cp, &node, postgres).unwrap_or_default();
    assert_eq!((p["state"].as_str(), p["message"].as_str()), (Some("failed"), Some("unsupported_kind")));
    let b = reported_instance(&cp, &node, bad).unwrap_or_default();
    assert_eq!(b["state"], "failed");
    assert!(b["message"].as_str().is_some_and(|m| m.starts_with("invalid_spec")), "{b}");
    assert_eq!(runtime.containers().len(), 1);
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}
