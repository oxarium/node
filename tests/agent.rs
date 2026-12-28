//! End-to-end tests of the agent against the fake control plane, with
//! in-memory runtime and network drivers: join (pin, single-use and
//! expiring tokens), long-poll, reports, adoption after an agent restart,
//! offline convergence, generation replacement, at-most-once operations,
//! removal, certificate renewal and fencing on revocation, service
//! identities of host-network system workloads, app instances (report,
//! `instance.run`, `image.prune`), and that Postgres and app secrets never
//! reach logs, reports or the local status.

#[path = "common/cluster.rs"]
mod cluster;
mod common;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cluster::Cluster;
use common::{FakeNetwork, FakeRuntime, eventually};
use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::AgentError;
use oxarium_node::agent::daemon::{Exit, run_with};
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::network::{InstanceRules, PostgresIngress};
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(20);

async fn control_plane(state: &Path, port: u16, cert_ttl: Duration) -> Handle {
    common::init_logs();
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
        storage_dir: dir.join("volumes"),
        build_dir: dir.join("builds"),
        wake_port: 0,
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
    let said = cp.node(&node).and_then(|n| n.last_report).unwrap_or_default();
    assert!(said["observed_generation"].as_u64() >= Some(2), "{said}");
    // Each report says what the server has: it may have been made larger since it joined. And what all containers together
    // may hold, which is less.
    let has = oxarium_node::metrics::capacity(&config.disk_path, config.server_reserve_bytes);
    assert!(has.workload_memory_bytes.is_some_and(|together| together < has.memory_bytes), "{has:?}");
    assert_eq!(said["capacity"], json!(has), "{said}");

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
    let runtime = Arc::new(FakeRuntime::without_gvisor());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let good = "0193dddd-0000-7000-8000-000000000001";
    let gvisor = "0193dddd-0000-7000-8000-000000000002";
    let vm = "0193dddd-0000-7000-8000-000000000003";
    let bad = "0193dddd-0000-7000-8000-000000000004";
    let mut gv = instance(gvisor, 1);
    gv["spec"]["sandbox"] = json!("gvisor");
    let mut other = instance(vm, 1);
    other["kind"] = json!("vm");
    let mut invalid = instance(bad, 1);
    invalid["spec"]["env"] = json!({ "BAD KEY": "x" });
    cp.set_instances(&node, vec![instance(good, 1), gv, other, invalid]);

    eventually("good instance running", WAIT, || {
        reported_instance(&cp, &node, good).filter(|i| i["state"] == "running")
    })
    .await;
    let g =
        eventually("gvisor failed", WAIT, || reported_instance(&cp, &node, gvisor).filter(|i| i["state"] == "failed"))
            .await;
    assert_eq!(g["message"], "sandbox_unavailable");
    let p = reported_instance(&cp, &node, vm).unwrap_or_default();
    assert_eq!((p["state"].as_str(), p["message"].as_str()), (Some("failed"), Some("unsupported_kind")));
    let b = reported_instance(&cp, &node, bad).unwrap_or_default();
    assert_eq!(b["state"], "failed");
    assert!(b["message"].as_str().is_some_and(|m| m.starts_with("invalid_spec")), "{b}");
    assert_eq!(runtime.containers().len(), 1);
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_workload_gets_a_service_identity_renewed_and_its_host_ports() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = oxarium_fakecp::start(Options {
        agent_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        state_path: Some(tmp.path().join("cp.json")),
        service_cert_ttl: Duration::from_secs(6),
        report_interval_seconds: 1,
        ..Default::default()
    })
    .await
    .unwrap_or_else(|e| panic!("fake control plane: {e}"));
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let id = "0193eeee-0000-7000-8000-000000000001";
    let mut router = instance(id, 1);
    router["spec"]["identity"] = json!("db-router");
    router["spec"]["network"] = json!("host");
    router["spec"]["ports"] = json!([]);
    router["spec"]["host_ports"] = json!([{ "port": 5432, "interface": "overlay", "allow_from": ["10.90.0.0/16"] }]);
    cp.set_instances(&node, vec![router]);
    let report =
        eventually("router running", WAIT, || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running"))
            .await;
    assert!(report["address"].is_null(), "a host-network instance has no address: {report}");

    let dir = config.run_dir.join("identity").join(id);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("key.pem")), 0o600);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    let (_, cert) = oxarium_node::identity::parse_cert_pem(&read("cert.pem")).unwrap_or_else(|e| panic!("{e}"));
    assert!(cert.san_uris.contains(&format!("urn:oxarium:service:db-router:{id}")), "{:?}", cert.san_uris);
    assert_eq!(read("ca.pem"), cp.ca_pem);

    let c = runtime.containers().into_iter().next().unwrap_or_else(|| panic!("no container"));
    assert_eq!(c.address, None);
    assert_eq!(c.env.get("OXARIUM_INSTANCE_ID").map(String::as_str), Some(id));
    assert_eq!(c.env.get("OXARIUM_NODE_ID"), Some(&node));
    assert_eq!(c.env.get("OXARIUM_IDENTITY_DIR").map(String::as_str), Some("/run/oxarium/identity"));
    assert!(c.env.contains_key("OXARIUM_OVERLAY_ADDRESS") && c.env.contains_key("OXARIUM_CONTROL_PLANE_URL"));
    assert!(c.mounts.iter().any(|m| m.source == dir && m.destination == "/run/oxarium/identity" && m.read_only));
    let rules = network.rules().unwrap_or_default();
    assert_eq!(rules.host_ports.len(), 1, "{rules:?}");

    // Renewed at 2/3 of the 6 s lifetime: new certificate, same key.
    let key = read("key.pem");
    let first = read("cert.pem");
    eventually("service certificate renewed", WAIT, || (read("cert.pem") != first).then_some(())).await;
    assert_eq!(read("key.pem"), key);
    let issued = cp.node(&node).and_then(|n| n.service_certificates.get(id).copied()).unwrap_or(0);
    assert!(issued >= 2, "issued {issued}");

    // Removal drops the identity.
    cp.set_instances(&node, vec![]);
    eventually("identity removed", WAIT, || (!dir.exists()).then_some(())).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// When all containers of a server together have used up their memory, an app ends for it, also one that has less than was
/// counted for it. The routers are containers as well, and without them no site of the server answers: nobody chooses them,
/// also when only they are left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_router_ends_when_the_containers_have_used_up_their_memory() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let (runtime, network) = (Arc::new(FakeRuntime::default()), Arc::new(FakeNetwork::default()));
    let all = tmp.path().join("cgroup");
    *runtime.cgroup_root.lock().unwrap_or_else(|e| panic!("{e}")) = Some(all.clone());
    let agent = start_agent(&config, &runtime, &network);

    let router = |n: u8, identity: &str| {
        let mut router = instance(&format!("0193eeee-0000-7000-8000-00000000001{n}"), 1);
        router["spec"]["identity"] = json!(identity);
        router["spec"]["network"] = json!("host");
        router["spec"]["ports"] = json!([]);
        router
    };
    let routers = vec![router(1, "http-router"), router(2, "db-router")];
    const APP: &str = "0193eeee-0000-7000-8000-000000000013";
    let mut app = instance(APP, 1);
    app["spec"]["restart"] = json!("always");
    cp.set_instances(&node, [routers.clone(), vec![app]].concat());
    eventually("all three run", WAIT, || (runtime.running().len() == 3).then_some(())).await;

    // The app keeps 8 of its 32 MiB, and each router more than that. All but 12 MiB of what they may have together is used,
    // and somebody waits for memory most of the time.
    let write = |file: PathBuf, text: String| std::fs::write(&file, text).unwrap_or_else(|e| panic!("{file:?}: {e}"));
    let keeps = |dir: &Path, bytes: u64| {
        std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("{e}"));
        write(dir.join("memory.stat"), format!("anon {bytes}\n"));
        write(dir.join("memory.current"), bytes.to_string());
    };
    for c in runtime.running() {
        keeps(&all.join(c.key.container_id()), if c.address.is_some() { 8 << 20 } else { 30 << 20 });
    }
    let limit = eventually("their limit", WAIT, || {
        std::fs::read_to_string(all.join("memory.high")).ok()?.trim().parse::<u64>().ok()
    })
    .await;
    keeps(&all, limit - (12 << 20));
    let began = Instant::now();
    let wait = tokio::spawn(async move {
        loop {
            let waited = began.elapsed().as_micros() * 9 / 10;
            write(all.join("memory.pressure"), format!("some avg10=90.00 avg60=0.00 avg300=0.00 total={waited}\n"));
            write(all.join("memory.events.local"), format!("high {waited}\n"));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    eventually("somebody ends", WAIT, || (!runtime.ends().is_empty()).then_some(())).await;
    // The control plane hears how little a container can still get, and not what the server has.
    let left = || cp.node(&node)?.last_report?["usage"]["memory_bytes_available"].as_u64();
    eventually("it hears of it", WAIT, || (left() == Some(12 << 20)).then_some(())).await;
    cp.set_instances(&node, routers);
    eventually("only the routers are left", WAIT, || (runtime.containers().len() == 2).then_some(())).await;
    let nobody = || common::captured_logs().contains("have used up their memory, and no app runs").then_some(());
    eventually("nobody is left to end", WAIT, nobody).await;
    wait.abort();
    assert!(runtime.ends().iter().all(|ended| ended.contains(APP)), "{:?}", runtime.ends());
    assert_eq!(runtime.running().iter().map(|c| c.starts).collect::<Vec<_>>(), [1, 1]);
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// fleet-protocol.md "Sandboxes": a server whose kernel cannot hold one to a number of connections says so in every report.
/// Without gVisor it can have none anyway, and one that can have them says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_says_why_it_can_have_no_sandbox() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let mut says = Vec::new();
    for (name, runtime, no_limit) in [
        ("old", FakeRuntime::default(), true),
        ("new", FakeRuntime::default(), false),
        ("without", FakeRuntime::without_gvisor(), true),
    ] {
        let config = node_config(&tmp.path().join(name));
        let node = join_node(&cp, &config).await;
        let network = FakeNetwork { no_connection_limit: std::sync::Mutex::new(no_limit), ..FakeNetwork::default() };
        let agent = start_agent(&config, &Arc::new(runtime), &Arc::new(network));
        let report = eventually("its report", WAIT, || cp.node(&node)?.last_report).await;
        says.push(report.get("cannot_sandbox").cloned());
        assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    }
    assert_eq!(says, [Some(json!("no_connection_limit")), None, None]);
}

/// fleet-protocol.md "Data API service": a `data` instance gets its certificate, runs locked
/// down as a user that is not root, and its firewall rules are in place before its task first
/// starts; they go with it. Without `egress_to` it is refused and nothing runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_instance_is_fenced_in_before_it_starts() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = oxarium_fakecp::start(Options {
        agent_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        state_path: Some(tmp.path().join("cp.json")),
        report_interval_seconds: 1,
        ..Default::default()
    })
    .await
    .unwrap_or_else(|e| panic!("fake control plane: {e}"));
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let id = "0193eeee-0000-7000-8000-000000000002";
    let open = "0193eeee-0000-7000-8000-000000000003";
    let mut data = instance(id, 1);
    data["spec"]["identity"] = json!("data");
    data["spec"]["egress_to"] =
        json!([{ "address": "10.90.0.1", "port": 8443 }, { "address": "10.90.0.3", "port": 7433 }]);
    let mut unfenced = instance(open, 1);
    unfenced["spec"]["identity"] = json!("data");
    cp.set_instances(&node, vec![data, unfenced]);
    let report =
        eventually("data running", WAIT, || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running"))
            .await;
    let address: Ipv4Addr =
        report["address"].as_str().and_then(|a| a.parse().ok()).unwrap_or_else(|| panic!("no address: {report}"));
    let refused =
        eventually("refused", WAIT, || reported_instance(&cp, &node, open).filter(|i| i["state"] == "failed")).await;
    assert!(refused["message"].as_str().is_some_and(|m| m.contains("egress_to")), "{refused}");
    assert!(runtime.container(open).is_none(), "nothing runs without its egress list");

    let (_, c) = runtime.container(id).unwrap_or_else(|| panic!("no container"));
    assert!(c.locked_down, "no capabilities, a read-only root");
    assert_eq!(c.user, Some((65532, 65532)));
    assert!(c.mounts.iter().any(|m| m.destination == "/run/oxarium/identity" && m.read_only));
    let dir = config.run_dir.join("identity").join(id);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    let (_, cert) = oxarium_node::identity::parse_cert_pem(&read("cert.pem")).unwrap_or_else(|e| panic!("{e}"));
    assert!(cert.san_uris.contains(&format!("urn:oxarium:service:data:{id}")), "{:?}", cert.san_uris);

    let covered = |r: &InstanceRules| {
        r.restricted.iter().any(|x| x.address == address && x.egress_to.len() == 2 && x.data_ports == Some(vec![8080]))
    };
    let first = network.first_rules(covered).unwrap_or_else(|| panic!("never covered: {:?}", network.rules()));
    let started = c.first_start.unwrap_or_else(|| panic!("never started"));
    assert!(first < started, "rules at step {first}, first start at step {started}");

    cp.set_instances(&node, vec![]);
    eventually("its rules gone with it", WAIT, || {
        (runtime.container(id).is_none() && network.rules().is_some_and(|r| r.restricted.is_empty())).then_some(())
    })
    .await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// fleet-protocol.md "A refused spec stops nothing": a router whose new spec the agent refuses
/// keeps its container, its firewall rules and its identity, is reported `failed` under the new
/// generation, is restarted after a crash, also after the agent restarts; a stop is followed and
/// a good spec replaces it as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_spec_never_stops_a_running_router() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let id = "0193eeee-0000-7000-8000-000000000002";
    let router = |generation: u64| {
        let mut router = instance(id, generation);
        router["spec"]["identity"] = json!("db-router");
        router["spec"]["network"] = json!("host");
        router["spec"]["ports"] = json!([]);
        router["spec"]["host_ports"] =
            json!([{ "port": 5432, "interface": "overlay", "allow_from": ["10.90.0.0/16"] }]);
        router
    };
    let refused = |generation: u64, run: &str| {
        let mut r = router(generation);
        r["spec"]["no_such_field"] = json!(1);
        r["desired_state"] = json!(run);
        r
    };
    cp.set_instances(&node, vec![router(1)]);
    eventually("router running", WAIT, || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running")).await;
    let (cid, first) = runtime.container(id).unwrap_or_else(|| panic!("no container"));
    let pid = first.task.as_ref().map(|t| t.pid);
    let identity = config.run_dir.join("identity").join(id);
    assert!(identity.join("cert.pem").exists());
    let host_ports = || network.rules().map(|r| r.host_ports.len()).unwrap_or(0);
    assert_eq!(host_ports(), 1);

    // A spec it does not know: reported failed under generation 2, the router untouched.
    cp.set_instances(&node, vec![refused(2, "running")]);
    let r = eventually("refusal reported", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["state"] == "failed" && i["generation"] == 2)
    })
    .await;
    assert!(r["message"].as_str().is_some_and(|m| m.starts_with("invalid_spec")), "{r}");
    let (same, now) = runtime.container(id).unwrap_or_else(|| panic!("the router was removed"));
    assert_eq!((same.as_str(), now.task.as_ref().map(|t| t.pid), now.starts), (cid.as_str(), pid, 1));
    assert_eq!(host_ports(), 1, "its firewall rules stay");
    assert!(identity.join("cert.pem").exists(), "its identity stays");

    // Still supervised after the agent restarts: a crash restarts it.
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    let agent = start_agent(&config, &runtime, &network);
    eventually("refusal reported again", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["state"] == "failed" && i["generation"] == 2)
    })
    .await;
    runtime.crash(&cid, 137);
    eventually("restarted after a crash", WAIT, || {
        runtime.running().into_iter().find(|c| c.key.instance_id == id && c.starts == 2).map(|_| ())
    })
    .await;
    assert_eq!(host_ports(), 1);

    // A stop is followed whatever the rest of the entry says.
    cp.set_instances(&node, vec![refused(3, "stopped")]);
    eventually("router stopped", WAIT, || (!runtime.running().iter().any(|c| c.key.instance_id == id)).then_some(()))
        .await;

    // A good spec: replaced as usual.
    cp.set_instances(&node, vec![router(4)]);
    eventually("router running again", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["state"] == "running" && i["generation"] == 4)
    })
    .await;
    assert!(runtime.running().iter().any(|c| c.key.instance_id == id));
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// While a router is replaced both serve for a moment. The new one is reported as soon as it runs,
/// not when the old one has drained, and nothing else on the node waits for that. One that cannot
/// stay up leaves the old one alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_router_ends_beside_the_new_one() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let id = "0193eeee-0000-7000-8000-000000000003";
    let router = |generation: u64| {
        let mut router = instance(id, generation);
        router["spec"]["identity"] = json!("db-router");
        router["spec"]["network"] = json!("host");
        router["spec"]["ports"] = json!([]);
        router["spec"]["host_ports"] =
            json!([{ "port": 5432, "interface": "overlay", "allow_from": ["10.90.0.0/16"] }]);
        router
    };
    let runs = |generation: u64| {
        let running = runtime.running();
        running.into_iter().find(|c| c.key.instance_id == id && c.key.generation == generation)
    };
    cp.set_instances(&node, vec![router(1)]);
    eventually("router running", WAIT, || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running")).await;

    // It has to stay up for a moment before the old one goes. That one drains longer than a report
    // takes, and than another instance needs to start.
    runtime.crash_at_start(2);
    runtime.drain_for(Duration::from_secs(12));
    cp.set_instances(&node, vec![router(2)]);
    eventually("the new one ended at once", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["state"] == "failed" && i["generation"] == 2)
    })
    .await;
    assert!(runs(1).is_some(), "the old one serves on");

    eventually("reported while the old one drains", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["state"] == "running" && i["generation"] == 2)
    })
    .await;
    assert!(runs(1).is_some() && runs(2).is_some());
    let other = "0193eeee-0000-7000-8000-000000000004";
    cp.set_instances(&node, vec![router(2), instance(other, 1)]);
    eventually("another instance running", WAIT, || {
        reported_instance(&cp, &node, other).filter(|i| i["state"] == "running")
    })
    .await;
    assert!(runs(1).is_some() && runs(2).is_some());
    eventually("the old one gone", WAIT, || runs(1).is_none().then_some(())).await;
    assert!(runs(2).is_some_and(|c| c.starts == 3));
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// A database as the control plane sends it.
fn database(id: &str, verifier: &str, s3_secret: &str, encryption_key: &str) -> Value {
    json!({
        "id": id,
        "workload_id": "0193aaaa-0000-7000-8000-000000000002",
        "generation": 1,
        "kind": "postgres",
        "desired_state": "running",
        "spec": {
            "database_id": "0193aaaa-bbbb-7ccc-8ddd-000000000001",
            "ref": "k3x9p2m7q4r8tz",
            "kind": "project",
            "image": "oxarium-registry:5000/oxarium/postgres:18.7-1",
            "resources": { "cpu_millis": 500, "memory_bytes": 268435456 },
            "volume": { "id": format!("{}f{}", &id[..24], &id[25..]), "quota_bytes": 268435456 },
            "sleep_after_s": 600,
            "settings": {},
            "statement_timeout_ms": 30000,
            "roles": [ { "name": "app", "verifier": verifier }, { "name": "migration", "verifier": verifier },
                       { "name": "readonly", "verifier": verifier } ],
            "extensions": ["vector"],
            "workspace": null,
            "ingress_from": ["10.90.0.3/32"],
            "backup": {
                "mode": "pitr", "base_backup_interval_h": 24, "retain_full": 7,
                "storage": { "endpoint": "http://oxarium-s3:8333", "region": "us-east-1", "bucket": "oxarium-backups",
                             "prefix": "databases/0193aaaa-bbbb-7ccc-8ddd-000000000001/", "access_key_id": "k",
                             "secret_access_key": s3_secret, "force_path_style": true },
                "encryption_key": encryption_key
            },
            "init": { "mode": "new" }
        }
    })
}

/// A database that is removed stays in the firewall's rules until its container is gone, with
/// nobody in `allow_from` from the pass on that begins it: nothing else reaches it while it stops,
/// and its last WAL still gets into the storage on this node. So does one that an earlier agent
/// process left running and that is no longer desired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_database_stays_in_the_rules_until_it_is_gone() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());

    let (id, address) = ("0193eeee-0000-7000-8000-000000000011", Ipv4Addr::new(10, 96, 1, 11));
    let (left, left_address) = ("0193eeee-0000-7000-8000-000000000012", Ipv4Addr::new(10, 96, 1, 12));
    runtime.left_postgres(id, address);
    runtime.left_postgres(left, left_address);
    // No volume can be prepared in a file, whoever runs the test: the agent keeps to the
    // containers it finds.
    std::fs::write(&config.storage_dir, "").unwrap_or_else(|e| panic!("{e}"));
    // Long enough for several passes (`resync_interval`).
    runtime.drain_for(Duration::from_secs(2));
    let verifier = "SCRAM-SHA-256$4096:YS1zYWx0LWZvci10ZXN0cw==$YS1zdG9yZWQta2V5LW9mLTMyLWJ5dGVzLW9mLXRlc3Q=:YS1zZXJ2ZXIta2V5LW9mLTMyLWJ5dGVzLW9mLXRlc3Q=";
    cp.set_instances(&node, vec![database(id, verifier, "s3-secret", "YW4tZW5jcnlwdGlvbi1rZXktb2YtMzItYnl0ZXMteHk=")]);
    let agent = start_agent(&config, &runtime, &network);
    let gone = |id: &str, rules: usize| {
        (runtime.container(id).is_none() && network.rules().is_some_and(|r| r.postgres.len() == rules)).then_some(())
    };
    eventually("the one that was left is gone", WAIT, || gone(left, 1)).await;
    cp.set_instances(&node, vec![]);
    eventually("the other is gone", WAIT, || gone(id, 0)).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);

    let rule = |address, from: &[&str]| PostgresIngress {
        address,
        allow_from: from.iter().filter_map(|net| net.parse().ok()).collect(),
    };
    let router = ["10.90.0.3/32"];
    assert_eq!(
        network.postgres_rules(),
        [
            vec![rule(address, &router), rule(left_address, &[])],
            vec![rule(address, &router)],
            vec![rule(address, &[])],
            vec![],
        ]
    );
    for (id, address) in [(left, left_address), (id, address)] {
        let removed = runtime.removed_at(id).unwrap_or_else(|| panic!("{id} was not removed"));
        let without = network.first_rules(|r| r.postgres.iter().all(|p| p.address != address)).unwrap_or_default();
        assert!(removed < without, "{id}: gone at step {removed}, out of the rules at step {without}");
    }
}

/// containerd gives a shim two seconds to say how its task is. On a server that is short of everything that is not enough,
/// and what runs goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::unwrap_used)]
async fn a_workload_goes_on_while_nobody_knows_whether_it_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = Config { unknown_for: Duration::from_secs(5), ..node_config(&tmp.path().join("n")) };
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let id = "0193eeee-0000-7000-8000-000000000013";
    cp.set_instances(&node, vec![instance(id, 1)]);
    let agent = start_agent(&config, &runtime, &network);
    let runs = || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running");
    eventually("it runs", WAIT, runs).await;
    let (container, _) = runtime.container(id).unwrap();

    runtime.nobody_knows(true);
    // Another one of the node has ended.
    runtime.crash("another", 0);
    // Several passes (`resync_interval`).
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(runs().map(|i| i["restarts"].clone()), Some(json!(0)));
    assert_eq!(runtime.container(id).map(|(_, c)| c.starts), Some(1));

    // One that has ended meanwhile starts again as soon as somebody knows it.
    runtime.crash(&container, 137);
    runtime.nobody_knows(false);
    eventually("it starts again", WAIT, || runtime.container(id).filter(|(_, c)| c.starts == 2)).await;
    eventually("it runs again", WAIT, || runs().filter(|i| i["restarts"] == 1)).await;

    // One of which nobody hears anything for too long starts again as well, and not before.
    let silent = Instant::now();
    runtime.nobody_knows(true);
    let starts = || runtime.container(id).map(|(_, c)| c.starts);
    eventually("it starts once more", WAIT, || starts().filter(|starts| *starts > 2)).await;
    assert!(silent.elapsed() >= config.unknown_for, "after {:?}", silent.elapsed());
    // That one has as long as the one before.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(starts(), Some(3));
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// A copy waits a minute for its turn on a busy machine.
const COPY_WAIT: Duration = Duration::from_secs(100);

/// The server of a copy.
struct CopyServer(Cluster);

impl CopyServer {
    /// Its one table in `main` takes three seconds to count.
    fn start(tmp: &Path, volume: &Path) -> Self {
        let server = Cluster::start(tmp, volume);
        server.ask("template1", "CREATE DATABASE main");
        server.ask(
            "main",
            "CREATE FUNCTION slow() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS 'BEGIN RETURN true; END'; \
             CREATE TABLE counted AS SELECT generate_series(1, 5000) AS x; CREATE INDEX ON counted (x) WHERE slow(); \
             CREATE OR REPLACE FUNCTION slow() RETURNS boolean LANGUAGE plpgsql IMMUTABLE \
             AS 'BEGIN PERFORM pg_sleep(3); RETURN true; END'",
        );
        server.is_ready(volume);
        Self(server)
    }

    /// Whether somebody counts its rows right now.
    fn counts(&self) -> Option<()> {
        let sql = "SELECT count(*) FROM pg_stat_activity WHERE usename = 'oxarium_reader' AND state = 'active'";
        (self.0.ask("template1", sql) == "1").then_some(())
    }
}

/// An agent in a runtime of its own, which ends as a process does: in the middle of whatever it does.
#[allow(clippy::unwrap_used)]
fn start_mortal_agent(
    config: &Config,
    runtime: &Arc<FakeRuntime>,
    network: &Arc<FakeNetwork>,
) -> tokio::runtime::Runtime {
    let own = tokio::runtime::Runtime::new().unwrap();
    let entered = own.enter();
    std::mem::forget(start_agent(config, runtime, network).stop);
    drop(entered);
    own
}

/// A node with a copy that is `init`: the control plane, the agent's configuration, the node, the
/// copy and its volume.
#[allow(clippy::unwrap_used)]
async fn node_with_copy(tmp: &Path, init: Value) -> (Handle, Config, String, &'static str, PathBuf) {
    // The server of the copy has to get to its volume.
    std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o777)).unwrap();
    let cp = control_plane(&tmp.join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = Config { storage_dir: tmp.join("volumes"), ..node_config(&tmp.join("n")) };
    let node = join_node(&cp, &config).await;
    let id = "0193eeee-0000-7000-8000-000000000021";
    let verifier = "SCRAM-SHA-256$4096:YS1zYWx0LWZvci10ZXN0cw==$YS1zdG9yZWQta2V5LW9mLTMyLWJ5dGVzLW9mLXRlc3Q=:YS1zZXJ2ZXIta2V5LW9mLTMyLWJ5dGVzLW9mLXRlc3Q=";
    let mut copy = database(id, verifier, "s3-secret", "YW4tZW5jcnlwdGlvbi1rZXktb2YtMzItYnl0ZXMteHk=");
    copy["spec"]["init"] = init;
    copy["spec"]["ingress_from"] = json!([]);
    let volume = config.storage_dir.join(copy["spec"]["volume"]["id"].as_str().unwrap());
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(&volume).unwrap();
    cp.set_instances(&node, vec![copy]);
    (cp, config, node, id, volume)
}

/// A copy whose agent ends in the middle of its check: the next one starts its server again and
/// checks it from the beginning, without a network. The one after that finds the report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and PostgreSQL 18 (OXA_TEST_PG_BIN)"]
async fn a_copy_is_checked_until_it_has_a_report_and_not_again() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let init = json!({ "mode": "verify", "from_prefix": "databases/x/", "target": "latest" });
    let (cp, config, node, id, volume) = node_with_copy(tmp.path(), init).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let started = || runtime.container(id).and_then(|(_, c)| c.first_start);
    let checked = || {
        let report = reported_instance(&cp, &node, id)?["postgres"]["verification"].clone();
        report.is_object().then_some(report)
    };
    let server = CopyServer::start(tmp.path(), &volume);

    let first = start_mortal_agent(&config, &runtime, &network);
    eventually("the first agent counts", COPY_WAIT, || server.counts()).await;
    assert!(network.attached().is_empty(), "it is checked with a network");
    assert!(runtime.container(id).is_some_and(|(_, c)| c.repeatable), "an app would end before it");
    let first_start = started();
    first.shutdown_background();
    let end = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'oxarium_reader'";
    server.0.ask("template1", end);
    eventually("nobody counts", COPY_WAIT, || server.counts().is_none().then_some(())).await;
    assert_eq!(checked(), None);

    let agent = start_agent(&config, &runtime, &network);
    eventually("the second agent counts", COPY_WAIT, || server.counts()).await;
    assert!(network.attached().is_empty(), "it is checked with a network");
    let report = eventually("it reports", COPY_WAIT, checked).await;
    assert_eq!(report["result"], "passed", "{report}");
    assert_eq!(report["rows"][0], json!({ "table": "public.counted", "rows": 5000 }), "{report}");
    let second_start = started();
    assert!(second_start > first_start, "the server did not start again");
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);

    let reports = cp.node(&node).map_or(0, |n| n.reports);
    let agent = start_agent(&config, &runtime, &network);
    eventually("the third agent reports", COPY_WAIT, || cp.node(&node).filter(|n| n.reports > reports + 2)).await;
    assert_eq!((checked(), started()), (Some(report), second_start));
    assert_eq!(server.counts(), None);
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// A copy whose agent ends while it still fetches its backup goes on with it, and with its network:
/// the next agent waits for the server, takes the network away and packs the copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and PostgreSQL 18 (OXA_TEST_PG_BIN)"]
async fn a_copy_goes_on_with_its_backup_under_the_next_agent() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let dump = json!({ "upload_url": "https://storage.example.com/dump?sig=x", "max_bytes": 1_000_000 });
    let init = json!({ "mode": "dump", "from_prefix": "databases/x/", "target": "latest", "dump": dump });
    let (cp, config, node, id, volume) = node_with_copy(tmp.path(), init).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let started = || runtime.container(id).and_then(|(_, c)| c.first_start);

    let first = start_mortal_agent(&config, &runtime, &network);
    let first_start = eventually("its container runs", COPY_WAIT, started).await;
    first.shutdown_background();

    let reports = cp.node(&node).map_or(0, |n| n.reports);
    let agent = start_agent(&config, &runtime, &network);
    eventually("the second agent reports", COPY_WAIT, || cp.node(&node).filter(|n| n.reports > reports + 2)).await;
    assert_eq!(network.attached().len(), 1, "it has no network to fetch from");
    let _server = CopyServer::start(tmp.path(), &volume);
    let report = eventually("it is packed", COPY_WAIT, || {
        let report = reported_instance(&cp, &node, id)?["postgres"]["dump"].clone();
        report.is_object().then_some(report)
    })
    .await;
    // There is no `pg_dump` in a container that runs nothing.
    assert!(report["error"].as_str().is_some_and(|e| e.starts_with("pg_dump: ")), "{report}");
    assert_eq!(started(), Some(first_start), "the backup is fetched again");
    assert!(network.attached().is_empty(), "it is packed with a network");
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// The same for a database. As long as its server answers it goes on, however long nobody knows; and when that says
/// nothing either, it starts again after a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and PostgreSQL 18 (OXA_TEST_PG_BIN)"]
#[allow(clippy::unwrap_used)]
async fn a_database_goes_on_while_nobody_knows_whether_it_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let (cp, config, node, id, volume) = node_with_copy(tmp.path(), json!({ "mode": "new" })).await;
    let config = Config { unknown_for: Duration::from_secs(4), ..config };
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let first = start_mortal_agent(&config, &runtime, &network);
    let started = || runtime.container(id).filter(|(_, c)| c.first_start.is_some());
    eventually("its container runs", COPY_WAIT, started).await;
    first.shutdown_background();

    // The next agent takes it for a database that runs.
    let server = CopyServer::start(tmp.path(), &volume);
    let agent = start_agent(&config, &runtime, &network);
    let runs = || reported_instance(&cp, &node, id).filter(|i| i["state"] == "running");
    let before = eventually("the next agent has it", COPY_WAIT, runs).await["restarts"].clone();
    // The end of another one of the node makes the agent look.
    let nobody_knows = |unknown| {
        runtime.nobody_knows(unknown);
        runtime.crash("another", 0);
    };
    nobody_knows(true);
    tokio::time::sleep(config.unknown_for * 3).await;
    assert_eq!(runs().map(|i| i["restarts"].clone()), Some(before.clone()));
    assert_eq!(runtime.container(id).map(|(_, c)| c.starts), Some(1));

    nobody_knows(false);
    tokio::time::sleep(Duration::from_secs(3)).await;
    drop(server);
    let silent = Instant::now();
    nobody_knows(true);
    let restarts = || reported_instance(&cp, &node, id).map(|i| i["restarts"].clone()).filter(|now| *now != before);
    eventually("its end is counted", COPY_WAIT, restarts).await;
    assert!(silent.elapsed() >= config.unknown_for, "after {:?}", silent.elapsed());
    eventually("it starts again", COPY_WAIT, || runtime.container(id).filter(|(_, c)| c.starts > 1)).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// A database that sleeps with nothing new in it leaves its turns for a base backup out, and nobody is
/// to miss one: the report says up to when the last one held everything. At once, whatever the agent
/// before said; again with every turn; and still when it is awake and has another agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root"]
#[allow(clippy::unwrap_used)]
async fn a_backup_that_is_left_out_is_told() {
    let tmp = tempfile::tempdir().unwrap();
    let (cp, config, node, id, _) = node_with_copy(tmp.path(), json!({ "mode": "new" })).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let first = start_mortal_agent(&config, &runtime, &network);
    let started = || runtime.container(id).filter(|(_, c)| c.first_start.is_some());
    let (container, database) = eventually("its container runs", COPY_WAIT, started).await;
    assert!(!database.repeatable, "it would end before an app");
    first.shutdown_background();

    // As an agent that told nobody leaves a database that sleeps, shortly before its next turn.
    runtime.crash(&container, 0);
    let path = config.state_dir.join("postgres").join(format!("{id}.json"));
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(state["report"].is_object() && state.get("xid_at_sleep").is_some(), "{state}");
    state["sleeping"] = json!(true);
    let rfc3339 = time::format_description::well_known::Rfc3339;
    let turn = time::OffsetDateTime::now_utc() + Duration::from_secs(10);
    (state["last_backup_at"], state["next_backup_at"]) =
        (json!("2026-12-01T03:10:42Z"), json!(turn.format(&rfc3339).unwrap()));
    (state["xid_at_backup"], state["xid_at_sleep"]) = (json!("742"), json!("742"));
    std::fs::write(&path, state.to_string()).unwrap();

    let told = || {
        let instance = reported_instance(&cp, &node, id)?;
        let at = time::OffsetDateTime::parse(instance["postgres"]["backup_unchanged_at"].as_str()?, &rfc3339).unwrap();
        Some((instance["state"].as_str()?.to_owned(), at))
    };
    let agent = start_agent(&config, &runtime, &network);
    let (state, at_once) = eventually("it says so at once", COPY_WAIT, told).await;
    assert!(state == "sleeping" && at_once < turn, "{state} {at_once}");
    let (state, last) = eventually("and with its turn", COPY_WAIT, || told().filter(|(_, at)| *at != at_once)).await;
    assert!(state == "sleeping" && last > at_once, "{state} {last}");
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    assert_eq!(runtime.container(id).map(|(_, c)| c.starts), Some(1), "it was woken");

    runtime.revive(&container);
    let reports = cp.node(&node).map_or(0, |n| n.reports);
    let agent = start_agent(&config, &runtime, &network);
    eventually("the next agent reports", COPY_WAIT, || cp.node(&node).filter(|n| n.reports > reports + 2)).await;
    assert_eq!(told().map(|(_, at)| at), Some(last), "awake: nobody knows more than the state on the disk");
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_secrets_stay_out_of_logs_reports_and_status() {
    const SERVER_KEY: &str = "bGVha3Rlc3Qtc2VydmVyLWtleS0zMi1ieXRlcy14eXo=";
    const STORED_KEY: &str = "bGVha3Rlc3Qtc3RvcmVkLWtleS0zMi1ieXRlcy1hYmM=";
    const S3_SECRET: &str = "s3-secret-leaktest-0123456789abcdef";
    const ENC_KEY: &str = "bGVha3Rlc3QtZW5jcnlwdGlvbi1rZXktMzJieXRlcyE=";
    const BAD_VERIFIER: &str = "SCRAM-SHA-256$4096:leaktest-invalid-verifier-marker";
    let verifier = format!("SCRAM-SHA-256$4096:bGVha3Rlc3Qtc2FsdC0xMjM0${STORED_KEY}:{SERVER_KEY}");
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let good = "0193eeee-0000-7000-8000-000000000001";
    let bad = "0193eeee-0000-7000-8000-000000000002";
    let database = |id, verifier| database(id, verifier, S3_SECRET, ENC_KEY);
    cp.set_instances(&node, vec![database(good, &verifier), database(bad, BAD_VERIFIER)]);
    let b = eventually("invalid database failed", WAIT, || {
        reported_instance(&cp, &node, bad).filter(|i| i["state"] == "failed")
    })
    .await;
    assert!(b["message"].as_str().is_some_and(|m| m.starts_with("invalid_spec")), "{b}");
    // The valid one is supervised (as an unprivileged test process it cannot
    // hand its volume to uid 999, so it ends up failed or keeps retrying).
    eventually("database reported", WAIT, || {
        reported_instance(&cp, &node, good).filter(|i| i["state"] != "pending" && i["state"] != "pulling")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);

    let desired = config.state_dir.join("desired.json");
    assert_eq!(mode(&desired), 0o600);
    let cached = std::fs::read_to_string(&desired).unwrap_or_default();
    assert!(cached.contains(S3_SECRET), "the test secrets reached the agent");

    let mut haystacks = vec![
        ("logs".to_owned(), common::captured_logs()),
        ("report".to_owned(), cp.node(&node).and_then(|n| n.last_report).map(|r| r.to_string()).unwrap_or_default()),
    ];
    for dir in [&config.state_dir, &config.run_dir, &config.log_dir] {
        for entry in walk(dir) {
            if entry != desired {
                let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap_or_default()).into_owned();
                haystacks.push((entry.to_string_lossy().into_owned(), text));
            }
        }
    }
    assert!(haystacks[0].1.contains(good), "logs were captured");
    for (name, text) in &haystacks {
        for secret in
            [SERVER_KEY, STORED_KEY, verifier.as_str(), S3_SECRET, ENC_KEY, "leaktest-invalid-verifier-marker"]
        {
            assert!(!text.contains(secret), "{name} contains a secret");
        }
    }
}

const APP_SECRET: &str = "postgres://app:leaktest-app-Pa55w0rd@db.oxarium.internal/app";
const APP_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.bGVha3Rlc3QtcHVsbC10b2tlbg.c2lnbmF0dXJl";

fn app_image(digest_char: char) -> String {
    format!("registry.example.com/p4k9x2m7qa/api@sha256:{}", digest_char.to_string().repeat(64))
}

/// A tenant app instance without ports (a worker): the fake network has no
/// instance to probe.
fn app_instance(id: &str, generation: u64, extra: Value) -> Value {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apps_volume_is_reported_and_deleted_only_when_nothing_has_it() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let (app, volume) = ("0193ffff-0000-7000-8000-000000000201", "0193ffff-3333-7000-8000-000000000001");
    let directory = config.storage_dir.join(volume);
    let delete = |n: u8| {
        let id = format!("0193ffff-4444-7000-8000-00000000000{n}");
        cp.set_operations(&node, vec![json!({ "id": id, "kind": "volume.delete", "params": { "volume_id": volume } })]);
        id
    };
    cp.set_instances(&node, vec![app_instance(app, 1, json!({ "volumes": [{ "id": volume, "path": "/data" }] }))]);
    eventually("the app runs", WAIT, || (runtime.running().len() == 1).then_some(())).await;
    std::fs::create_dir_all(directory.join("data")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(directory.join("data/row"), vec![7u8; 50_000]).unwrap_or_else(|e| panic!("{e}"));
    let id = delete(1);
    let refused =
        eventually("refused", WAIT, || reported_operation(&cp, &node, &id).filter(|o| o["state"] == "failed")).await;
    assert_eq!(refused["message"], "volume_attached");
    assert!(directory.join("data/row").exists());

    // Measured when an agent starts, then every minute.
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    let agent = start_agent(&config, &runtime, &network);
    let reported = || {
        let report = cp.node(&node)?.last_report?;
        report["volumes"].as_array()?.iter().find(|v| v["id"] == volume).cloned()
    };
    let v = eventually("reported", WAIT, || reported().filter(|v| v["instance_id"] == app)).await;
    assert_eq!((v["driver"].as_str(), &v["quota_bytes"]), (Some("dir"), &Value::Null));
    assert!(v["bytes_used"].as_u64() >= Some(50_000), "{v}");

    cp.set_instances(&node, vec![]);
    eventually("the app is gone", WAIT, || runtime.containers().is_empty().then_some(())).await;
    let id = delete(2);
    eventually("deleted", WAIT, || reported_operation(&cp, &node, &id).filter(|o| o["state"] == "succeeded")).await;
    assert!(!directory.exists());
    eventually("not reported any more", WAIT, || reported().is_none().then_some(())).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// The state is one document for the whole server: where it grows long, everybody's changes must still arrive, and
/// after a restart of the server without its console everybody's apps start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_of_more_than_a_mebibyte_is_taken_and_kept() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    // 240 KiB of variables each, less than what one app may have.
    let variables: serde_json::Map<String, Value> =
        (0..8).map(|n| (format!("LONG_{n}"), Value::from("x".repeat(30 * 1024)))).collect();
    let apps: Vec<Value> = (1..=6)
        .map(|n| {
            app_instance(&format!("0193ffff-0000-7000-8000-00000000010{n}"), 1, json!({ "secret_env": variables }))
        })
        .collect();
    assert!(serde_json::to_vec(&apps).is_ok_and(|text| text.len() > 1024 * 1024));
    cp.set_instances(&node, apps);
    eventually("every app runs", WAIT, || (runtime.running().len() == 6).then_some(())).await;

    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    cp.shutdown().await;
    let runtime = Arc::new(FakeRuntime::default());
    let agent = start_agent(&config, &runtime, &network);
    eventually("every app runs again", WAIT, || (runtime.running().len() == 6).then_some(())).await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// What the files of an app hold is on the disk only sealed, and there again when a server starts without its
/// console.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_of_an_app_are_sealed_on_disk_and_come_back_offline() {
    const CONTENT: &str = "password = leaktest-in-a-file";
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let id = "0193ffff-0000-7000-8000-000000000201";
    let encoded = data_encoding::BASE64.encode(CONTENT.as_bytes());
    let files = json!([{ "path": "/etc/app.conf", "content": encoded, "mode": "0400" }]);
    let folders = json!([{ "path": "/etc/app", "files": [{ "path": "own.conf", "content": encoded }] }]);
    let refused = json!([{ "path": "/etc/app.conf", "content": "leaktest-in-a-file, not base64" }]);
    cp.set_instances(
        &node,
        vec![
            app_instance(id, 1, json!({ "files": files, "folders": folders })),
            app_instance("0193ffff-0000-7000-8000-000000000202", 1, json!({ "files": refused })),
        ],
    );
    let file = config.run_dir.join(format!("instances/i-{id}-g1/files/0"));
    let written = || std::fs::read_to_string(&file).ok().filter(|text| text == CONTENT).map(drop);
    eventually("the app runs with its file", WAIT, || {
        reported_instance(&cp, &node, id).filter(|i| i["state"] == "running").and(written())
    })
    .await;
    assert_eq!(mode(&file), 0o400);
    eventually("the other one is refused", WAIT, || {
        reported_instance(&cp, &node, "0193ffff-0000-7000-8000-000000000202").filter(|i| i["state"] == "failed")
    })
    .await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);

    let report = cp.node(&node).and_then(|n| n.last_report).map(|r| r.to_string()).unwrap_or_default();
    let mut texts = vec![("logs".to_owned(), common::captured_logs()), ("report".to_owned(), report)];
    for dir in [&config.state_dir, &config.log_dir] {
        for entry in walk(dir) {
            let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap_or_default()).into_owned();
            texts.push((entry.to_string_lossy().into_owned(), text));
        }
    }
    assert!(texts.iter().any(|(name, text)| name.ends_with("desired.json") && text.contains("/etc/app.conf")));
    for (name, text) in &texts {
        assert!(!text.contains("leaktest-in-a-file") && !text.contains(&encoded), "{name} tells what the file holds");
    }

    cp.shutdown().await;
    std::fs::remove_dir_all(&config.run_dir).unwrap_or_else(|e| panic!("{e}"));
    let runtime = Arc::new(FakeRuntime::default());
    let agent = start_agent(&config, &runtime, &network);
    eventually("the app runs with its file again", WAIT, || (runtime.running().len() == 1).then(written).flatten())
        .await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// The instances of a stack have the names of all of it in their hosts files. A name that two versions of a service
/// have leads to the one that is ready, and an agent that restarts leaves all of it as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stack_finds_its_own_by_name() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let id = |n: u8| format!("0193ffff-0000-7000-8000-0000000003{n:02}");
    let member = |n: u8, stack: &str, name: &str| {
        let stack = json!({ "id": stack, "names": [name, format!("app_{name}")] });
        app_instance(&id(n), 1, json!({ "stack": stack, "hosts": { "cache": "10.90.0.3" } }))
    };
    let all = vec![member(1, "one", "web"), member(2, "one", "db"), member(3, "two", "db"), member(4, "one", "cache")];
    cp.set_instances(&node, all.clone());
    let address = |n: u8| {
        let reported = reported_instance(&cp, &node, &id(n)).filter(|i| i["state"] == "running")?;
        reported["address"].as_str().map(str::to_owned)
    };
    let [web, db, other, cache] =
        eventually("all of them run", WAIT, || Some([address(1)?, address(2)?, address(3)?, address(4)?])).await;
    let file = |n: u8| config.run_dir.join(format!("instances/i-{}-g1/hosts", id(n)));
    let hosts = |n: u8| {
        let text = std::fs::read_to_string(file(n)).unwrap_or_default();
        let lines = text.lines().filter_map(|line| line.split_once('\t'));
        lines.map(|(ip, name)| (name.to_owned(), ip.to_owned())).collect::<HashMap<_, _>>()
    };
    let router = "10.90.0.3".to_owned();
    for n in [1, 2] {
        let names = hosts(n);
        for (name, address) in
            [("web", &web), ("app_web", &web), ("db", &db), ("app_db", &db), ("cache", &router), ("app_cache", &cache)]
        {
            assert_eq!(names.get(name), Some(address), "{name} in {names:?}");
        }
    }
    let names = hosts(3);
    assert_eq!((names.get("db"), names.get("web")), (Some(&other), None), "a stack of its own: {names:?}");
    let stacks = |rules: InstanceRules| rules.apps.into_iter().filter_map(|a| a.stack).collect::<Vec<_>>();
    assert_eq!(network.rules().map(stacks).map(|s| s.len()), Some(4));

    // A new version of the database is there, and not ready: nothing listens on its port.
    let mut next = member(5, "one", "db");
    next["spec"]["ports"] = json!([{ "name": "main", "container_port": 5432, "protocol": "tcp" }]);
    let both = |next: &Value| all.iter().cloned().chain([next.clone()]).collect::<Vec<_>>();
    cp.set_instances(&node, both(&next));
    eventually("the new version starts", WAIT, || {
        reported_instance(&cp, &node, &id(5)).filter(|i| i["state"] == "starting" && i["address"].is_string())
    })
    .await;
    assert_eq!(hosts(1).get("db"), Some(&db));
    // Without a port it is ready once it runs.
    next["generation"] = json!(2);
    next["spec"]["ports"] = json!([]);
    cp.set_instances(&node, both(&next));
    let new = eventually("the new version is ready", WAIT, || address(5)).await;
    eventually("the name moves in place", WAIT, || (hosts(1).get("db") == Some(&new)).then_some(())).await;
    assert_eq!(hosts(2).get("db"), Some(&db), "its own name leads to itself");

    let before = [1, 2, 3, 4].map(|n| (hosts(n), std::fs::metadata(file(n)).and_then(|m| m.modified()).ok()));
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    let reports = cp.node(&node).map_or(0, |n| n.reports);
    let agent = start_agent(&config, &runtime, &network);
    eventually("reports after the restart", WAIT, || cp.node(&node).filter(|n| n.reports > reports + 1)).await;
    let after = [1, 2, 3, 4].map(|n| (hosts(n), std::fs::metadata(file(n)).and_then(|m| m.modified()).ok()));
    assert_eq!(after, before);
    assert!(runtime.running().iter().all(|c| c.starts == 1), "no app was started again");
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// The routers have heard that an instance is gone before another one gets its address, also when the agent restarted
/// in between. An instance that starts again keeps its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_goes_to_no_other_instance_for_a_while() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let network = Arc::new(FakeNetwork::default());
    let mut agent = start_agent(&config, &runtime, &network);
    let id = |n: u32| format!("0193ffff-0000-7000-8000-00000000020{n}");
    let address = |id: &str| {
        let report = reported_instance(&cp, &node, id).filter(|i| i["state"] == "running")?;
        report["address"].as_str().map(str::to_owned)
    };

    let mut seen: Vec<String> = Vec::new();
    for n in 1..=3 {
        cp.set_instances(&node, Vec::new());
        eventually("the one before is gone", WAIT, || {
            let rules = network.rules().map_or(0, |r| r.apps.len());
            (runtime.containers().is_empty() && rules == 0).then_some(())
        })
        .await;
        if n == 3 {
            assert_eq!(stop_agent(agent).await, Exit::Shutdown);
            agent = start_agent(&config, &runtime, &network);
        }
        cp.set_instances(&node, vec![if n == 2 { instance(&id(n), 1) } else { app_instance(&id(n), 1, json!({})) }]);
        let given = eventually("the next one runs", WAIT, || address(&id(n))).await;
        assert!(!seen.contains(&given), "{given} again after {seen:?}");
        seen.push(given);
    }

    // The server lost its containers.
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
    let runtime = Arc::new(FakeRuntime::default());
    let agent = start_agent(&config, &runtime, &network);
    let (container, _) = eventually("it runs again", WAIT, || {
        runtime.container(&id(3)).filter(|(container, _)| runtime.task_running(container))
    })
    .await;
    assert_eq!(network.attached().get(&container).map(ToString::to_string), seen.pop());
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_instances_report_run_prune_and_keep_their_secrets() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    runtime.require_token(&app_image('a'), APP_TOKEN);
    let network = Arc::new(FakeNetwork::default());
    let agent = start_agent(&config, &runtime, &network);

    let worker = "0193ffff-0000-7000-8000-000000000001";
    let cron = "0193ffff-0000-7000-8000-000000000002";
    let build = "0193ffff-0000-7000-8000-000000000003";
    let bad = "0193ffff-0000-7000-8000-000000000004";
    let plain = "0193ffff-0000-7000-8000-000000000005";
    // 03:17 on 1 January: a schedule that is not due while the test runs.
    let job =
        app_instance(cron, 1, json!({ "schedule": { "cron": "17 3 1 1 *", "timeout_s": 60 }, "isolation": null }));
    let mut other_kind = app_instance(build, 1, json!({}));
    other_kind["kind"] = json!("function");
    let invalid = app_instance(bad, 1, json!({ "secret_env": { "BAD KEY": "leaktest-invalid-app-marker" } }));
    // Two more images arrive with plain instances that are then removed.
    let mut first = instance(plain, 1);
    first["spec"]["image"] = json!(app_image('c'));
    let mut second = instance("0193ffff-0000-7000-8000-000000000006", 1);
    second["spec"]["image"] = json!(app_image('d'));
    // A build instance (the spec of the contract's example).
    let building = "0193ffff-0000-7000-8000-000000000007";
    let build_instance = json!({
        "id": building, "generation": 1, "kind": "build", "desired_state": "running",
        "spec": {
            // An image the plain instance below brings too (pruned later).
            "image": app_image('c'),
            "deployment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000003",
            "source": { "type": "archive", "url": "https://bucket.example.com/src.tar.zst?sig=leaktest-source-url",
                        "sha256": "c".repeat(64) },
            "services": [ { "name": "web", "root": ".", "builder": "auto", "repository": "registry.example.com/p/web" } ],
            "build_env": { "SENTRY_AUTH_TOKEN": "leaktest-build-env-value" },
            "push": { "registry": "registry.example.com", "repository_prefix": "registry.example.com/p",
                      "username": "oxa-build", "token": "leaktest-push-token" },
            "cache": true, "static_base": null,
            "artifacts_url": "https://bucket.example.com/artifacts?sig=leaktest-artifacts-url",
            "max_image_bytes": 1_073_741_824u64,
            "resources": { "cpu_millis": 1000, "memory_bytes": 402_653_184u64, "disk_bytes": 2_147_483_648u64, "pids": 512 },
            "weights": { "cpu": 10, "io": 10 }, "timeout_s": 900
        }
    });
    cp.set_instances(
        &node,
        vec![app_instance(worker, 1, json!({})), job.clone(), other_kind, invalid, first, second, build_instance],
    );

    // The worker runs and reports the app block; its secret is in the
    // container's environment, its image was pulled with the token.
    let w = eventually("worker running", WAIT, || {
        reported_instance(&cp, &node, worker).filter(|i| i["state"] == "running")
    })
    .await;
    assert!(w["app"].is_object(), "{w}");
    assert_eq!((w["app"]["connections"].as_u64(), w["app"]["last_exit"].is_null()), (Some(0), true));
    assert!(w["app"].get("runs").is_none(), "runs are reported for cron instances only: {w}");
    let (_, container) = runtime.container(worker).unwrap_or_else(|| panic!("no container"));
    assert_eq!(container.secret_env.get("DATABASE_URL").map(String::as_str), Some(APP_SECRET));
    assert!(
        runtime.pull_auth().iter().any(|(_, registry, token)| registry == "registry.example.com" && token == APP_TOKEN)
    );

    // Its isolation rules are applied with its address.
    let rules = network.rules().unwrap_or_else(|| panic!("no rules"));
    let of_apps: Vec<_> = rules.apps.iter().filter(|a| a.group != "build").collect();
    assert_eq!(of_apps.len(), 1, "the cron instance asked for none: {:?}", rules.apps);
    assert_eq!(Some(of_apps[0].address.to_string()), w["address"].as_str().map(str::to_owned));
    assert_eq!(of_apps[0].group, "0193aaaa-bbbb-7ccc-8ddd-000000000002");
    assert_eq!(of_apps[0].egress_routers, vec![Ipv4Addr::new(10, 90, 0, 3)]);

    // A cron instance between runs is `running` with no container; a kind
    // or a field the agent does not know fails alone.
    let c = eventually("cron armed", WAIT, || reported_instance(&cp, &node, cron).filter(|i| i["state"] == "running"))
        .await;
    assert_eq!(c["app"]["runs"], json!([]));
    assert!(runtime.container(cron).is_none());
    let b = reported_instance(&cp, &node, build).unwrap_or_default();
    assert_eq!((b["state"].as_str(), b["message"].as_str()), (Some("failed"), Some("unsupported_kind")));
    // The build runs with its profile and reports the `build` block, then
    // how it ended; none of its secret fields is logged or reported.
    let b = eventually("build running", WAIT, || {
        reported_instance(&cp, &node, building).filter(|i| i["state"] == "running")
    })
    .await;
    assert_eq!(
        b["build"],
        json!({ "phase": null, "current_service": null, "services": [], "failure": null, "failure_detail": null })
    );
    let (build_cid, build_container) = runtime.container(building).unwrap_or_else(|| panic!("no build container"));
    assert_eq!((build_container.user, build_container.pids_limit), (Some((0, 0)), 512));
    assert!(build_container.builder.is_some());
    std::fs::write(
        build_container.mounts[0].source.join("status.json"),
        r#"{"phase":"pushing","current_service":"web","services":[],"failure":null}"#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    runtime.crash(&build_cid, 0);
    let b = eventually("build stopped", WAIT, || {
        reported_instance(&cp, &node, building).filter(|i| i["state"] == "stopped")
    })
    .await;
    assert_eq!((b["app"]["exit_code"].as_u64(), b["build"]["phase"].as_str()), (Some(0), Some("done")));
    assert!(b["build"]["failure"].is_null(), "{b}");
    let rules = network.rules().unwrap_or_else(|| panic!("no rules"));
    assert!(
        rules.apps.iter().any(|a| a.group == "build" && a.egress_routers.is_empty() && a.ingress_from.is_empty()),
        "{:?}",
        rules.apps
    );
    let i = reported_instance(&cp, &node, bad).unwrap_or_default();
    assert!(i["message"].as_str().is_some_and(|m| m.starts_with("invalid_spec")), "{i}");

    // instance.run starts a run now; a second one while it runs does not.
    let run = |n: u32, target: &str| json!({ "id": format!("0193ffff-1111-7000-8000-00000000000{n}"), "kind": "instance.run", "params": { "instance_id": target } });
    cp.set_operations(&node, vec![run(1, cron)]);
    let done = eventually("run started", WAIT, || {
        reported_operation(&cp, &node, "0193ffff-1111-7000-8000-000000000001").filter(|o| o["state"] == "succeeded")
    })
    .await;
    assert_eq!(done["result"], json!({ "started": true }));
    let (cid, _) = eventually("run container", WAIT, || runtime.container(cron)).await;
    cp.set_operations(&node, vec![run(1, cron), run(2, cron), run(3, worker)]);
    let again = eventually("second run refused", WAIT, || {
        reported_operation(&cp, &node, "0193ffff-1111-7000-8000-000000000002").filter(|o| o["state"] == "succeeded")
    })
    .await;
    assert_eq!(again["result"], json!({ "started": false }));
    let not_cron = eventually("run of a service fails", WAIT, || {
        reported_operation(&cp, &node, "0193ffff-1111-7000-8000-000000000003").filter(|o| o["state"] == "failed")
    })
    .await;
    assert_eq!(not_cron["message"], "not_a_cron_instance");
    assert_eq!(runtime.containers().iter().filter(|c| c.key.instance_id == cron).map(|c| c.starts).sum::<u32>(), 1);

    // The run ends: reported once as succeeded, then (accepted) no more.
    runtime.crash(&cid, 0);
    let ended = eventually("run reported", WAIT, || {
        reported_instance(&cp, &node, cron).filter(|i| i["app"]["runs"][0]["state"] == "succeeded")
    })
    .await;
    assert_eq!(ended["app"]["runs"][0]["exit_code"], 0);
    assert!(ended["app"]["runs"][0]["started_at"].is_string() && ended["app"]["runs"][0]["finished_at"].is_string());
    assert_eq!(ended["state"], "running");
    eventually("run acknowledged", WAIT, || {
        reported_instance(&cp, &node, cron).filter(|i| i["app"]["runs"] == json!([]))
    })
    .await;

    // image.prune: images nothing uses go, except the digests to keep.
    cp.set_instances(&node, vec![app_instance(worker, 1, json!({})), job]);
    eventually("plain instances removed", WAIT, || (runtime.containers().len() == 2).then_some(())).await;
    assert!(runtime.images().contains(&app_image('c')) && runtime.images().contains(&app_image('d')));
    let prune = json!({ "id": "0193ffff-2222-7000-8000-000000000001", "kind": "image.prune",
                        "params": { "keep": [format!("sha256:{}", "d".repeat(64))] } });
    cp.set_operations(&node, vec![prune]);
    let pruned = eventually("images pruned", WAIT, || {
        reported_operation(&cp, &node, "0193ffff-2222-7000-8000-000000000001").filter(|o| o["state"] == "succeeded")
    })
    .await;
    assert_eq!(pruned["result"], json!({ "bytes_freed": 1_048_576 }));
    let images = runtime.images();
    assert!(!images.contains(&app_image('c')), "unused and not kept");
    assert!(images.contains(&app_image('d')), "kept by digest");
    assert!(images.contains(&app_image('a')), "in use");

    // Removed from the desired state: containers and rules go.
    cp.set_instances(&node, vec![]);
    eventually("apps removed", WAIT, || {
        (runtime.containers().is_empty() && network.rules().is_some_and(|r| r.apps.is_empty())).then_some(())
    })
    .await;
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);

    // The secrets are in the cached desired state (0600) and nowhere else.
    let desired = config.state_dir.join("desired.json");
    assert_eq!(mode(&desired), 0o600);
    let mut haystacks = vec![
        ("logs".to_owned(), common::captured_logs()),
        ("report".to_owned(), cp.node(&node).and_then(|n| n.last_report).map(|r| r.to_string()).unwrap_or_default()),
    ];
    for dir in [&config.state_dir, &config.run_dir, &config.log_dir] {
        for entry in walk(dir) {
            if entry != desired {
                let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap_or_default()).into_owned();
                haystacks.push((entry.to_string_lossy().into_owned(), text));
            }
        }
    }
    assert!(haystacks[0].1.contains(worker), "logs were captured");
    for (name, text) in &haystacks {
        for secret in [APP_SECRET, "leaktest-app-Pa55w0rd", APP_TOKEN, "leaktest-invalid-app-marker"] {
            assert!(!text.contains(secret), "{name} contains a secret");
        }
        // The spec of a build is in the file the builder reads (0400, in
        // the run directory) while the instance exists.
        for secret in
            ["leaktest-source-url", "leaktest-build-env-value", "leaktest-push-token", "leaktest-artifacts-url"]
        {
            assert!(name.ends_with("/spec.json") || !text.contains(secret), "{name} contains a build secret");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_build_leaves_behind_is_there_before_the_build_is_done() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = control_plane(&tmp.path().join("cp.json"), 0, Duration::from_secs(3600)).await;
    let config = node_config(&tmp.path().join("n"));
    let node = join_node(&cp, &config).await;
    let runtime = Arc::new(FakeRuntime::default());
    let agent = start_agent(&config, &runtime, &Arc::new(FakeNetwork::default()));
    let build =
        |n: u8| (format!("0193ffff-0000-7000-8000-0000000000b{n}"), format!("0193dddd-0000-7000-8000-0000000000d{n}"));
    let instance = |n: u8| {
        let (id, deployment) = build(n);
        json!({ "id": id, "generation": 1, "kind": "build", "desired_state": "running", "spec": {
            "image": app_image('c'), "deployment_id": deployment,
            "source": { "type": "git", "clone_url": "https://git.example.com/ayu/app.git" },
            "services": [], "build_env": {},
            "push": { "registry": "registry.example.com", "repository_prefix": "registry.example.com/p",
                      "username": "oxa-build", "token": "push-token" },
            "cache": true, "static_base": null, "max_image_bytes": 1_073_741_824u64,
            "resources": { "cpu_millis": 1000, "memory_bytes": 402_653_184u64, "disk_bytes": 2_147_483_648u64, "pids": 512 },
            "weights": { "cpu": 10, "io": 10 }, "timeout_s": 900 } })
    };
    // Its builder leaves this much behind and ends well.
    let leaves = async |n: u8, bytes: usize| {
        let (id, _) = build(n);
        // Not only made: before its start the agent writes down that it has started it.
        let runs = || runtime.container(&id).filter(|(container, _)| runtime.task_running(container));
        let (container, spec) = eventually("the builder runs", WAIT, runs).await;
        let dir = &spec.mounts[0].source;
        std::fs::write(dir.join("artifacts.tar.zst"), vec![n; bytes]).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("status.json"), r#"{"phase":"done"}"#).unwrap_or_else(|e| panic!("{e}"));
        runtime.crash(&container, 0);
        let ended = || reported_instance(&cp, &node, &id).filter(|i| i["state"] == "stopped");
        eventually("the end of the build", WAIT, ended).await["build"].clone()
    };

    // As much as there may be. The control plane is busy at first.
    cp.refuse_artifacts(&[503, 502]);
    cp.set_instances(&node, vec![instance(1)]);
    let report = leaves(1, 2 << 20).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("done"), &Value::Null), "{report}");
    assert_eq!(cp.artifacts(&build(1).1).map(|there| (there.len(), there[0])), Some((2 << 20, 1)));

    // One byte more is not even sent.
    cp.set_instances(&node, vec![instance(2)]);
    let report = leaves(2, (2 << 20) + 1).await;
    assert_eq!(report["failure"], "build_failed", "{report}");
    assert_eq!(cp.artifacts(&build(2).1), None);
    assert_eq!(stop_agent(agent).await, Exit::Shutdown);
}

/// Regular files under `dir` (no symlinks followed).
fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(t) if t.is_file() => files.push(entry.path()),
                _ => {}
            }
        }
    }
    files
}
