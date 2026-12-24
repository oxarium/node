//! Instance logs end to end against the fake control plane: chunks are
//! requested, uploaded to storage and confirmed in a report; they wait on the
//! node while storage is down, and not when there is none; the live tail
//! streams lines while `log_tails` lists the instance; an agent restart
//! neither loses nor repeats lines; nothing of the lines reaches the agent's
//! own log.

mod common;

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{FakeNetwork, FakeRuntime, eventually};
use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::daemon::run_with;
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(30);
const INSTANCE: &str = "0193e2e0-0000-7000-8000-0000000000a1";
const STRANGER: &str = "0193e2e0-0000-7000-8000-0000000000ff";
const MARKER: &str = "TOPSECRET-app-output-4f1c";

struct Agent {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

fn start_agent(config: &Config, runtime: &Arc<FakeRuntime>, network: &Arc<FakeNetwork>) -> Agent {
    let state = StateDir::open(&config.state_dir).unwrap_or_else(|e| panic!("{e}"));
    let wg = state.read_limited(&state.wireguard_key_path(), 4096).unwrap_or_default();
    let wg = WireguardKey::from_base64(String::from_utf8_lossy(&wg).trim()).unwrap_or_else(|e| panic!("{e}"));
    let (stop, stop_rx) = oneshot::channel::<()>();
    let (config, runtime, network) = (config.clone(), runtime.clone(), network.clone());
    let task = tokio::spawn(async move {
        let result = run_with(config, state, runtime, network, wg.public_bytes(), async {
            let _ = stop_rx.await;
        })
        .await;
        assert!(result.is_ok(), "{result:?}");
    });
    Agent { stop, task }
}

async fn stop_agent(agent: Agent) {
    let _ = agent.stop.send(());
    agent.task.await.unwrap_or_else(|e| panic!("{e}"));
}

fn append(path: &Path, text: &str) {
    let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap_or_else(|e| panic!("{e}"));
    file.write_all(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
}

fn files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

fn texts(lines: &[Value]) -> Vec<(String, String)> {
    lines
        .iter()
        .map(|l| (l["stream"].as_str().unwrap_or("").to_owned(), l["line"].as_str().unwrap_or("").to_owned()))
        .collect()
}

fn chunks_of(cp: &Handle, instance: &str, state: &str) -> Vec<Value> {
    cp.log_chunks().into_iter().filter(|c| c["instance_id"] == instance && c["state"] == state).collect()
}

fn in_tail(cp: &Handle, text: &str) -> Option<Value> {
    cp.log_tail_lines().into_iter().find(|l| l["line"] == text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunks_are_uploaded_and_confirmed_and_lines_are_tailed() {
    common::init_logs();
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cp = oxarium_fakecp::start(Options {
        agent_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        admin_bind: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        report_interval_seconds: 1,
        ..Default::default()
    })
    .await
    .unwrap_or_else(|e| panic!("fake control plane: {e}"));
    let storage = cp.admin_addr.unwrap_or_else(|| panic!("no admin listener"));
    let dir = tmp.path().join("node");
    let config = Config {
        state_dir: dir.join("state"),
        run_dir: dir.join("run"),
        log_dir: dir.join("log"),
        disk_path: dir.clone(),
        advertise_address: Some(Ipv4Addr::LOCALHOST.into()),
        resync_interval: Duration::from_millis(500),
        storage_dir: dir.join("volumes"),
        wake_port: 0,
        log_chunk_seconds: 1,
        insecure_upload_hosts: vec![storage.to_string()],
        ..Config::default()
    };
    let token = cp.create_token("compute", 900);
    let server = format!("https://127.0.0.1:{}", cp.agent_addr.port());
    let node = join(&config, JoinArgs { server, token, ca_pin: cp.ca_pin.clone() })
        .await
        .unwrap_or_else(|e| panic!("join: {e}"))
        .node_id;
    let (runtime, network) = (Arc::new(FakeRuntime::default()), Arc::new(FakeNetwork::default()));
    let agent = start_agent(&config, &runtime, &network);

    cp.set_instances(
        &node,
        vec![json!({
            "id": INSTANCE, "generation": 1, "kind": "container", "desired_state": "running",
            "spec": {
                "image": "docker.io/traefik/whoami:v1.10",
                "resources": { "cpu_millis": 100, "memory_bytes": 33554432 },
                "ports": [], "sandbox": "runc", "health": null
            }
        })],
    );
    eventually("instance running", WAIT, || runtime.running().first().map(|_| ())).await;
    let cid = format!("i-{INSTANCE}-g1");
    let stdout = config.log_dir.join(format!("{cid}.stdout.log"));
    let stderr = config.log_dir.join(format!("{cid}.stderr.log"));
    let chunk_dir = config.state_dir.join("logs").join("chunks");
    // The daemon's entry point creates it; `run_with` is entered below it.
    std::fs::create_dir_all(&config.log_dir).unwrap_or_else(|e| panic!("{e}"));

    // 1. Output becomes a chunk in storage, confirmed by a report.
    append(&stdout, &format!("listening on :8080\n{MARKER}\n"));
    append(&stderr, "warning: something\n");
    eventually("chunk confirmed", WAIT, || {
        let lines = cp.log_lines(INSTANCE).ok()?;
        (lines.len() == 3 && chunks_of(&cp, INSTANCE, "confirmed").len() == cp.log_chunks().len()).then_some(())
    })
    .await;
    let mut got = texts(&cp.log_lines(INSTANCE).unwrap_or_default());
    got.sort();
    assert_eq!(
        got,
        [
            ("stderr".to_owned(), "warning: something".to_owned()),
            ("stdout".to_owned(), MARKER.to_owned()),
            ("stdout".to_owned(), "listening on :8080".to_owned()),
        ]
    );
    let chunk = &cp.log_chunks()[0];
    assert_eq!(chunk["node_id"], node.as_str());
    assert_eq!(chunk["bytes"], chunk["stored_bytes"], "the announced size is the stored size");
    assert_eq!(chunk["dropped_lines"], 0);
    // Confirmed chunks leave the node.
    eventually("chunk removed from the node", WAIT, || files(&chunk_dir).is_empty().then_some(())).await;

    // 2. A chunk the control plane refuses for good is dropped, not retried.
    let requests = cp.log_stats()["chunk_requests"].as_u64().unwrap_or(0);
    append(&config.log_dir.join(format!("i-{STRANGER}-g1.stdout.log")), "nobody asked\n");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(files(&chunk_dir).is_empty(), "{:?}", files(&chunk_dir));
    assert!(cp.log_chunks().iter().all(|c| c["instance_id"] != STRANGER));
    assert_eq!(cp.log_stats()["chunk_requests"].as_u64(), Some(requests));

    // 3. Storage is down: chunks wait on the node and are asked for again.
    cp.set_log_storage_available(false);
    append(&stdout, "while storage is down\n");
    eventually("upload attempted twice", WAIT, || (chunks_of(&cp, INSTANCE, "requested").len() >= 2).then_some(()))
        .await;
    assert_eq!(files(&chunk_dir).len(), 2, "the chunk and its meta wait on disk");
    assert_eq!(cp.log_lines(INSTANCE).map(|l| l.len()).unwrap_or(0), 3);
    cp.set_log_storage_available(true);
    eventually("chunk uploaded after the outage", WAIT, || {
        (cp.log_lines(INSTANCE).ok()?.len() == 4 && files(&chunk_dir).is_empty()).then_some(())
    })
    .await;

    // A control plane without any log storage: nothing waits on the node.
    cp.set_log_storage_configured(false);
    append(&stdout, "nobody keeps this\n");
    eventually("a chunk refused and dropped", WAIT, || {
        (cp.log_stats()["refused"].as_u64() >= Some(1) && files(&chunk_dir).is_empty()).then_some(())
    })
    .await;
    // One that comes later gets the next lines.
    cp.set_log_storage_configured(true);

    // 4. Live tail: lines arrive within the request, not at its end.
    let until = (OffsetDateTime::now_utc() + Duration::from_secs(120))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    cp.set_log_tails(&node, vec![json!({ "instance_id": INSTANCE, "until": until })]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    append(&stdout, "live one\n");
    let first = eventually("first tailed line", WAIT, || in_tail(&cp, "live one")).await;
    assert_eq!(first["instance_id"], INSTANCE);
    assert_eq!(first["stream"], "stdout");
    assert_eq!(first["ts"].as_str().map(str::len), Some(30));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    append(&stderr, "live two\n");
    let second = eventually("second tailed line", WAIT, || in_tail(&cp, "live two")).await;
    assert_eq!(second["request"], first["request"], "one request carries both");
    let gap = second["received_ms"].as_u64().unwrap_or(0).saturating_sub(first["received_ms"].as_u64().unwrap_or(0));
    assert!(gap >= 1000, "lines are flushed as they appear ({gap} ms apart)");
    // A tail whose time has passed, and no tail at all: nothing is posted.
    cp.set_log_tails(&node, vec![json!({ "instance_id": INSTANCE, "until": "2020-01-01T00:00:00Z" })]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    append(&stdout, "not tailed\n");
    cp.set_log_tails(&node, vec![]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    append(&stdout, "not tailed either\n");
    // Tailed lines are in the chunks as well.
    eventually("everything in chunks", WAIT, || (cp.log_lines(INSTANCE).ok()?.len() == 8).then_some(())).await;
    assert!(in_tail(&cp, "not tailed").is_none() && in_tail(&cp, "not tailed either").is_none());
    assert_eq!(cp.log_tail_lines().len(), 2);

    // 5. An agent restart: what was written meanwhile arrives, once.
    stop_agent(agent).await;
    append(&stdout, "written while the agent was down\n");
    let agent = start_agent(&config, &runtime, &network);
    eventually("line from the downtime", WAIT, || (cp.log_lines(INSTANCE).ok()?.len() == 9).then_some(())).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let all = texts(&cp.log_lines(INSTANCE).unwrap_or_default());
    assert_eq!(all.len(), 9, "{all:?}");
    assert_eq!(all.iter().filter(|(_, l)| l == "listening on :8080").count(), 1);
    assert_eq!(all[8].1, "written while the agent was down");
    cp.set_instances(&node, vec![]);
    eventually("container removed", WAIT, || runtime.containers().is_empty().then_some(())).await;
    stop_agent(agent).await;

    // The agent's own log never quotes instance output.
    let logged = common::captured_logs();
    assert!(logged.contains(INSTANCE), "logs were captured");
    assert!(
        !logged.contains(MARKER) && !logged.contains("X-Fake-Signature"),
        "instance output or an upload URL was logged"
    );
    cp.shutdown().await;
}
