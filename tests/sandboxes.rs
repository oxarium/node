//! Sandboxes by the whole agent: from the entry that asks for one to the last that is said of it, also when the agent, the
//! control plane or the firewall is not there for a while. In memory: the runtime and the network. The program in each
//! sandbox is the real one, as a process of this machine (`sandboxes_gvisor.rs` has it in gVisor).

#[path = "sandboxes/commands.rs"]
mod commands;
mod common;
#[path = "sandboxes/files.rs"]
mod files;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use common::{FakeContainer, FakeNetwork, FakeRuntime, eventually};
use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::daemon::run_with;
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::runtime::{Fetched, WorkloadKind};
use oxarium_node::state::StateDir;
use oxarium_node::validate::Sandbox;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, sleep_until};

const WAIT: Duration = Duration::from_secs(60);
const MIB: u64 = 1 << 20;
/// What all sandboxes may hold together.
const TOGETHER: u64 = 400 * MIB;
const IMAGE: &str =
    "registry.example.com/python@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN: &str = "what-its-image-is-fetched-with";
const SECRET: &str = "a-word-of-its-owner";
const APP: &str = "0193ffff-0000-7000-8000-000000000301";

fn ok<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
    result.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

fn id(n: u8) -> String {
    format!("0193eeee-0000-7000-8000-0000000000{n:02}")
}

/// Its container.
fn name(n: u8) -> String {
    format!("s-{}", id(n))
}

fn stopped(mut entry: Value) -> Value {
    entry["desired_state"] = json!("stopped");
    entry
}

fn app() -> Value {
    json!({
        "id": APP,
        "workload_id": "0193aaaa-0000-7000-8000-000000000001",
        "generation": 1,
        "kind": "container",
        "desired_state": "running",
        "spec": {
            "image": format!("registry.example.com/app@sha256:{}", "b".repeat(64)),
            "sandbox": "runc",
            "env": {},
            "resources": { "cpu_millis": 100, "memory_bytes": 67_108_864 },
            "ports": [],
            "health": null,
            "restart": "always"
        }
    })
}

async fn control_plane(dir: &Path, port: u16) -> Handle {
    let options = Options {
        agent_bind: SocketAddr::from(([127, 0, 0, 1], port)),
        state_path: Some(dir.join("cp.json")),
        report_interval_seconds: 1,
        ..Default::default()
    };
    oxarium_fakecp::start(options).await.unwrap_or_else(|e| panic!("the control plane: {e}"))
}

/// A server with an agent, and its control plane.
struct World {
    temp: tempfile::TempDir,
    cp: Option<Handle>,
    config: Config,
    node: String,
    runtime: Arc<FakeRuntime>,
    network: Arc<FakeNetwork>,
    agent: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
}

impl World {
    async fn new() -> Self {
        Self::with(FakeRuntime::default()).await
    }

    async fn with(runtime: FakeRuntime) -> Self {
        common::init_logs();
        let temp = ok(tempfile::tempdir(), "a folder");
        let cp = control_plane(temp.path(), 0).await;
        let server = temp.path().join("server");
        let config = Config {
            state_dir: server.join("state"),
            run_dir: server.join("run"),
            log_dir: server.join("log"),
            disk_path: server.clone(),
            advertise_address: Some(Ipv4Addr::LOCALHOST.into()),
            resync_interval: Duration::from_millis(500),
            storage_dir: server.join("volumes"),
            build_dir: server.join("builds"),
            wake_port: 0,
            // Whatever disk this machine has.
            prefetch_disk_percent: 101,
            full_disk_percent: 101,
            ..Config::default()
        };
        let url = format!("https://127.0.0.1:{}", cp.agent_addr.port());
        let args = JoinArgs { server: url, token: cp.create_token("compute", 900), ca_pin: cp.ca_pin.clone() };
        let node = join(&config, args).await.unwrap_or_else(|e| panic!("join: {e}")).node_id;
        let cgroup = server.join("cgroup");
        ok(fs::create_dir_all(&cgroup), "a cgroup");
        ok(fs::write(cgroup.join("cgroup.subtree_control"), "cpu io memory pids\n"), "a cgroup");
        *lock(&runtime.cgroup_root) = Some(cgroup);
        cp.set_sandboxes_memory(&node, Some(TOGETHER));
        let (runtime, network) = (Arc::new(runtime), Arc::new(FakeNetwork::default()));
        let mut world = Self { temp, cp: Some(cp), config, node, runtime, network, agent: None };
        world.start();
        world
    }

    fn start(&mut self) {
        let state = ok(StateDir::open(&self.config.state_dir), "the state");
        let key = state.read_limited(&state.wireguard_key_path(), 4096).unwrap_or_default();
        let key = ok(WireguardKey::from_base64(String::from_utf8_lossy(&key).trim()), "a key").public_bytes();
        let (stop, stopped) = oneshot::channel::<()>();
        let (config, runtime, network) = (self.config.clone(), self.runtime.clone(), self.network.clone());
        let run = async move {
            let told = async {
                let _ = stopped.await;
            };
            let ended = run_with(config, state, runtime, network, key, told).await;
            assert!(ended.is_ok(), "{ended:?}");
        };
        self.agent = Some((stop, tokio::spawn(run)));
    }

    async fn stop(&mut self) {
        let Some((stop, agent)) = self.agent.take() else { return };
        let _ = stop.send(());
        ok(agent.await, "the agent");
    }

    /// The next agent takes over what this one leaves, and has said how it found it.
    async fn restart(&mut self) {
        self.stop().await;
        let before = self.reports();
        self.start();
        eventually("the next agent speaks", WAIT, || (self.reports() > before + 1).then_some(())).await;
    }

    /// So many have come from its agents.
    fn reports(&self) -> u64 {
        self.cp().node(&self.node).map_or(0, |node| node.reports)
    }

    fn cp(&self) -> &Handle {
        self.cp.as_ref().unwrap_or_else(|| panic!("there is no control plane"))
    }

    fn list(&self, entries: Vec<Value>) {
        self.cp().set_instances(&self.node, entries);
    }

    /// An entry for a sandbox, with `other` in the place of what its spec usually has.
    fn entry(&self, n: u8, generation: u64, other: Value) -> Value {
        let mut spec = json!({
            "image": IMAGE,
            "image_pull": { "registry": "registry.example.com", "token": TOKEN },
            "image_max_bytes": 2048 * MIB,
            "env": { "OPEN": "yes" },
            "secret_env": { "API_KEY": SECRET },
            // Each has its own, as in a root of its own.
            "folder": self.temp.path().join(format!("work-{n}")),
            "resources": { "cpu_millis": 1000, "memory_bytes": 512 * MIB, "disk_bytes": 16 * MIB, "pids": 512 },
            "weights": { "cpu": 10, "io": 10 },
            "lifetime_s": 900,
            "network": { "internet": true, "closed": [], "ingress_from": [], "connections": 512,
                         "connections_per_s": 100 }
        });
        for (name, value) in other.as_object().into_iter().flatten() {
            spec[name] = value.clone();
        }
        json!({ "id": id(n), "workload_id": null, "generation": generation, "kind": "sandbox",
                "desired_state": "running", "spec": spec })
    }

    /// What the agent has said of it last.
    fn report(&self, n: u8) -> Option<Value> {
        let report = self.cp().node(&self.node)?.last_report?;
        report["instances"].as_array()?.iter().find(|entry| entry["id"] == id(n)).cloned()
    }

    async fn says(&self, n: u8, what: &str, is: impl Fn(&Value) -> bool) -> Value {
        let since = Instant::now();
        loop {
            let report = self.report(n);
            if let Some(report) = report.as_ref().filter(|report| is(report)) {
                return report.clone();
            }
            assert!(since.elapsed() < WAIT, "sandbox {n} is not {what}: {report:?}");
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn is(&self, n: u8, state: &str) -> Value {
        self.says(n, state, |report| report["state"] == state).await
    }

    async fn is_forgotten(&self, n: u8) {
        let is_gone = || self.has_gone(n) && self.record(n).is_none() && self.report(n).is_none();
        eventually("nothing is left of it, and nobody speaks of it", WAIT, || is_gone().then_some(())).await;
    }

    fn container(&self, n: u8) -> Option<FakeContainer> {
        self.runtime.container(&id(n)).map(|(_, container)| container)
    }

    /// Nothing is left of it on the server but what is written of it.
    fn has_gone(&self, n: u8) -> bool {
        let folder = self.config.run_dir.join("sandboxes").join(id(n));
        self.container(n).is_none() && !folder.exists() && !self.network.attached().contains_key(&name(n))
    }

    fn cgroup(&self, n: u8) -> PathBuf {
        self.config.disk_path.join("cgroup").join(name(n))
    }

    fn record_path(&self, n: u8) -> PathBuf {
        self.config.state_dir.join("sandboxes").join(format!("{}.json", id(n)))
    }

    fn record(&self, n: u8) -> Option<Value> {
        serde_json::from_slice(&fs::read(self.record_path(n)).ok()?).ok()
    }

    /// It is written that it has started.
    async fn has_started(&self, n: u8) {
        let since = || self.record(n).filter(|record| record["since"].is_object()).map(|_| ());
        eventually("a sandbox has started", WAIT, since).await;
    }

    /// Changes what an agent before this one has written of it.
    fn rewrite(&self, n: u8, change: impl FnOnce(&mut Value)) {
        let mut record = self.record(n).unwrap_or_else(|| panic!("nothing is written of {n}"));
        change(&mut record);
        ok(fs::write(self.record_path(n), record.to_string()), "its record");
    }

    /// Whoever reads the server's disk, the agent's log or its report finds no secret in it.
    fn keeps_secrets(&self) {
        self.keeps(&[TOKEN, SECRET]);
    }

    fn keeps(&self, secrets: &[&str]) {
        let report = self.cp().node(&self.node).and_then(|node| node.last_report).unwrap_or_default();
        let mut texts =
            vec![("the log".to_owned(), common::captured_logs()), ("a report".to_owned(), report.to_string())];
        let mut left = vec![self.config.disk_path.clone()];
        while let Some(dir) = left.pop() {
            for path in fs::read_dir(&dir).into_iter().flatten().flatten().map(|entry| entry.path()) {
                if path.is_dir() {
                    left.push(path);
                } else if path.is_file() {
                    let text = String::from_utf8_lossy(&fs::read(&path).unwrap_or_default()).into_owned();
                    texts.push((path.display().to_string(), text));
                }
            }
        }
        assert!(texts.iter().any(|(place, _)| place.ends_with("desired.json")), "it has kept nothing");
        for (place, text) in texts {
            assert!(!secrets.iter().any(|word| text.contains(word)), "a secret is in {place}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_starts_once_and_goes_with_its_entry() {
    let world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    let first = world.is(1, "running").await;
    assert_eq!((&first["generation"], &first["message"]), (&json!(1), &Value::Null), "{first}");
    assert!(first["started_at"].is_string() && first["sandbox"]["end"].is_null(), "{first}");
    let container = world.container(1).unwrap_or_else(|| panic!("no container"));
    let (kind, image, address) = (container.kind, container.image.as_str(), container.address);
    assert_eq!((kind, container.sandbox, image), (WorkloadKind::Sandbox, Sandbox::Gvisor, IMAGE));
    assert_eq!(first["address"].as_str(), address.map(|address| address.to_string()).as_deref());
    let rules = world.network.first_rules(|rules| rules.sandboxes.iter().any(|one| Some(one.address) == address));
    assert!(rules.is_some() && rules < container.first_start, "it ran before anybody had said whom it may reach");
    let pulls = world.runtime.pull_auth();
    assert_eq!(pulls, [(IMAGE.to_owned(), "registry.example.com".to_owned(), TOKEN.to_owned())]);
    world.keeps_secrets();

    // How long it lives and whom it may reach change in place.
    let network =
        json!({ "internet": true, "closed": ["203.0.113.5/32"], "connections": 512, "connections_per_s": 100 });
    world.list(vec![world.entry(1, 2, json!({ "lifetime_s": 1800, "network": network }))]);
    let second = world.says(1, "in its second generation", |report| report["generation"] == 2).await;
    assert_eq!((&second["state"], &second["started_at"]), (&json!("running"), &first["started_at"]), "{second}");
    let lifetime = || world.record(1).filter(|record| record["lifetime_s"] == 1800).map(|_| ());
    eventually("its lifetime is written down", WAIT, lifetime).await;
    let closed = || Some(world.network.rules()?.sandboxes.first()?.network.closed.len());
    assert_eq!(closed(), Some(1));

    // Nobody wants it any more.
    world.list(vec![stopped(world.entry(1, 3, json!({})))]);
    let over = world.is(1, "stopped").await;
    assert_eq!((&over["generation"], &over["sandbox"]["end"]), (&json!(3), &json!("ended")), "{over}");
    assert!(over["address"].is_null() && world.has_gone(1), "{over}");
    let cut = lock(&world.network.cuts).iter().find(|(_, container)| *container == name(1)).map(|(at, _)| *at);
    assert!(cut.is_some() && cut < world.runtime.first_end(&name(1)), "it could still speak when it was ended");
    // What has become of it is said for as long as somebody asks.
    assert!(world.record(1).is_some());
    world.list(vec![]);
    world.is_forgotten(1).await;
    assert_eq!(world.runtime.sandbox_starts(), [name(1)]);
    world.keeps_secrets();
}

/// Another one may wait for the memory that it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_a_sandbox_is_told_at_once() {
    let world = World::new().await;
    let mut took = Vec::new();
    for n in 1..=3 {
        world.list(vec![world.entry(n, 1, json!({}))]);
        // That was just worth a report. The next one would come a second later.
        world.is(n, "running").await;
        let since = Instant::now();
        world.list(vec![stopped(world.entry(n, 2, json!({})))]);
        world.is(n, "stopped").await;
        took.push(since.elapsed());
    }
    println!("told after {took:?}");
    assert!(took.iter().any(|after| *after < Duration::from_millis(600)), "{took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_whose_time_is_over_never_runs_again() {
    let mut world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({ "lifetime_s": 2 }))]);
    let over = world.is(1, "stopped").await;
    assert_eq!((&over["sandbox"]["end"], &over["message"]), (&json!("time_over"), &Value::Null), "{over}");
    assert!(over["started_at"].is_string() && world.has_gone(1), "{over}");

    // Its entry is still there: for the next agent, and with more time than before.
    world.restart().await;
    world.list(vec![world.entry(1, 2, json!({})), world.entry(2, 1, json!({}))]);
    world.is(2, "running").await;
    let still = world.is(1, "stopped").await;
    assert_eq!((&still["sandbox"], &still["started_at"]), (&over["sandbox"], &over["started_at"]));
    assert_eq!(world.runtime.sandbox_starts(), [name(1), name(2)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_goes_on_while_there_is_no_agent_and_its_time_as_well() {
    let mut world = World::new().await;
    let lives_for = |n: u8, seconds: u32| world.entry(n, 1, json!({ "lifetime_s": seconds }));
    world.list(vec![lives_for(1, 12), lives_for(2, 3)]);
    world.has_started(1).await;
    world.has_started(2).await;
    let before = world.is(1, "running").await;
    let pid = |world: &World| world.container(1).and_then(|container| container.task).map(|task| task.pid);
    let first = pid(&world);
    world.stop().await;
    let since = Instant::now();
    let is_over = || (!world.runtime.task_running(&name(2))).then_some(());
    eventually("a sandbox ends without an agent", WAIT, is_over).await;
    sleep_until(since + Duration::from_secs(6)).await;
    world.start();

    let over = world.is(2, "stopped").await;
    assert_eq!(over["sandbox"]["end"], "time_over", "{over}");
    let after = world.is(1, "running").await;
    assert_eq!((&after["started_at"], pid(&world)), (&before["started_at"], first), "{after}");
    let over = world.is(1, "stopped").await;
    assert_eq!(over["sandbox"]["end"], "time_over", "{over}");
    let began = ok(OffsetDateTime::parse(before["started_at"].as_str().unwrap_or_default(), &Rfc3339), "a time");
    let lived = (OffsetDateTime::now_utc() - began).whole_seconds();
    assert!((11..18).contains(&lived), "its time was counted anew: it has lived for {lived} s");
    assert_eq!(world.runtime.sandbox_starts().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_was_cut_off_is_not_begun_again() {
    let mut world = World::new().await;
    world.runtime.pulls_take(Duration::from_secs(600));
    world.list(vec![world.entry(1, 1, json!({}))]);
    world.is(1, "pulling").await;
    world.stop().await;
    let has_stopped = || (world.runtime.given_up() == 1).then_some(());
    eventually("the transfer ends with the agent", WAIT, has_stopped).await;
    world.runtime.pulls_take(Duration::ZERO);
    world.start();
    let failed = world.is(1, "failed").await;
    assert_eq!((&failed["message"], &failed["sandbox"]["end"]), (&json!("start_cut_off"), &json!("failed")));
    assert!(world.has_gone(1));

    // The same when its container runs already: before it is written down nothing of whoever made it runs in there.
    world.list(vec![world.entry(1, 1, json!({})), world.entry(2, 1, json!({}))]);
    world.is(2, "running").await;
    world.stop().await;
    world.rewrite(2, |record| (record["since"], record["started_at"]) = (Value::Null, Value::Null));
    world.start();
    let failed = world.is(2, "failed").await;
    assert_eq!((&failed["message"], &failed["sandbox"]["end"]), (&json!("start_cut_off"), &json!("failed")));
    assert!(world.has_gone(2));
    assert_eq!(world.runtime.sandbox_starts(), [name(2)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_does_not_outlive_its_server() {
    let mut world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    let before = world.is(1, "running").await;
    world.stop().await;
    world.runtime.crash(&name(1), 137);
    world.rewrite(1, |record| record["since"]["boot"] = json!("the one before"));
    world.start();
    let over = world.is(1, "stopped").await;
    assert_eq!(over["sandbox"]["end"], "server_restarted", "{over}");
    assert_eq!(over["started_at"], before["started_at"], "{over}");
    assert!(world.has_gone(1));
    assert_eq!(world.runtime.sandbox_starts(), [name(1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_app_waits_for_a_sandbox_and_none_starts_out_of_what_is_kept_on_the_disk() {
    let mut world = World::new().await;
    *lock(&world.network.refuses_sandboxes) = true;
    world.list(vec![app(), world.entry(1, 1, json!({}))]);
    let its_app = format!("i-{APP}-g1");
    eventually("the app runs", WAIT, || world.runtime.task_running(&its_app).then_some(())).await;
    world.says(1, "waiting", |report| report["message"] == "waiting for the firewall rules").await;
    assert!(world.container(1).is_none());

    // The next agent has the entry on its disk, and nobody to ask whether it is still wanted.
    world.stop().await;
    *lock(&world.network.refuses_sandboxes) = false;
    let cp = world.cp.take().unwrap_or_else(|| panic!("no control plane"));
    let port = cp.agent_addr.port();
    cp.shutdown().await;
    world.start();
    for starts in 2..4 {
        world.runtime.crash(&its_app, 1);
        let starts_again = || world.runtime.container(APP).filter(|(_, app)| app.starts == starts).map(|_| ());
        eventually("the app starts again", WAIT, starts_again).await;
    }
    assert!(world.container(1).is_none() && world.record(1).is_none(), "a sandbox starts that nobody may want");
    assert!(world.runtime.sandbox_starts().is_empty());

    world.cp = Some(control_plane(world.temp.path(), port).await);
    world.is(1, "running").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_that_cannot_be_removed_yet_is_stopping_until_it_is_gone() {
    let world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    let first = world.is(1, "running").await;
    world.runtime.refuse_removals(1);
    world.list(vec![world.entry(2, 1, json!({}))]);
    let stays = world.is(1, "stopping").await;
    assert_eq!((&stays["sandbox"]["end"], &stays["address"]), (&json!("ended"), &first["address"]), "{stays}");
    let other = world.is(2, "running").await;
    assert_ne!(other["address"], first["address"], "somebody else has its address already");
    world.is_forgotten(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn how_a_sandbox_has_ended_by_itself_is_what_the_kernel_says() {
    let world = World::new().await;
    let cases = [
        (1, "memory.events", "oom 0\noom_kill 0\n", 3, "failed", Some("its container has ended with exit code 3")),
        (2, "memory.events", "oom 1\noom_kill 1\n", 137, "out_of_memory", None),
        (3, "memory.events", "oom 0\noom_kill 1\n", 137, "failed", Some("the server had no memory left for it")),
        (4, "pids.events", "max 4\n", 2, "too_many_processes", None),
    ];
    // This one keeps more than its limit itself. The kernel does nothing about it, and the agent does.
    ok(fs::create_dir_all(world.cgroup(5)), "a cgroup");
    ok(fs::write(world.cgroup(5).join("memory.stat"), format!("anon {}\n", 520 * MIB)), "a cgroup");
    ok(fs::write(world.cgroup(5).join("memory.current"), format!("{}\n", 530 * MIB)), "a cgroup");
    world.list((1..=5).map(|n| world.entry(n, 1, json!({}))).collect());
    for (n, file, text, exit_code, end, why) in cases {
        world.is(n, "running").await;
        ok(fs::write(world.cgroup(n).join(file), text), "a cgroup");
        world.runtime.crash(&name(n), exit_code);
        let over = world.is(n, "stopped").await;
        assert_eq!((over["sandbox"]["end"].as_str(), over["message"].as_str()), (Some(end), why), "{over}");
        assert!(world.has_gone(n), "{n}");
    }
    let over = world.is(5, "stopped").await;
    assert_eq!((&over["sandbox"]["end"], &over["message"]), (&json!("out_of_memory"), &Value::Null), "{over}");
}

/// Without memory for all containers a sandbox goes before any app. Its processes end at that moment, and it says for whom
/// that was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_that_has_to_go_for_the_others_says_so() {
    let world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    world.is(1, "running").await;
    let all = world.config.disk_path.join("cgroup");
    let keeps = |cgroup: &Path, bytes: u64| {
        ok(fs::create_dir_all(cgroup), "a cgroup");
        ok(fs::write(cgroup.join("memory.stat"), format!("anon {bytes}\n")), "a cgroup");
        ok(fs::write(cgroup.join("memory.current"), format!("{bytes}\n")), "a cgroup");
    };
    keeps(&world.cgroup(1), 100 * MIB);
    let limit = || fs::read_to_string(all.join("memory.high")).ok()?.trim().parse::<u64>().ok();
    keeps(&all, eventually("their limit", WAIT, limit).await - 12 * MIB);
    let began = Instant::now();
    let waits = tokio::spawn(async move {
        loop {
            let waited = began.elapsed().as_micros() * 9 / 10;
            let some = format!("some avg10=90.00 avg60=0.00 avg300=0.00 total={waited}\n");
            ok(fs::write(all.join("memory.pressure"), some), "a cgroup");
            ok(fs::write(all.join("memory.events.local"), format!("high {waited}\n")), "a cgroup");
            sleep(Duration::from_millis(100)).await;
        }
    });
    let over = world.is(1, "stopped").await;
    waits.abort();
    let how = (over["sandbox"]["end"].as_str(), over["message"].as_str());
    assert_eq!(how, (Some("failed"), Some("the server had no memory left for it")), "{over}");
    assert!(world.has_gone(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_sandbox_takes_of_the_server_is_said() {
    let mut world = World::new().await;
    let written = world.temp.path().join("written");
    ok(fs::write(&written, noise(15 * MIB + MIB / 2)), "a file");
    ok(fs::File::open(&written).and_then(|file| file.sync_all()), "a file");
    *lock(&world.runtime.written) = Some(written);
    ok(fs::create_dir_all(world.cgroup(1)), "a cgroup");
    ok(fs::write(world.cgroup(1).join("memory.current"), format!("{}\n", 100 * MIB)), "a cgroup");
    world.list(vec![world.entry(1, 1, json!({}))]);
    let full = world.says(1, "full", |report| report["sandbox"]["disk_full"] == true).await;
    let uses = &full["sandbox"];
    assert_eq!((&full["state"], &uses["memory_bytes"]), (&json!("running"), &json!(100 * MIB)), "{full}");
    assert!(uses["disk_bytes"].as_u64().is_some_and(|bytes| (15 * MIB..17 * MIB).contains(&bytes)), "{full}");

    // The next agent knows it from its first word on.
    world.stop().await;
    let before = world.reports();
    world.start();
    let next = || if world.reports() > before { world.report(1) } else { None };
    let found = eventually("the next agent speaks of it", WAIT, next).await;
    for name in ["memory_bytes", "disk_bytes", "disk_full"] {
        assert_eq!(found["sandbox"][name], uses[name], "{name} of {found}");
    }

    world.list(vec![stopped(world.entry(1, 2, json!({})))]);
    let over = world.is(1, "stopped").await;
    let had = &over["sandbox"];
    assert_eq!((&had["disk_full"], &had["disk_bytes"], &had["memory_bytes"]), (&json!(true), &json!(0), &json!(0)));
}

/// Bytes that no file system can write shorter.
fn noise(bytes: u64) -> Vec<u8> {
    let mut state = 1_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()
    };
    (0..bytes / 8).flat_map(|_| next()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_gvisor_starts_no_sandbox() {
    let world = World::with(FakeRuntime::without_gvisor()).await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    let failed = world.is(1, "failed").await;
    assert_eq!((&failed["message"], &failed["sandbox"]["end"]), (&json!("sandbox_unavailable"), &json!("failed")));
    assert!(world.has_gone(1) && world.runtime.pulls() == 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_that_is_refused_changes_nothing_for_a_sandbox_that_runs() {
    let world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    world.is(1, "running").await;
    let wrong = |n: u8, generation: u64| world.entry(n, generation, json!({ "folder": "work" }));
    world.list(vec![wrong(1, 2), wrong(2, 1)]);
    let refused = world.is(2, "failed").await;
    assert!(refused["message"].as_str().is_some_and(|why| why.starts_with("invalid_spec: ")), "{refused}");
    assert_eq!(refused["sandbox"]["end"], "failed", "{refused}");
    let runs = world.is(1, "running").await;
    assert_eq!((&runs["message"], &runs["sandbox"]["end"]), (&refused["message"], &Value::Null), "{runs}");
    world.list(vec![stopped(wrong(1, 3)), stopped(wrong(3, 1))]);
    for n in [1, 3] {
        let over = world.is(n, "stopped").await;
        assert_eq!(over["sandbox"]["end"], "ended", "{over}");
    }
    assert_eq!(world.runtime.sandbox_starts(), [name(1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_without_its_image_ends_and_takes_the_transfer_with_it() {
    let world = World::new().await;
    world.runtime.require_token(IMAGE, "another one");
    world.list(vec![world.entry(1, 1, json!({}))]);
    let failed = world.is(1, "failed").await;
    assert!(failed["message"].as_str().is_some_and(|why| why.contains("401 Unauthorized")), "{failed}");
    assert_eq!(failed["sandbox"]["end"], "failed", "{failed}");

    world.runtime.require_token(IMAGE, TOKEN);
    world.runtime.pulls_take(Duration::from_secs(600));
    world.list(vec![world.entry(2, 1, json!({}))]);
    world.is(2, "pulling").await;
    world.list(vec![stopped(world.entry(2, 2, json!({})))]);
    let over = world.is(2, "stopped").await;
    assert_eq!((&over["sandbox"]["end"], &over["started_at"]), (&json!("ended"), &Value::Null), "{over}");
    assert_eq!(world.runtime.given_up(), 1, "its image still comes");

    // It has kept the turn from nobody.
    world.runtime.pulls_take(Duration::ZERO);
    world.list(vec![world.entry(3, 1, json!({}))]);
    world.is(3, "running").await;
    assert_eq!(world.runtime.sandbox_starts(), [name(3)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_that_is_too_large_is_given_up_and_nothing_stays_of_it() {
    let mut world = World::new().await;
    world.runtime.has_come(IMAGE, Fetched { packed: 1001, ..Fetched::default() });
    world.runtime.pulls_take(Duration::from_secs(600));
    world.list(vec![world.entry(1, 1, json!({ "image_max_bytes": 1000 }))]);
    let why = |failed: &Value| {
        assert_eq!((&failed["sandbox"]["end"], &failed["started_at"]), (&json!("failed"), &Value::Null), "{failed}");
        failed["message"].clone()
    };
    assert_eq!(why(&world.is(1, "failed").await), "image_too_large");
    assert_eq!((world.runtime.given_up(), world.runtime.fetches().len()), (1, 0));

    // None comes to a full disk, and one that is there does what it always does.
    world.config.full_disk_percent = 0;
    world.restart().await;
    world.list(vec![world.entry(2, 1, json!({}))]);
    assert_eq!(why(&world.is(2, "failed").await), "disk_full");
    assert_eq!((world.runtime.given_up(), world.runtime.pulls()), (1, 0));
    world.runtime.put_image(IMAGE);
    world.list(vec![world.entry(3, 1, json!({}))]);
    world.is(3, "running").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_stays_for_a_week_unless_the_disk_fills_up() {
    let mut world = World::new().await;
    world.list(vec![world.entry(1, 1, json!({}))]);
    world.is(1, "running").await;
    world.list(vec![]);
    world.is_forgotten(1).await;
    world.stop().await;

    let image = |name: &str| format!("registry.example.com/{name}@sha256:{}", "c".repeat(64));
    let (of_last_week, of_the_one_before) = (image("last-week"), image("before"));
    let file = world.config.state_dir.join("sandbox-images.json");
    let mut uses: Value = ok(serde_json::from_slice(&ok(fs::read(&file), "the uses")), "the uses");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    assert!(uses[IMAGE].as_i64().is_some_and(|at| (now - 60..=now).contains(&at)), "{uses}");
    uses[&of_last_week] = json!(now - 6 * 86_400);
    uses[&of_the_one_before] = json!(now - 8 * 86_400);
    ok(fs::write(&file, uses.to_string()), "the uses");
    for image in [&of_last_week, &of_the_one_before] {
        world.runtime.put_image(image);
    }
    world.start();
    let has = |image: &str| world.runtime.images().contains(image);
    eventually("the oldest one goes", WAIT, || (!has(&of_the_one_before)).then_some(())).await;
    assert!(has(&of_last_week) && has(IMAGE), "{:?}", world.runtime.images());

    world.stop().await;
    world.config.prefetch_disk_percent = 0;
    world.start();
    eventually("all go", WAIT, || world.runtime.images().is_empty().then_some(())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_sandbox_starts_without_a_limit_for_all_of_them() {
    let world = World::new().await;
    world.cp().set_sandboxes_memory(&world.node, None);
    world.list(vec![world.entry(1, 1, json!({}))]);
    let why = "waiting for what all sandboxes may hold together";
    let waits = world.says(1, "waiting", |report| report["message"] == why).await;
    assert_eq!(waits["state"], "pending", "{waits}");
    assert!(world.container(1).is_none() && world.record(1).is_none());
    world.cp().set_sandboxes_memory(&world.node, Some(TOGETHER));
    world.is(1, "running").await;
    let together = world.config.disk_path.join("cgroup/sandboxes");
    let of = |file: &str| ok(fs::read_to_string(together.join(file)), file);
    // Files have their room above it.
    let expected = [(TOGETHER + 32 * MIB).to_string(), (TOGETHER + 64 * MIB).to_string(), "10".to_owned()];
    assert_eq!([of("memory.high"), of("memory.max"), of("cpu.weight")], expected);
}
