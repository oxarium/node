//! App instance supervision against in-memory runtime and network
//! drivers: start with secrets and pull credentials, hosts updated in
//! place, replacement only for what needs a new container, crash backoff
//! and crash loops, OOM, one-offs, services that may come to an end, health
//! checks, sleep and wake, the memory-pressure rule, cron runs, stop and
//! removal.

mod common;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::{FakeNetwork, FakeRuntime, eventually};
use futures_util::future::BoxFuture;
use oxarium_node::app::alarm::Alarms;
use oxarium_node::app::build::ArtifactSink;
use oxarium_node::app::instance::{AppContext, Clock, Spawned, spawn};
use oxarium_node::app::pressure::Pressure;
use oxarium_node::app::{AppDesired, AppOp, AppView, OpResult, Phase};
use oxarium_node::network::Flows;
use oxarium_node::protocol::ApiError;
use oxarium_node::protocol::types::{InstanceState, LastExit, RunState as RunOutcome};
use oxarium_node::runtime::{ObservedWorkload, Puller, RuntimeDriver, WorkloadKind};
use oxarium_node::state::StateDir;
use oxarium_node::storage::{AnyStorage, dir::DirStorage};
use oxarium_node::validate::{ContainerSpec, RunState, Sandbox, parse_container_spec};
use serde_json::{Value, json};
use time::macros::datetime;
use tokio::sync::{Notify, oneshot, watch};

const WAIT: Duration = Duration::from_secs(20);
const ID: &str = "0193cccc-0000-7000-8000-000000000001";
const OTHER: &str = "0193cccc-0000-7000-8000-000000000002";
const IMAGE: &str =
    "registry.example.com/p4k9x2m7qa/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.cHVsbC10b2tlbi1sZWFrdGVzdA.c2ln";
const SECRET: &str = "postgres://app:leaktest-s3cr3t@db.oxarium.internal/app";
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const MINUTES: Duration = Duration::from_secs(200);

/// Takes what builds leave behind, once it has given the answers that a test wants before.
#[derive(Default)]
struct Artifacts {
    answers: std::sync::Mutex<VecDeque<ApiError>>,
    /// Nobody is there to answer.
    away: AtomicBool,
    asked: AtomicUsize,
    taken: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
}

impl ArtifactSink for Artifacts {
    fn put<'a>(&'a self, deployment_id: &'a str, archive: Vec<u8>) -> BoxFuture<'a, Result<(), ApiError>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let answer = self.answers.lock().unwrap_or_else(|p| p.into_inner()).pop_front();
        let answer = match answer {
            Some(answer) => Err(answer),
            None if self.away.load(Ordering::SeqCst) => Err(ApiError::Transport("connection refused".to_owned())),
            None => {
                self.taken.lock().unwrap_or_else(|p| p.into_inner()).push((deployment_id.to_owned(), archive));
                Ok(())
            }
        };
        Box::pin(std::future::ready(answer))
    }
}

struct World {
    _tmp: tempfile::TempDir,
    runtime: Arc<FakeRuntime>,
    network: Arc<FakeNetwork>,
    artifacts: Arc<Artifacts>,
    ctx: Arc<AppContext<FakeRuntime, FakeNetwork>>,
    exits: watch::Sender<u64>,
    log_events: std::sync::Mutex<tokio::sync::mpsc::Receiver<oxarium_node::logs::LogEvent>>,
}

impl World {
    fn new(clock: Clock, sample: Duration, reserve: u64) -> Self {
        Self::with_runtime(clock, sample, reserve, FakeRuntime::default())
    }

    fn with_runtime(clock: Clock, sample: Duration, reserve: u64, runtime: FakeRuntime) -> Self {
        common::init_logs();
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let runtime = Arc::new(runtime);
        *runtime.cgroup_root.lock().unwrap_or_else(|p| p.into_inner()) = Some(tmp.path().join("cgroup"));
        let network = Arc::new(FakeNetwork::default());
        let artifacts = Arc::new(Artifacts::default());
        let (exits, exits_rx) = watch::channel(0u64);
        let (logs, log_events) = oxarium_node::logs::LogSink::channel();
        let ctx = Arc::new(AppContext {
            runtime: runtime.clone(),
            network: network.clone(),
            puller: Arc::new(Puller::new(runtime.clone())),
            state: StateDir::open(tmp.path().join("state")).unwrap_or_else(|e| panic!("{e}")),
            run_dir: tmp.path().join("run"),
            instance_dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
            extra_hosts: Vec::new(),
            pids_limit: 1024,
            exits: exits_rx,
            changed: Arc::new(Notify::new()),
            pressure: Pressure::new(reserve).within(Some(tmp.path().join("cgroup"))),
            clock,
            sample_interval: sample,
            logs,
            build_dir: tmp.path().join("builds"),
            build_slots: Arc::new(tokio::sync::Semaphore::new(1)),
            artifacts: artifacts.clone(),
            budget: oxarium_node::budget::Budget::new(None),
            storage: Arc::new(AnyStorage::Dir(DirStorage::new(tmp.path().join("volumes")))),
            volume_locks: Default::default(),
            alarms: Alarms::start(),
        });
        Self { _tmp: tmp, runtime, network, artifacts, ctx, exits, log_events: std::sync::Mutex::new(log_events) }
    }

    /// The `system` log lines the supervisors left so far.
    fn system_lines(&self) -> Vec<String> {
        let mut events = self.log_events.lock().unwrap_or_else(|p| p.into_inner());
        let mut lines = Vec::new();
        while let Ok(event) = events.try_recv() {
            assert_eq!(event.instance_id, ID);
            lines.push(event.line);
        }
        lines
    }

    fn plain() -> Self {
        Self::new(Clock::system(), Duration::from_millis(50), 0)
    }

    fn start(&self, id: &str, address: Ipv4Addr, generation: u64, spec: &ContainerSpec) -> Spawned {
        spawn(self.ctx.clone(), id.to_owned(), address, Some(desired(generation, spec)), Vec::new())
    }

    /// A new task for `id`, as after an agent restart.
    async fn adopt(&self, id: &str, address: Ipv4Addr, generation: u64, spec: &ContainerSpec) -> Spawned {
        let observed = self.observed(id).await;
        spawn(self.ctx.clone(), id.to_owned(), address, Some(desired(generation, spec)), observed)
    }

    async fn observed(&self, id: &str) -> Vec<ObservedWorkload> {
        let all = self.runtime.list().await.unwrap_or_else(|e| panic!("{e}"));
        all.into_iter().filter(|w| w.key.instance_id == id).collect()
    }

    /// The task of `container` exits with `code`.
    fn exit(&self, container: &str, code: u32) {
        self.runtime.crash(container, code);
        self.exits.send_modify(|n| *n += 1);
    }

    fn cgroup(&self, container: &str) -> std::path::PathBuf {
        let dir = self.ctx.runtime.cgroup_dir(container).unwrap_or_else(|| panic!("no cgroup root"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        dir
    }

    fn state_file(&self, id: &str) -> std::path::PathBuf {
        self.ctx.state.root().join("apps").join(format!("{id}.json"))
    }
}

fn desired(generation: u64, spec: &ContainerSpec) -> AppDesired {
    AppDesired { generation, run: RunState::Running, spec: Arc::new(spec.clone()), names: Arc::default() }
}

/// A spec with the given members on top of a minimal service.
fn spec(extra: Value) -> ContainerSpec {
    let mut v = json!({
        "image": IMAGE,
        "command": null,
        "args": null,
        "env": { "PORT": "8080" },
        "resources": { "cpu_millis": 100, "memory_bytes": 33554432 },
        "ports": [],
        "sandbox": "runc",
        "health": null,
        "restart": "always"
    });
    if let (Some(base), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
        for (k, value) in extra {
            base.insert(k.clone(), value.clone());
        }
    }
    parse_container_spec(&v).unwrap_or_else(|e| panic!("{e}"))
}

fn view(s: &Spawned) -> AppView {
    s.view.borrow().clone()
}

async fn until(s: &Spawned, what: &str, check: impl Fn(&AppView) -> bool) -> AppView {
    eventually(what, WAIT, || Some(view(s)).filter(|v| check(v))).await
}

/// For waits across cron minutes (virtual time).
async fn within(s: &Spawned, what: &str, timeout: Duration, check: impl Fn(&AppView) -> bool) -> AppView {
    eventually(what, timeout, || Some(view(s)).filter(|v| check(v))).await
}

async fn running(s: &Spawned) -> AppView {
    until(s, "running", |v| v.phase == Phase::Running).await
}

async fn op(s: &Spawned, op: AppOp) -> OpResult {
    let (tx, rx) = oneshot::channel();
    s.ops.send((op, tx)).await.unwrap_or_else(|e| panic!("{e}"));
    rx.await.unwrap_or_else(|e| panic!("{e}"))
}

fn container_id(v: &AppView) -> String {
    v.container_id.clone().unwrap_or_else(|| panic!("no container: {v:?}"))
}

/// A local listener standing in for the instance's port.
fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind((LOCAL, 0)).unwrap_or_else(|e| panic!("{e}"));
    let port = l.local_addr().map(|a| a.port()).unwrap_or_else(|e| panic!("{e}"));
    (l, port)
}

fn web(port: u16, extra: Value) -> ContainerSpec {
    let mut s = spec(json!({ "ports": [ { "name": "http", "container_port": port, "protocol": "tcp" } ] }));
    let more = spec(extra);
    s.app = more.app;
    s.health = more.health;
    s
}

#[tokio::test]
async fn versions_of_a_service_write_to_its_volume_one_after_the_other() {
    const THIRD: &str = "0193cccc-0000-7000-8000-000000000003";
    const VOLUME: &str = "0193cccc-0000-7000-8000-0000000000aa";
    let w = World::plain();
    let of = |service: u8, environment: &str| {
        spec(json!({
            "volumes": [{ "id": VOLUME, "path": "/data" }],
            "service": { "id": format!("0193cccc-1111-7000-8000-00000000000{service}"), "kind": "worker",
                         "environment_id": "0193cccc-2222-7000-8000-000000000001" },
            "env": { "VERSION": environment },
            "stop_grace_s": 45
        }))
    };
    let first = w.start(ID, Ipv4Addr::new(10, 96, 7, 20), 1, &of(1, "one"));
    running(&first).await;
    let (_, c) = w.runtime.container(ID).unwrap_or_else(|| panic!("no container"));
    assert_eq!(c.volumes.iter().map(|v| v.volume.path.as_str()).collect::<Vec<_>>(), ["/data"]);
    assert_eq!(c.volumes[0].directory.file_name().and_then(|n| n.to_str()), Some(VOLUME));
    assert!(c.volumes[0].directory.join("volume.json").exists(), "made before the container");

    // Another service writes to it as well, the next version of this one waits.
    let second = w.start(OTHER, Ipv4Addr::new(10, 96, 7, 21), 1, &of(1, "two"));
    let third = w.start(THIRD, Ipv4Addr::new(10, 96, 7, 22), 1, &of(2, "one"));
    running(&third).await;
    let waiting = until(&second, "waits", |v| v.message.as_deref().is_some_and(|m| m.starts_with("waiting"))).await;
    assert_eq!((waiting.phase, waiting.restarts), (Phase::Pending, 0));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(view(&second).phase, Phase::Pending, "for as long as the first one runs");

    // Its next version in the same instance starts when it is gone itself, and so does the other.
    first.desired.send_replace(Some(desired(2, &of(1, "three"))));
    until(&first, "replaced", |v| v.generation == 2 && v.phase != Phase::Stopping).await;
    first.desired.send_replace(None);
    until(&first, "gone", |v| v.phase == Phase::Gone).await;
    assert_eq!(w.runtime.grace(ID), Some(Duration::from_secs(45)), "the time it needs to end");
    running(&second).await;
    let versions: Vec<_> = w.runtime.running().iter().filter_map(|c| c.env.get("VERSION").cloned()).collect();
    assert_eq!(versions, ["two", "one"]);
}

/// A backup reads the volumes as they are at one moment: for so long nothing starts and nothing ends there, and
/// an app that cannot answer is not taken for a sick one.
#[tokio::test]
async fn an_app_is_left_alone_while_its_volumes_stand_still() {
    use std::sync::atomic::Ordering;
    const VOLUME: &str = "0193cccc-0000-7000-8000-0000000000ab";
    let w = World::plain();
    let (port, healthy) = http_server();
    let of = |version: &str, command: bool| {
        let mut health = json!({ "http_path": "/healthz", "port": port, "interval_s": 1, "timeout_s": 1,
                                 "failure_threshold": 1 });
        if command {
            health = json!({ "command": ["/bin/check"], "interval_s": 1, "failure_threshold": 1 });
        }
        let mut spec = web(port, json!({ "volumes": [{ "id": VOLUME, "path": "/data" }], "health": health }));
        spec.env.insert("VERSION".to_owned(), version.to_owned());
        spec
    };
    let s = w.start(ID, LOCAL, 1, &of("one", false));
    until(&s, "well", |v| v.phase == Phase::Running && v.healthy == Some(true)).await;
    let volumes = [VOLUME.to_owned()];

    let still = w.ctx.volume_locks.still(&volumes).await;
    healthy.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let v = view(&s);
    assert_eq!((v.phase, v.healthy, v.restarts), (Phase::Running, Some(true), 0), "nobody asked it");
    healthy.store(true, Ordering::SeqCst);
    s.desired.send_replace(Some(desired(2, &of("two", true))));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let versions = || w.runtime.running().iter().filter_map(|c| c.env.get("VERSION").cloned()).collect::<Vec<_>>();
    assert_eq!(versions(), ["one"], "the next version waits");
    drop(still);
    until(&s, "replaced", |v| v.generation == 2 && v.phase == Phase::Starting).await;
    assert_eq!(versions(), ["two"]);

    // Its command is not run either, and it is not late when it could not be.
    let still = w.ctx.volume_locks.still(&volumes).await;
    let asked = w.runtime.checks().len();
    w.runtime.answer(Some(Ok(())));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!((w.runtime.checks().len(), view(&s).phase), (asked, Phase::Starting));
    drop(still);
    assert_eq!(running(&s).await.restarts, 0);

    // One that ends for its backup starts again after it, and as if nothing had been.
    let container = container_id(&view(&s));
    let rest = w.ctx.volume_locks.rest(volumes.to_vec());
    until(&s, "it rests", |v| v.phase == Phase::Pending).await;
    assert_eq!((w.runtime.stops(), w.runtime.running().len()), (vec![container.clone()], 0));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(w.runtime.running().is_empty());
    drop(rest);
    let v = running(&s).await;
    assert_eq!((container_id(&v), v.restarts), (container, 0));
}

#[tokio::test]
async fn a_service_starts_with_secrets_and_hosts_and_is_replaced_only_when_needed() {
    let w = World::plain();
    w.runtime.require_token(IMAGE, TOKEN);
    let address = Ipv4Addr::new(10, 96, 7, 20);
    let first = spec(json!({
        "image_pull": { "registry": "registry.example.com", "token": TOKEN },
        "secret_env": { "DATABASE_URL": SECRET },
        "hosts": { "db.oxarium.internal": "10.90.0.3" },
        "isolation": { "group": "env-a", "ingress_from": ["10.90.0.3/32"], "egress_routers": ["10.90.0.3"] }
    }));
    let s = w.start(ID, address, 1, &first);
    let v = running(&s).await;
    assert_eq!((v.state, v.generation, v.restarts, v.address), (InstanceState::Running, 1, 0, Some(address)));
    let cid = container_id(&v);
    assert_eq!(cid, format!("i-{ID}-g1"));

    // Pulled with the token of the spec; the secret is in the container's
    // environment and nowhere else.
    assert_eq!(w.runtime.pull_auth(), vec![(IMAGE.to_owned(), "registry.example.com".to_owned(), TOKEN.to_owned())]);
    let (_, c) = w.runtime.container(ID).unwrap_or_else(|| panic!("no container"));
    assert_eq!(c.kind, WorkloadKind::App);
    assert_eq!(c.secret_env.get("DATABASE_URL").map(String::as_str), Some(SECRET));
    assert_eq!(c.env.get("PORT").map(String::as_str), Some("8080"));
    assert!(!c.env.values().any(|v| v == SECRET));
    assert_eq!(w.network.attached().get(&cid), Some(&address));

    let hosts = w.ctx.run_dir.join("instances").join(&cid).join("hosts");
    let text = std::fs::read_to_string(&hosts).unwrap_or_default();
    assert!(text.contains("10.90.0.3\tdb.oxarium.internal"), "{text}");
    let inode = std::fs::metadata(&hosts).map(|m| m.ino()).unwrap_or(0);

    // `hosts` converges in place (the container has the file bind-mounted):
    // same file, same task, also when the generation moves with it.
    let moved = spec(json!({
        "image_pull": { "registry": "registry.example.com", "token": TOKEN },
        "secret_env": { "DATABASE_URL": SECRET },
        "hosts": { "db.oxarium.internal": "10.90.0.9", "api.internal": "10.90.0.3" },
        "sleep_after_s": 600,
        "isolation": { "group": "env-a", "ingress_from": [], "egress_routers": ["10.90.0.9"] }
    }));
    s.desired.send_replace(Some(desired(2, &moved)));
    eventually("hosts updated", WAIT, || {
        std::fs::read_to_string(&hosts).ok().filter(|t| t.contains("10.90.0.9\tdb.oxarium.internal"))
    })
    .await;
    let text = std::fs::read_to_string(&hosts).unwrap_or_default();
    assert!(text.contains("10.90.0.3\tapi.internal") && !text.contains("10.90.0.3\tdb."), "{text}");
    assert_eq!(std::fs::metadata(&hosts).map(|m| m.ino()).unwrap_or(1), inode, "written in place");
    let v = until(&s, "generation 2", |v| v.generation == 2 && v.phase == Phase::Running).await;
    assert_eq!(container_id(&v), cid, "no new container for hosts, isolation or sleep_after_s");
    assert_eq!(w.runtime.running().iter().map(|c| c.starts).collect::<Vec<_>>(), vec![1]);

    // A new environment needs a new container: same address, new task.
    let mut changed = moved.clone();
    changed.env.insert("FEATURE".to_owned(), "on".to_owned());
    s.desired.send_replace(Some(desired(3, &changed)));
    let v = until(&s, "replaced", |v| v.generation == 3 && v.phase == Phase::Running).await;
    assert_eq!(container_id(&v), format!("i-{ID}-g3"));
    assert_eq!(v.address, Some(address));
    let containers = w.runtime.containers();
    assert_eq!(containers.len(), 1, "the previous container is gone");
    assert_eq!(containers[0].env.get("FEATURE").map(String::as_str), Some("on"));
    assert!(!w.ctx.run_dir.join("instances").join(&cid).exists(), "its files too");

    // Desired `stopped`: the task stops, the container stays; and back.
    let mut stopped = desired(3, &changed);
    stopped.run = RunState::Stopped;
    s.desired.send_replace(Some(stopped));
    let v = until(&s, "stopped", |v| v.phase == Phase::Stopped).await;
    assert_eq!((v.state, v.started_at), (InstanceState::Stopped, None));
    assert!(w.runtime.running().is_empty());
    assert_eq!(w.runtime.containers().len(), 1);
    s.desired.send_replace(Some(desired(3, &changed)));
    running(&s).await;

    // No longer desired: container, files and state are removed.
    assert!(w.state_file(ID).exists());
    s.desired.send_replace(None);
    until(&s, "gone", |v| v.phase == Phase::Gone).await;
    assert!(w.runtime.containers().is_empty());
    assert!(w.network.attached().is_empty());
    assert!(!w.state_file(ID).exists());

    // Nothing the agent logged or wrote holds the secret or the token.
    let mut texts = vec![("logs".to_owned(), common::captured_logs())];
    for path in walk(w._tmp.path()) {
        texts.push((
            path.display().to_string(),
            String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_default()).into(),
        ));
    }
    assert!(texts[0].1.contains(ID), "logs were captured");
    for (name, text) in &texts {
        assert!(!text.contains(SECRET) && !text.contains("leaktest-s3cr3t"), "{name} holds the secret");
        assert!(!text.contains(TOKEN), "{name} holds the pull token");
    }
}

/// Many images run as another user than root: the three files bind-mounted into `/etc` must
/// be readable by every user, also when the agent's umask (`UMask=0077`) or an earlier agent
/// left them 0600.
#[tokio::test]
async fn an_app_that_does_not_run_as_root_can_read_its_etc_files() {
    use std::os::unix::fs::PermissionsExt as _;
    let w = World::plain();
    let cid = format!("i-{ID}-g1");
    let dir = w.ctx.run_dir.join("instances").join(&cid);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    const FILES: [&str; 3] = ["hosts", "resolv.conf", "hostname"];
    for f in FILES {
        std::fs::write(dir.join(f), b"left behind\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o600)).unwrap_or_else(|e| panic!("{e}"));
    }
    let s =
        w.start(ID, Ipv4Addr::new(10, 96, 7, 21), 1, &spec(json!({ "hosts": { "db.oxarium.internal": "10.90.0.3" } })));
    assert_eq!(container_id(&running(&s).await), cid);
    for f in FILES {
        let mode = std::fs::metadata(dir.join(f)).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o644, "{f}");
    }
    let text = std::fs::read_to_string(dir.join("hosts")).unwrap_or_default();
    assert!(text.contains("10.90.0.3\tdb.oxarium.internal"), "{text}");
    s.desired.send_replace(None);
    until(&s, "gone", |v| v.phase == Phase::Gone).await;
}

/// `/run` is empty after a restart of the server: the files of a spec are written before every start.
#[tokio::test]
async fn files_of_the_spec_are_there_at_every_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let w = World::plain();
    let files = json!([
        { "path": "/etc/app.conf", "content": "a2V5ID0gMQo=", "mode": "0400" },
        { "path": "/entry.sh", "content": "IyEvYmluL3NoCg==", "mode": "0555" }
    ]);
    let folders = json!([
        { "path": "/etc/app", "files": [{ "path": "conf.d/own.conf", "content": "a2V5ID0gMQo=", "mode": "0440" }] }
    ]);
    // What is mounted in a folder has its place there.
    let tmpfs = json!([{ "path": "/etc/app/run" }]);
    let own = json!({ "files": files, "folders": folders, "tmpfs": tmpfs });
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 23), 1, &spec(own));
    let cid = container_id(&running(&s).await);
    let instance = w.ctx.run_dir.join("instances").join(&cid);
    let there = || {
        let file = |path: &str| {
            let path = instance.join(path);
            let mode = std::fs::metadata(&path).ok()?.permissions().mode() & 0o777;
            // Of a directory: nothing.
            Some((std::fs::read_to_string(&path).unwrap_or_default(), mode))
        };
        let folder = ["folders/0", "folders/0/run", "folders/0/conf.d", "folders/0/conf.d/own.conf"];
        ["files/0", "files/1"].into_iter().chain(folder).map(file).collect::<Option<Vec<_>>>()
    };
    // In the order of their paths.
    let expected = vec![
        ("#!/bin/sh\n".to_owned(), 0o555),
        ("key = 1\n".to_owned(), 0o400),
        (String::new(), 0o755),
        (String::new(), 0o755),
        (String::new(), 0o755),
        ("key = 1\n".to_owned(), 0o440),
    ];
    assert_eq!(there(), Some(expected.clone()));

    std::fs::remove_dir_all(&instance).unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 1);
    until(&s, "started again", |v| v.restarts == 1 && v.phase == Phase::Running).await;
    assert_eq!(there(), Some(expected));
    s.desired.send_replace(None);
    until(&s, "gone", |v| v.phase == Phase::Gone).await;
    assert!(!instance.exists());
}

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

#[tokio::test]
async fn a_failed_pull_does_not_leak_the_token_and_gvisor_is_never_downgraded() {
    let w = World::with_runtime(Clock::system(), Duration::from_millis(50), 0, FakeRuntime::without_gvisor());
    w.runtime.require_token(IMAGE, "another-token");
    let s = w.start(
        ID,
        Ipv4Addr::new(10, 96, 7, 21),
        1,
        &spec(json!({ "image_pull": { "registry": "registry.example.com", "token": TOKEN } })),
    );
    let v = until(&s, "pull failed", |v| v.phase == Phase::Failed).await;
    let message = v.message.unwrap_or_default();
    assert!(message.starts_with("image_pull_failed"), "{message}");
    assert!(!message.contains(TOKEN));
    assert!(w.runtime.containers().is_empty());
    assert!(!common::captured_logs().contains(TOKEN));

    // Another instance with the right token is not held back by it; and
    // once the image is on the node, nobody needs a credential for it.
    const THIRD: &str = "0193cccc-0000-7000-8000-000000000009";
    let good = w.start(
        THIRD,
        Ipv4Addr::new(10, 96, 7, 29),
        1,
        &spec(json!({ "image_pull": { "registry": "registry.example.com", "token": "another-token" } })),
    );
    running(&good).await;
    running(&s).await;
    good.desired.send_replace(None);
    s.desired.send_replace(None);
    until(&good, "gone", |v| v.phase == Phase::Gone).await;
    until(&s, "gone", |v| v.phase == Phase::Gone).await;

    // gVisor asked for, not installed: failed, nothing created.
    let s = w.start(OTHER, Ipv4Addr::new(10, 96, 7, 22), 1, &spec(json!({ "sandbox": "gvisor" })));
    let v = until(&s, "sandbox unavailable", |v| v.phase == Phase::Failed).await;
    assert_eq!(v.message.as_deref(), Some("sandbox_unavailable"));
    assert!(w.runtime.containers().is_empty());
}

#[tokio::test(start_paused = true)]
async fn crashes_restart_with_backoff_and_five_in_ten_minutes_is_a_crash_loop() {
    let w = World::plain();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 23), 1, &spec(json!({})));
    let v = running(&s).await;
    let cid = container_id(&v);

    // First crash: restarted after one second, reported `starting` with
    // the reason meanwhile.
    let began = tokio::time::Instant::now();
    w.exit(&cid, 1);
    let v = until(&s, "restarting", |v| v.phase == Phase::Restarting).await;
    assert_eq!(v.state, InstanceState::Starting);
    assert_eq!(v.message.as_deref(), Some("exited with code 1; restarting in 1s"));
    assert_eq!((v.report.last_exit, v.report.exit_code), (Some(LastExit::Error), Some(1)));
    let v = running(&s).await;
    assert_eq!(v.restarts, 1);
    let waited = began.elapsed();
    assert!(waited >= Duration::from_secs(1) && waited < Duration::from_secs(2), "{waited:?}");
    assert_eq!(v.state, InstanceState::Running);

    // Backoff doubles: 2 s, 4 s, 8 s; the fifth failure makes it a loop.
    for (n, backoff) in [(2u32, 2u64), (3, 4), (4, 8)] {
        let began = tokio::time::Instant::now();
        w.exit(&cid, 137);
        let v = until(&s, "restarting", |v| v.phase == Phase::Restarting).await;
        assert_eq!(v.report.last_exit, Some(LastExit::Signal), "killed, not out of memory");
        let v = running(&s).await;
        assert_eq!(v.restarts, n);
        let waited = began.elapsed();
        assert!(waited >= Duration::from_secs(backoff) && waited < Duration::from_secs(backoff + 1), "{n}: {waited:?}");
    }
    w.exit(&cid, 1);
    let v = until(&s, "crash loop", |v| v.state == InstanceState::Failed).await;
    let message = v.message.unwrap_or_default();
    assert!(message.starts_with("crash_loop: exited with code 1 (5 failures in 10 minutes"), "{message}");

    // It is still restarted (at the capped backoff) and stays `failed`
    // until it has run for a minute.
    let v = running(&s).await;
    assert_eq!((v.state, v.restarts), (InstanceState::Failed, 5));
    assert!(v.message.unwrap_or_default().starts_with("crash_loop"));
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert_eq!(view(&s).state, InstanceState::Failed);
    let v = until(&s, "stable", |v| v.state == InstanceState::Running).await;
    assert_eq!((v.message, v.restarts), (None, 5));

    // The failure history survives an agent restart: the next crash within
    // the window is a crash loop at once.
    s.task.abort();
    let s = w.adopt(ID, Ipv4Addr::new(10, 96, 7, 23), 1, &spec(json!({}))).await;
    let v = running(&s).await;
    assert_eq!(v.restarts, 5);
    w.exit(&cid, 1);
    until(&s, "crash loop again", |v| v.state == InstanceState::Failed && v.phase != Phase::Running).await;

    // A new generation starts with a clean record.
    let mut next = spec(json!({}));
    next.env.insert("FIXED".to_owned(), "1".to_owned());
    s.desired.send_replace(Some(desired(2, &next)));
    let v = until(&s, "new generation", |v| v.generation == 2 && v.phase == Phase::Running).await;
    assert_eq!((v.state, v.restarts), (InstanceState::Running, 0));
}

#[tokio::test(start_paused = true)]
async fn an_oom_kill_is_reported_and_restarted() {
    let w = World::plain();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 24), 1, &spec(json!({})));
    let cid = container_id(&running(&s).await);
    let cgroup = w.cgroup(&cid);
    std::fs::write(cgroup.join("memory.events"), "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\n")
        .unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 137);
    let v = until(&s, "oom", |v| v.report.last_exit == Some(LastExit::Oom)).await;
    assert_eq!(v.report.exit_code, Some(137));
    assert!(v.message.unwrap_or_default().starts_with("out of memory (exit code 137)"));
    let v = running(&s).await;
    assert_eq!((v.restarts, v.report.last_exit), (1, Some(LastExit::Oom)), "restarted, the reason stays reported");
    // The same counter value later is not a second OOM.
    w.exit(&cid, 2);
    let v = until(&s, "plain exit", |v| v.report.exit_code == Some(2)).await;
    assert_eq!(v.report.last_exit, Some(LastExit::Error));
    // The instance's log says what happened to it.
    assert_eq!(
        w.system_lines()[..4],
        ["started", "oom_killed: out of memory (exit code 137)", "started", "exited with code 2"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_one_off_reports_its_exit_code_and_runs_once_per_generation() {
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 25);
    let once = spec(json!({ "restart": "never" }));
    let s = w.start(ID, address, 1, &once);
    let v = running(&s).await;
    let cid = container_id(&v);
    assert_eq!(v.state, InstanceState::Running);
    w.exit(&cid, 3);
    let v = until(&s, "stopped", |v| v.phase == Phase::Stopped).await;
    assert_eq!(
        (v.state, v.report.exit_code, v.report.last_exit),
        (InstanceState::Stopped, Some(3), Some(LastExit::Error))
    );
    assert_eq!(v.message.as_deref(), Some("exited with code 3"));
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(w.runtime.containers().iter().map(|c| c.starts).collect::<Vec<_>>(), vec![1], "never restarted");

    // Not after an agent restart either.
    s.task.abort();
    let s = w.adopt(ID, address, 1, &once).await;
    let v = until(&s, "stopped again", |v| v.phase == Phase::Stopped).await;
    assert_eq!(v.report.exit_code, Some(3));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(w.runtime.containers().iter().map(|c| c.starts).collect::<Vec<_>>(), vec![1]);

    // A new generation runs again; exit 0 is `stopped` with code 0.
    s.desired.send_replace(Some(desired(2, &once)));
    let v = until(&s, "second run", |v| v.generation == 2 && v.phase == Phase::Running).await;
    let cid = container_id(&v);
    assert_eq!(cid, format!("i-{ID}-g2"));
    w.exit(&cid, 0);
    let v = until(&s, "succeeded", |v| v.phase == Phase::Stopped).await;
    assert_eq!((v.report.exit_code, v.report.last_exit, v.message), (Some(0), None, None));

    // A run the agent did not see end (node restart) is not repeated.
    s.desired.send_replace(Some(desired(3, &once)));
    let v = until(&s, "third run", |v| v.generation == 3 && v.phase == Phase::Running).await;
    let cid = container_id(&v);
    s.task.abort();
    let _ = s.task.await;
    w.runtime.delete_task(&cid).await.unwrap_or_else(|e| panic!("{e}"));
    let s = w.adopt(ID, address, 3, &once).await;
    let v = until(&s, "interrupted", |v| v.phase == Phase::Failed).await;
    assert!(v.message.unwrap_or_default().starts_with("interrupted"));
    tokio::time::sleep(Duration::from_secs(60)).await;
    let (_, c) = w.runtime.container(ID).unwrap_or_else(|| panic!("no container"));
    assert_eq!(c.starts, 1);
}

/// Something that fills a database, say: it is started again until it has done its work, and then never.
#[tokio::test(start_paused = true)]
async fn a_service_that_may_end_runs_until_it_has() {
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 26);
    let seeder = spec(json!({ "restart": "on_failure" }));
    let starts = || w.runtime.container(ID).map(|(_, c)| c.starts);
    let s = w.start(ID, address, 1, &seeder);
    let cid = container_id(&running(&s).await);
    // The database does not answer yet.
    w.exit(&cid, 1);
    until(&s, "restarting", |v| v.phase == Phase::Restarting).await;
    assert_eq!(running(&s).await.restarts, 1);
    // The server goes down before the work is done.
    s.task.abort();
    let _ = s.task.await;
    w.runtime.delete_task(&cid).await.unwrap_or_else(|e| panic!("{e}"));
    let s = w.adopt(ID, address, 1, &seeder).await;
    running(&s).await;
    w.exit(&cid, 0);
    let v = until(&s, "its end", |v| v.phase == Phase::Stopped).await;
    assert_eq!((v.state, v.report.exit_code, v.report.last_exit), (InstanceState::Stopped, Some(0), None));
    assert_eq!((v.message, v.healthy, v.restarts), (None, None, 1));
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(starts(), Some(3));
    assert_eq!(op(&s, AppOp::Restart).await, Err("instance_not_running".to_owned()));

    // Neither another agent nor the server's next start begins it again, nor a generation that needs no new container.
    s.task.abort();
    let s = w.adopt(ID, address, 1, &seeder).await;
    until(&s, "still at its end", |v| v.phase == Phase::Stopped && v.report.exit_code == Some(0)).await;
    s.desired.send_replace(Some(desired(2, &seeder)));
    until(&s, "the same again", |v| v.generation == 2 && v.phase == Phase::Stopped).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(starts(), Some(3));

    // The next version has work to do, and ends while no agent looks.
    let mut next = seeder.clone();
    next.env.insert("VERSION".to_owned(), "2".to_owned());
    s.desired.send_replace(Some(desired(3, &next)));
    let v = until(&s, "the next version", |v| v.generation == 3 && v.phase == Phase::Running).await;
    s.task.abort();
    let _ = s.task.await;
    w.exit(&container_id(&v), 0);
    let s = w.adopt(ID, address, 3, &next).await;
    until(&s, "its end again", |v| v.phase == Phase::Stopped && v.report.exit_code == Some(0)).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(starts(), Some(1));

    // Whoever wants it to run all the time gets that.
    next = spec(json!({}));
    next.env.insert("VERSION".to_owned(), "2".to_owned());
    s.desired.send_replace(Some(desired(4, &next)));
    until(&s, "it runs", |v| v.generation == 4 && v.phase == Phase::Running).await;
}

/// The agent ends such a service for a backup, for a restart, or to save memory. Many programs leave with code 0 then.
#[tokio::test(start_paused = true)]
async fn what_the_agent_ends_has_not_come_to_its_end() {
    const VOLUME: &str = "0193cccc-0000-7000-8000-0000000000ac";
    let w = World::plain();
    let worker = spec(json!({ "restart": "on_failure", "volumes": [{ "id": VOLUME, "path": "/data" }] }));
    let s = w.start(ID, LOCAL, 1, &worker);
    let cid = container_id(&running(&s).await);
    let rest = w.ctx.volume_locks.rest(vec![VOLUME.to_owned()]);
    until(&s, "it rests", |v| v.phase == Phase::Pending).await;
    drop(rest);
    assert_eq!(running(&s).await.restarts, 0);

    // It takes longer to end than the agent waits.
    w.runtime.refuse_stops(1);
    assert!(op(&s, AppOp::Restart).await.is_err());
    w.exit(&cid, 0);
    until(&s, "it is started again", |v| v.phase == Phase::Restarting).await;
    assert_eq!(running(&s).await.restarts, 1);
    // And so long that another agent finds it ended.
    w.runtime.refuse_stops(1);
    assert!(op(&s, AppOp::Restart).await.is_err());
    s.task.abort();
    let _ = s.task.await;
    w.exit(&cid, 0);
    let s = w.adopt(ID, LOCAL, 1, &worker).await;
    until(&s, "it is started again", |v| v.phase == Phase::Restarting).await;
    running(&s).await;

    w.exit(&cid, 0);
    until(&s, "its end", |v| v.phase == Phase::Stopped).await;
}

#[tokio::test]
async fn an_idle_service_sleeps_and_a_wake_starts_it_again() {
    let w = World::plain();
    let (_listener, port) = listener();
    let mut sleepy = web(port, json!({ "sleep_after_s": 10 }));
    if let Some(app) = sleepy.app.as_mut() {
        app.sleep_after_s = Some(1);
    }
    // A client is connected: it stays awake however long.
    w.network.set_connections(LOCAL, port, 2);
    let s = w.start(ID, LOCAL, 1, &sleepy);
    let v = running(&s).await;
    let cid = container_id(&v);
    assert_eq!(v.port, Some(port));
    let v = until(&s, "connections counted", |v| v.report.connections == 2).await;
    assert!(v.report.last_active_at.is_some());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(view(&s).phase, Phase::Running);

    // Visitors who are gone before a look can meet them: awake as long, and
    // none of them is reported as connected.
    w.network.set_flows(LOCAL, port, Flows { open: 0, ended: 1 });
    until(&s, "nobody connected", |v| v.report.connections == 0).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(view(&s).phase, Phase::Running);

    // Nothing connected for `sleep_after_s`: the task is stopped, the
    // container, its address and its image stay.
    w.network.set_connections(LOCAL, port, 0);
    let idle_from = std::time::Instant::now();
    let v = until(&s, "sleeping", |v| v.phase == Phase::Sleeping).await;
    assert!(idle_from.elapsed() >= Duration::from_millis(950), "{:?}", idle_from.elapsed());
    assert_eq!((v.state, v.started_at, v.healthy), (InstanceState::Sleeping, None, None));
    assert_eq!(v.address, Some(LOCAL));
    assert_eq!(w.runtime.stops(), vec![cid.clone()]);
    let (id, c) = w.runtime.container(ID).unwrap_or_else(|| panic!("the container is kept"));
    assert_eq!((id.as_str(), c.task.is_none(), c.starts), (cid.as_str(), true, 1));
    assert!(w.runtime.images().contains(IMAGE));
    assert!(w.network.attached().contains_key(&cid), "the address stays attached");

    // It stays asleep (also over an agent restart) until it is woken.
    s.task.abort();
    let s = w.adopt(ID, LOCAL, 1, &sleepy).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(view(&s).phase, Phase::Sleeping);
    assert!(w.runtime.running().is_empty());

    // Wakes coalesce into one start. Until the woken task is ready the
    // instance still reports `sleeping` (never `starting`, which would take
    // it out of the routers' upstreams while the wake call is answered).
    let mut seen = s.view.clone();
    let states = tokio::spawn(async move {
        let mut states = Vec::new();
        loop {
            let (phase, state) = {
                let v = seen.borrow_and_update();
                (v.phase, v.state)
            };
            states.push((phase, state));
            if phase == Phase::Running || seen.changed().await.is_err() {
                return states;
            }
        }
    });
    s.wake.notify_one();
    s.wake.notify_one();
    let v = running(&s).await;
    let states = states.await.unwrap_or_else(|e| panic!("{e}"));
    assert!(
        states.iter().all(|(phase, state)| match phase {
            Phase::Running => *state == InstanceState::Running,
            _ => *state == InstanceState::Sleeping,
        }),
        "{states:?}"
    );
    assert!(states.contains(&(Phase::Starting, InstanceState::Sleeping)), "{states:?}");
    assert_eq!((v.state, container_id(&v)), (InstanceState::Running, cid.clone()));
    assert_eq!(w.runtime.running().iter().map(|c| c.starts).collect::<Vec<_>>(), vec![2]);
    assert_eq!(v.restarts, 0, "a wake is not a restart");

    // A wake of a running instance counts as activity: the idle clock
    // starts again.
    tokio::time::sleep(Duration::from_millis(700)).await;
    s.wake.notify_one();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(view(&s).phase, Phase::Running);
    until(&s, "sleeping again", |v| v.phase == Phase::Sleeping).await;
    assert_eq!(w.system_lines(), ["started", "slept", "woke", "slept"]);
}

#[tokio::test]
async fn a_wake_under_memory_pressure_puts_the_longest_idle_instance_to_sleep() {
    // The reserve can never be met: every wake finds memory short.
    let w = World::new(Clock::system(), Duration::from_millis(50), u64::MAX);
    let (_l1, sleeper_port) = listener();
    let (_l2, idle_port) = listener();
    let (_l3, busy_port) = listener();
    let short = |port: u16, sleep_after: u32| {
        let mut s = web(port, json!({ "sleep_after_s": 3600 }));
        if let Some(app) = s.app.as_mut() {
            app.sleep_after_s = Some(sleep_after);
        }
        s
    };
    const BUSY: &str = "0193cccc-0000-7000-8000-000000000003";
    w.network.set_connections(LOCAL, busy_port, 1);
    let sleeper = w.start(ID, LOCAL, 1, &short(sleeper_port, 1));
    let idle = w.start(OTHER, LOCAL, 1, &short(idle_port, 3600));
    let busy = w.start(BUSY, LOCAL, 1, &short(busy_port, 3600));
    running(&idle).await;
    running(&busy).await;
    until(&sleeper, "sleeping", |v| v.phase == Phase::Sleeping).await;
    assert_eq!(view(&idle).phase, Phase::Running, "an hour of idle time allowed");

    sleeper.wake.notify_one();
    running(&sleeper).await;
    let v = until(&idle, "put to sleep for memory", |v| v.phase == Phase::Sleeping).await;
    assert_eq!(v.state, InstanceState::Sleeping);
    assert_eq!(view(&busy).phase, Phase::Running, "an instance with clients is never put to sleep");
}

/// A local HTTP server answering 200 while `healthy` is set, else 500.
fn http_server() -> (u16, Arc<std::sync::atomic::AtomicBool>) {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    let (listener, port) = listener();
    let healthy = Arc::new(AtomicBool::new(true));
    let flag = healthy.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let status = if flag.load(Ordering::SeqCst) { "200 OK" } else { "500 Internal Server Error" };
            let _ = stream
                .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
        }
    });
    (port, healthy)
}

#[tokio::test]
async fn failed_health_checks_and_start_timeouts_restart_the_instance() {
    use std::sync::atomic::Ordering;
    let w = World::plain();
    let (port, healthy) = http_server();
    let checked = web(
        port,
        json!({ "health": { "http_path": "/healthz", "port": port, "interval_s": 1, "timeout_s": 1, "failure_threshold": 2 } }),
    );
    let s = w.start(ID, LOCAL, 1, &checked);
    let v = running(&s).await;
    assert_eq!((v.healthy, v.port), (Some(true), Some(port)));
    let cid = container_id(&v);
    // The check starts failing: two failures later the task is stopped and
    // started again, and stays `starting` until the check passes.
    healthy.store(false, Ordering::SeqCst);
    let failing_from = std::time::Instant::now();
    let v = until(&s, "unhealthy", |v| v.phase == Phase::Restarting).await;
    assert!(failing_from.elapsed() >= Duration::from_millis(1000), "one failure is not enough");
    let message = v.message.unwrap_or_default();
    assert!(message.starts_with("unhealthy: ") && message.contains("500"), "{message}");
    assert_eq!(w.runtime.stops(), vec![cid]);
    let v = until(&s, "starting again", |v| v.phase == Phase::Starting).await;
    assert_eq!((v.state, v.healthy), (InstanceState::Starting, None));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(view(&s).phase, Phase::Starting);
    healthy.store(true, Ordering::SeqCst);
    let v = running(&s).await;
    assert_eq!((v.restarts, v.healthy, v.message), (1, Some(true), None));

    // Not ready within `start_timeout_s` (the port accepts, nothing
    // answers): a failure like a crash.
    let (_silent, port) = listener();
    let slow = web(
        port,
        json!({ "health": { "http_path": "/healthz", "port": port, "interval_s": 1, "timeout_s": 1,
                            "failure_threshold": 1, "start_timeout_s": 1 } }),
    );
    let s = w.start(OTHER, LOCAL, 1, &slow);
    let v = until(&s, "start timeout", |v| v.phase == Phase::Restarting).await;
    let why = format!("start_timeout: not ready within 1s: GET /healthz on port {port}: no response within 1s");
    assert_eq!(v.message, Some(format!("{why}; restarting in 1s")));
    assert!(w.runtime.stops().iter().any(|c| c.contains(OTHER)), "the task that never got ready is stopped");
    // Why it is started once more, while it is.
    let v = until(&s, "the next try", |v| v.phase == Phase::Starting).await;
    assert_eq!((v.state, v.message), (InstanceState::Starting, Some(why)));
}

/// A service whose file says that a command tells how it is.
fn asked(extra: Value) -> ContainerSpec {
    let mut health = json!({ "command": ["/bin/check", "it"], "interval_s": 5, "failure_threshold": 2 });
    if let (Some(health), Some(extra)) = (health.as_object_mut(), extra.as_object()) {
        health.extend(extra.clone());
    }
    let ports = json!([{ "name": "main", "container_port": 5432, "protocol": "tcp" }]);
    spec(json!({ "ports": ports, "health": health }))
}

#[tokio::test(start_paused = true)]
async fn a_health_command_says_when_an_app_is_ready_and_is_not_asked_all_the_time() {
    let w = World::plain();
    w.runtime.answer(Some(Err("exit code 1")));
    let began = tokio::time::Instant::now();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 40), 1, &asked(json!({})));
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!((view(&s).phase, view(&s).healthy), (Phase::Starting, None));
    let checks = w.runtime.checks();
    let (_, container, command) = &checks[0];
    assert_eq!((container.as_str(), command.join(" ")), (format!("i-{ID}-g1").as_str(), "/bin/check it".to_owned()));
    // At 1, 2, 4 and 8 seconds, then every 5.
    assert!((6..=7).contains(&checks.len()), "{checks:?}");
    let first = checks[0].0.duration_since(began);
    assert!(first >= Duration::from_secs(1) && first < Duration::from_secs(2), "{first:?}");

    w.runtime.answer(Some(Ok(())));
    let v = running(&s).await;
    assert_eq!((v.healthy, v.port), (Some(true), Some(5432)));
    let before = w.runtime.checks().len();
    tokio::time::sleep(Duration::from_secs(600)).await;
    let checks = w.runtime.checks().len() - before;
    assert!((18..=20).contains(&checks), "every 30 s, not every 5: {checks}");

    w.runtime.answer(Some(Err("exit code 1")));
    let v = within(&s, "unhealthy", Duration::from_secs(70), |v| v.phase == Phase::Restarting).await;
    assert_eq!(v.message.as_deref(), Some("unhealthy: exit code 1; restarting in 1s"));
}

#[tokio::test(start_paused = true)]
async fn checks_that_failed_while_the_server_stood_still_do_not_restart_an_app() {
    let w = World::plain();
    w.runtime.answer(Some(Ok(())));
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 43), 1, &asked(json!({})));
    let cid = container_id(&running(&s).await);
    w.runtime.stand_still(1);
    w.runtime.answer(Some(Err("timed out")));
    let before = w.runtime.checks().len();
    let v = within(&s, "unhealthy", Duration::from_secs(150), |v| v.phase == Phase::Restarting).await;
    assert_eq!(v.message.as_deref(), Some("unhealthy: timed out; restarting in 1s"));
    assert_eq!(w.runtime.checks().len() - before, 4, "two do not count, two more end it");
    assert_eq!(w.runtime.stops(), vec![cid.clone()]);
    s.task.abort();

    // One that may come to its end still may after it was left alone.
    w.runtime.stand_still(1);
    w.runtime.answer(Some(Ok(())));
    let health = json!({ "command": ["/bin/check"], "interval_s": 5, "failure_threshold": 1 });
    let ports = json!([{ "name": "main", "container_port": 5432, "protocol": "tcp" }]);
    let seeder = spec(json!({ "restart": "on_failure", "ports": ports, "health": health }));
    let s = w.start(OTHER, Ipv4Addr::new(10, 96, 7, 44), 1, &seeder);
    let seeds = container_id(&running(&s).await);
    w.runtime.answer(Some(Err("timed out")));
    let before = w.runtime.checks().len();
    eventually("asked", Duration::from_secs(40), || (w.runtime.checks().len() > before).then_some(())).await;
    w.runtime.answer(Some(Ok(())));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!((view(&s).phase, w.runtime.stops()), (Phase::Running, vec![cid]));
    w.exit(&seeds, 0);
    until(&s, "its end", |v| v.phase == Phase::Stopped).await;
}

#[tokio::test(start_paused = true)]
async fn a_health_command_that_does_not_end_holds_nothing_up() {
    let w = World::plain();
    let slow = asked(json!({ "timeout_s": 3600, "start_timeout_s": 20 }));
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 41), 1, &slow);
    let v = within(&s, "start timeout", Duration::from_secs(30), |v| v.phase == Phase::Restarting).await;
    assert_eq!(v.message.as_deref(), Some("start_timeout: not ready within 20s; restarting in 1s"));
    assert_eq!(w.runtime.checks().len(), 1, "one at a time");

    // The next start asks anew, and while a ready one is asked the end of its task is seen.
    w.runtime.answer(Some(Ok(())));
    let cid = container_id(&running(&s).await);
    w.runtime.answer(None);
    let before = w.runtime.checks().len();
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_eq!(w.runtime.checks().len(), before + 1);
    w.exit(&cid, 1);
    let v = until(&s, "the exit", |v| v.phase == Phase::Restarting).await;
    assert_eq!(v.message.as_deref(), Some("exited with code 1; restarting in 2s"));

    // One that is never ready says why.
    w.runtime.answer(Some(Err("no such program")));
    let said = |v: &AppView| v.message.as_deref().is_some_and(|m| m.contains("no such program"));
    let v = within(&s, "start timeout", Duration::from_secs(30), said).await;
    assert_eq!(v.message.as_deref(), Some("start_timeout: not ready within 20s: no such program; restarting in 4s"));
}

#[tokio::test(start_paused = true)]
async fn an_app_that_was_starting_when_the_agent_ended_goes_on_starting() {
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 42);
    let checked = asked(json!({}));
    w.runtime.answer(Some(Err("exit code 1")));
    let s = w.start(ID, address, 1, &checked);
    until(&s, "starting", |v| v.phase == Phase::Starting).await;
    s.task.abort();
    let s = w.adopt(ID, address, 1, &checked).await;
    until(&s, "still starting", |v| v.phase == Phase::Starting).await;
    w.runtime.answer(Some(Ok(())));
    assert_eq!(running(&s).await.healthy, Some(true));

    // One that is ready stays so, and its first check comes at once.
    s.task.abort();
    let (before, now) = (w.runtime.checks().len(), tokio::time::Instant::now());
    let s = w.adopt(ID, address, 1, &checked).await;
    let v = until(&s, "well", |v| v.healthy == Some(true)).await;
    assert_eq!((v.phase, v.restarts), (Phase::Running, 0));
    assert!(w.runtime.checks().len() == before + 1 && now.elapsed() < Duration::from_secs(2));
    assert_eq!(w.runtime.containers().iter().map(|c| c.starts).collect::<Vec<_>>(), vec![1]);
}

#[tokio::test(start_paused = true)]
async fn a_cron_instance_runs_once_per_due_minute() {
    let start = datetime!(2026-03-01 10:00:20 UTC);
    let w = World::new(Clock::starting_at(start), Duration::from_millis(50), 0);
    let address = Ipv4Addr::new(10, 96, 7, 30);
    let job = spec(json!({ "schedule": { "cron": "* * * * *", "timeout_s": 90 } }));
    let s = w.start(ID, address, 1, &job);

    // Between runs: image pulled, no container, reported `running`.
    let v = within(&s, "armed", MINUTES, |v| v.phase == Phase::Armed).await;
    assert_eq!((v.state, v.report.runs.as_ref().map(Vec::len)), (InstanceState::Running, Some(0)));
    assert!(w.runtime.images().contains(IMAGE));
    assert!(w.runtime.containers().is_empty());
    assert_eq!(op(&s, AppOp::Restart).await, Err("instance_not_running".to_owned()));

    // 10:01: the first run.
    let v = within(&s, "first run", MINUTES, |v| v.phase == Phase::Running).await;
    let runs = v.report.runs.clone().unwrap_or_default();
    assert_eq!(runs.len(), 1);
    assert_eq!((runs[0].scheduled_for, runs[0].state), (datetime!(2026-03-01 10:01:00 UTC), RunOutcome::Running));
    assert!(
        runs[0]
            .started_at
            .is_some_and(|t| t >= runs[0].scheduled_for && t < runs[0].scheduled_for + Duration::from_secs(2))
    );
    let cid = container_id(&v);
    // A manual run while one is in progress starts nothing.
    assert_eq!(op(&s, AppOp::Run).await, Ok(json!({ "started": false })));
    w.exit(&cid, 0);
    let v = within(&s, "first run ended", MINUTES, |v| v.phase == Phase::Armed).await;
    let runs = v.report.runs.clone().unwrap_or_default();
    assert_eq!((runs[0].state, runs[0].exit_code), (RunOutcome::Succeeded, Some(0)));
    assert!(runs[0].finished_at.is_some());

    // The same minute is never run twice, also not by a new agent process.
    s.task.abort();
    let _ = s.task.await;
    let s = w.adopt(ID, address, 1, &job).await;
    within(&s, "armed again", MINUTES, |v| v.phase == Phase::Armed).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(view(&s).report.runs.map(|r| r.len()), Some(1), "still the one run for 10:01");

    // 10:02: second run; it fails with exit 4.
    let v = within(&s, "second run", MINUTES, |v| v.phase == Phase::Running).await;
    let cid = container_id(&v);
    w.exit(&cid, 4);
    let v = within(&s, "second run ended", MINUTES, |v| v.phase == Phase::Armed).await;
    let runs = v.report.runs.clone().unwrap_or_default();
    assert_eq!(runs.len(), 2);
    assert_eq!(
        (runs[1].scheduled_for, runs[1].state, runs[1].exit_code),
        (datetime!(2026-03-01 10:02:00 UTC), RunOutcome::Failed, Some(4))
    );
    assert_eq!(v.message.as_deref(), Some("last run: exited with code 4"));
    assert_eq!((v.report.last_exit, v.report.exit_code), (Some(LastExit::Error), Some(4)));

    // Accepted runs leave the report.
    s.acks.send(runs).unwrap_or_else(|e| panic!("{e}"));
    within(&s, "acknowledged", MINUTES, |v| v.report.runs.as_ref().is_some_and(Vec::is_empty)).await;

    // 10:03: a run that is still going at 10:04 makes 10:04 a skipped run,
    // and is stopped at its timeout (90 s).
    let v = within(&s, "third run", MINUTES, |v| v.phase == Phase::Running).await;
    let cid = container_id(&v);
    let v = within(&s, "third run ended", MINUTES, |v| v.phase == Phase::Armed).await;
    let runs = v.report.runs.clone().unwrap_or_default();
    let states: Vec<_> = runs.iter().map(|r| (r.scheduled_for, r.state)).collect();
    assert_eq!(
        states,
        vec![
            (datetime!(2026-03-01 10:03:00 UTC), RunOutcome::Timeout),
            (datetime!(2026-03-01 10:04:00 UTC), RunOutcome::SkippedOverlap),
        ]
    );
    assert!(w.runtime.stops().contains(&cid));
    let took = runs[0].finished_at.zip(runs[0].started_at).map(|(end, begin)| (end - begin).whole_seconds());
    assert!(took.is_some_and(|s| (90..=92).contains(&s)), "{took:?}");
    assert_eq!(v.message.as_deref(), Some("last run: timeout after 90s"));

    // `instance.run` between runs starts one now.
    assert_eq!(op(&s, AppOp::Run).await, Ok(json!({ "started": true })));
    let v = view(&s);
    assert_eq!(v.phase, Phase::Running);
    let cid = container_id(&v);
    let manual = v.report.runs.clone().unwrap_or_default();
    assert_eq!(manual.len(), 3);
    w.exit(&cid, 0);
    within(&s, "manual run ended", MINUTES, |v| v.phase == Phase::Armed).await;
    assert_eq!(w.runtime.containers().len(), 1, "one container per run; the last is kept for its log");

    // A new image is used from the next run on.
    let next_image = IMAGE.replace(&"a".repeat(64), &"b".repeat(64));
    let mut next = job.clone();
    next.image = next_image.parse().unwrap_or_else(|e| panic!("{e}"));
    s.desired.send_replace(Some(desired(2, &next)));
    let v = within(&s, "run on the new image", MINUTES, |v| v.generation == 2 && v.phase == Phase::Running).await;
    assert_eq!(container_id(&v), format!("i-{ID}-g2"));
    assert_eq!(w.runtime.containers().iter().map(|c| c.image.clone()).collect::<Vec<_>>(), vec![next_image]);

    // Stopped: the run is stopped, nothing fires any more.
    let mut stopped = desired(2, &next);
    stopped.run = RunState::Stopped;
    s.desired.send_replace(Some(stopped));
    let v = within(&s, "stopped", MINUTES, |v| v.phase == Phase::Stopped).await;
    let count = v.report.runs.map(|r| r.len());
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(view(&s).report.runs.map(|r| r.len()), count);
    assert!(w.runtime.running().is_empty());
    assert_eq!(op(&s, AppOp::Run).await, Err("instance_not_running".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn a_schedule_is_followed_and_a_restart_operation_restarts_a_service() {
    // 03:30 every day; it is 03:28.
    let w = World::new(Clock::starting_at(datetime!(2026-03-01 03:28:10 UTC)), Duration::from_millis(50), 0);
    let job = spec(json!({ "schedule": { "cron": "30 3 * * *" } }));
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 31), 1, &job);
    within(&s, "armed", MINUTES, |v| v.phase == Phase::Armed).await;
    let began = tokio::time::Instant::now();
    let v = within(&s, "the run", MINUTES, |v| v.phase == Phase::Running).await;
    let waited = began.elapsed().as_secs();
    assert!((109..=111).contains(&waited), "{waited}");
    let runs = v.report.runs.unwrap_or_default();
    assert_eq!(runs[0].scheduled_for, datetime!(2026-03-01 03:30:00 UTC));
    assert_eq!(op(&s, AppOp::Run).await, Ok(json!({ "started": false })));

    // `instance.restart` of a service: stopped and started, counted.
    let service = w.start(OTHER, Ipv4Addr::new(10, 96, 7, 32), 1, &spec(json!({})));
    running(&service).await;
    assert_eq!(op(&service, AppOp::Run).await, Err("not_a_cron_instance".to_owned()));
    let result = op(&service, AppOp::Restart).await.unwrap_or_else(|e| panic!("{e}"));
    assert!(result.get("started_at").is_some());
    let v = running(&service).await;
    assert_eq!(v.restarts, 1);
    let (_, c) = w.runtime.container(OTHER).unwrap_or_else(|| panic!("no container"));
    assert_eq!(c.starts, 2);
}

/// A gVisor sandbox empties its network namespace when it starts: every
/// start after the first one gets a new namespace. runc keeps its own.
#[tokio::test(start_paused = true)]
async fn a_gvisor_instance_gets_a_new_network_namespace_for_every_later_start() {
    let w = World::plain();
    let detached = || w.network.detached.lock().map(|d| d.clone()).unwrap_or_default();
    let address = Ipv4Addr::new(10, 96, 7, 50);
    let s = w.start(ID, address, 1, &spec(json!({ "sandbox": "gvisor" })));
    let cid = container_id(&running(&s).await);
    assert!(detached().is_empty(), "the first start uses the namespace it was created with");
    w.exit(&cid, 1);
    until(&s, "restarted", |v| v.phase == Phase::Running && v.restarts == 1).await;
    assert_eq!(detached(), std::slice::from_ref(&cid));
    assert_eq!(w.network.attached().get(&cid), Some(&address), "attached again, with the same address");
    w.exit(&cid, 1);
    until(&s, "restarted again", |v| v.phase == Phase::Running && v.restarts == 2).await;
    assert_eq!(detached().len(), 2);

    let plain = w.start(OTHER, Ipv4Addr::new(10, 96, 7, 51), 1, &spec(json!({})));
    let other = container_id(&running(&plain).await);
    w.exit(&other, 1);
    until(&plain, "runc restarted", |v| v.phase == Phase::Running && v.restarts == 1).await;
    assert_eq!(detached().len(), 2, "a runc container keeps its namespace");
}

/// A task that a stop did not end is ended and deleted before its network is
/// touched; while it cannot be ended its network stays and the start waits.
#[tokio::test(start_paused = true)]
async fn a_start_never_touches_the_network_of_a_task_that_still_lives() {
    let w = World::plain();
    let detached = || w.network.detached.lock().map(|d| d.clone()).unwrap_or_default();
    let address = Ipv4Addr::new(10, 96, 7, 52);
    let s = w.start(ID, address, 1, &spec(json!({ "sandbox": "gvisor" })));
    let cid = container_id(&running(&s).await);
    // The task fails, and comes back as one that no stop ends.
    w.exit(&cid, 1);
    until(&s, "restarting", |v| v.phase == Phase::Restarting).await;
    w.runtime.revive(&cid);
    w.runtime.refuse_stops(1);
    let v = until(&s, "cannot end", |v| {
        v.message.as_deref().is_some_and(|m| m.starts_with("the previous task cannot be ended: "))
    })
    .await;
    assert!(w.runtime.task_running(&cid), "{v:?}");
    assert!(detached().is_empty(), "no detach while the task lives");
    assert_eq!(w.network.attached().get(&cid), Some(&address), "its network stays");
    // The next try ends it, then the network is new, then it starts.
    let v = until(&s, "restarted", |v| v.phase == Phase::Running && v.restarts == 1).await;
    assert_eq!(w.runtime.stops(), vec![cid.clone()], "ended before its network was touched");
    assert_eq!(detached(), vec![cid.clone()]);
    assert_eq!(w.network.attached().get(&cid), Some(&address));
    assert_eq!(v.state, InstanceState::Running);
}

/// What an app counts and what it may take are two numbers. The second one needs no new container.
#[tokio::test]
async fn a_limit_apart_from_what_an_app_counts_changes_while_it_runs() {
    let w = World::plain();
    let of = |max: u64| {
        spec(json!({ "resources": { "cpu_millis": 100, "memory_bytes": 33_554_432, "memory_max_bytes": max } }))
    };
    let cid = format!("i-{ID}-g1");
    let cgroup = w.cgroup(&cid);
    let read = |name: &str| std::fs::read_to_string(cgroup.join(name)).unwrap_or_default();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 27), 1, &of(1 << 30));
    running(&s).await;
    // Above it is room for files, and for those who write.
    let limits = || (read("memory.high"), read("memory.max"));
    let expected = |max: u64| ((max + (32 << 20)).to_string(), (max + (64 << 20)).to_string());
    assert_eq!(limits(), expected(1 << 30));

    s.desired.send_replace(Some(desired(2, &of(2 << 30))));
    let v = until(&s, "generation 2", |v| v.generation == 2 && v.phase == Phase::Running).await;
    eventually("the new limit", WAIT, || Some(()).filter(|()| limits() == expected(2 << 30))).await;
    assert_eq!(container_id(&v), cid);
    assert_eq!(w.runtime.running().iter().map(|c| c.starts).collect::<Vec<_>>(), [1]);
}

/// What a cgroup has of memory: what its processes keep themselves, and pages of files.
fn holds(cgroup: &std::path::Path, own: u64, files: u64) {
    let write = |name: &str, text: String| std::fs::write(cgroup.join(name), text).unwrap_or_else(|e| panic!("{e}"));
    write("memory.stat", format!("anon {}\nfile {files}\npagetables {}\nshmem 0\n", own - own / 64, own / 64));
    write("memory.current", (own + files).to_string());
}

/// Counts once more in a cgroup that the kernel has made it wait.
fn hold_back(cgroup: &std::path::Path) {
    let file = cgroup.join("memory.events");
    let times = std::fs::read_to_string(&file).unwrap_or_default().lines().count();
    std::fs::write(&file, "high 1\n".repeat(times + 1)).unwrap_or_else(|e| panic!("{e}"));
}

/// The limit of an app is about what it keeps itself. The usual looks at one are too far apart for one that leaks: the
/// kernel tells when it makes it wait.
#[tokio::test(start_paused = true)]
async fn an_app_that_keeps_more_than_its_limit_is_ended_at_once() {
    const LIMIT: u64 = 32 << 20;
    let w = World::new(Clock::system(), Duration::from_secs(3600), 0);
    let cid = format!("i-{ID}-g1");
    let cgroup = w.cgroup(&cid);
    holds(&cgroup, 1 << 20, 0);
    hold_back(&cgroup);
    let ends = |many: usize| {
        let runtime = w.runtime.clone();
        async move { eventually("the end", WAIT, || Some(()).filter(|()| runtime.ends().len() == many)).await }
    };
    let above = || {
        ["memory.high", "memory.max"].map(|name| {
            let text = std::fs::read_to_string(cgroup.join(name)).unwrap_or_default();
            text.parse::<u64>().unwrap_or_default().saturating_sub(LIMIT) >> 20
        })
    };
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 28), 1, &spec(json!({})));
    running(&s).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(above(), [0, 64], "the kernel tells at the limit itself");

    // Files may fill all the room that there is.
    holds(&cgroup, LIMIT - 4096, 32 << 20);
    hold_back(&cgroup);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(w.runtime.ends().is_empty(), "it keeps no more than its limit");
    assert_eq!(above(), [32, 64], "and it has that room");
    let began = tokio::time::Instant::now();
    holds(&cgroup, LIMIT + 4096, 0);
    ends(1).await;
    assert!(began.elapsed() <= Duration::from_millis(1200), "a look a second: {:?}", began.elapsed());
    holds(&cgroup, 1 << 20, 0);
    let v = until(&s, "out of memory", |v| v.report.last_exit == Some(LastExit::Oom)).await;
    assert_eq!(v.report.exit_code, Some(137));
    let v = running(&s).await;
    assert_eq!((v.restarts, v.report.last_exit), (1, Some(LastExit::Oom)), "restarted by the usual rules");

    // Far from its limit nobody looks for an hour, and the kernel's word is enough.
    tokio::time::sleep(Duration::from_secs(60)).await;
    holds(&cgroup, LIMIT + 4096, 0);
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(w.runtime.ends().len(), 1, "nobody has looked");
    let began = tokio::time::Instant::now();
    hold_back(&cgroup);
    ends(2).await;
    assert!(began.elapsed() <= Duration::from_millis(500), "{:?}", began.elapsed());
    holds(&cgroup, 1 << 20, 0);
    until(&s, "started again", |v| v.phase == Phase::Running && v.restarts == 2).await;
    let lines = w.system_lines();
    assert_eq!(
        lines.iter().filter(|line| *line == "oom_killed: out of memory (exit code 137)").count(),
        2,
        "{lines:?}"
    );
}

/// An app without a limit of its own may have what its server has for apps, and that can become less while it runs: a new
/// agent keeps more for the server. Nobody ends for that. Its next task has the smaller limit.
#[tokio::test(start_paused = true)]
async fn an_app_goes_on_with_the_limit_that_it_has_when_its_server_has_less_for_it() {
    const BEFORE: u64 = 1718 << 20;
    const HAS: u64 = 1650 << 20;
    const AFTER: u64 = 1530 << 20;
    let w = World::plain();
    let of = |max: u64| {
        spec(json!({ "resources": { "cpu_millis": 100, "memory_bytes": 33_554_432, "memory_max_bytes": max } }))
    };
    let (address, cgroup) = (Ipv4Addr::new(10, 96, 7, 46), w.cgroup(&format!("i-{ID}-g1")));
    let write = |name: &str, text: String| std::fs::write(cgroup.join(name), text).unwrap_or_else(|e| panic!("{e}"));
    holds(&cgroup, 1 << 20, 0);
    let s = w.start(ID, address, 1, &of(BEFORE));
    running(&s).await;
    holds(&cgroup, HAS, 0);
    s.desired.send_replace(Some(desired(2, &of(AFTER))));
    until(&s, "the smaller limit", |v| v.generation == 2 && v.phase == Phase::Running).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(w.runtime.ends().is_empty(), "it keeps no more than it was given");
    assert_eq!(view(&s).report.memory_bytes, HAS, "and that is what people see");
    s.task.abort();

    // The next agent knows it from the one before it. One of an older version wrote its limit for the kernel only.
    for by_an_older_one in [false, true] {
        if by_an_older_one {
            let file = w.state_file(ID);
            let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{e}"));
            let mut state: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(state.as_object_mut().and_then(|state| state.remove("memory_limit")), Some(json!(BEFORE)));
            std::fs::write(&file, state.to_string()).unwrap_or_else(|e| panic!("{e}"));
            write("memory.high", "max\n".to_owned());
            write("memory.max", format!("{BEFORE}\n"));
        }
        let s = w.adopt(ID, address, 2, &of(AFTER)).await;
        running(&s).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(w.runtime.ends().is_empty(), "by an older one: {by_an_older_one}");
        s.task.abort();
    }

    // More than it was given is too much, as always. The task after it ends at the smaller limit.
    let s = w.adopt(ID, address, 2, &of(AFTER)).await;
    running(&s).await;
    for (times, keeps) in [(1, BEFORE + 4096), (2, AFTER + 4096)] {
        holds(&cgroup, keeps, 0);
        eventually("the end", WAIT, || Some(()).filter(|()| w.runtime.ends().len() == times)).await;
        holds(&cgroup, 1 << 20, 0);
        until(&s, "started again", |v| v.phase == Phase::Running && v.restarts as usize == times).await;
    }
}

/// The pages of an app's own program are files as well. One that reads them again and again gets more room for them, and
/// has it for as long as it is at its limit.
#[tokio::test(start_paused = true)]
async fn an_app_that_reads_itself_again_and_again_has_more_room_while_it_needs_it() {
    const LIMIT: u64 = 32 << 20;
    let w = World::plain();
    let cid = format!("i-{ID}-g1");
    let cgroup = w.cgroup(&cid);
    holds(&cgroup, 1 << 20, 0);
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 29), 1, &spec(json!({})));
    running(&s).await;
    let high = || {
        let text = std::fs::read_to_string(cgroup.join("memory.high")).unwrap_or_default();
        text.parse::<u64>().unwrap_or_default().saturating_sub(LIMIT) >> 20
    };
    // At its limit it reads files, and none of them twice.
    holds(&cgroup, LIMIT - 4096, 32 << 20);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(high(), 32);
    // Twenty thousand pages a second, again and again: at each look twice the room.
    let stat = std::fs::read_to_string(cgroup.join("memory.stat")).unwrap_or_default();
    let (began, mut seen) = (tokio::time::Instant::now(), vec![32]);
    while high() < 256 {
        let back = began.elapsed().as_millis() * 20;
        let more = format!("{stat}workingset_refault_file {back}\n");
        std::fs::write(cgroup.join("memory.stat"), more).unwrap_or_else(|e| panic!("{e}"));
        assert!(began.elapsed() < Duration::from_secs(8), "{seen:?} MiB");
        tokio::time::sleep(Duration::from_millis(50)).await;
        if seen.last() != Some(&high()) {
            seen.push(high());
        }
    }
    assert_eq!(seen, [32, 64, 128, 256]);
    assert!(began.elapsed() <= Duration::from_millis(4200), "{:?}", began.elapsed());
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!((high(), w.runtime.ends().len()), (256, 0), "it is still at its limit");
    holds(&cgroup, LIMIT / 2, 0);
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(high(), 32, "this cgroup has nothing that could tell, so it keeps the usual room");
}

/// One that is not ready yet, and one that runs once, have the same limit.
#[tokio::test]
async fn an_app_that_starts_and_one_that_runs_once_end_above_their_limit_too() {
    const LIMIT: u64 = 32 << 20;
    let w = World::new(Clock::system(), Duration::from_secs(3600), 0);
    let ports = json!([{ "name": "main", "container_port": 9, "protocol": "tcp" }]);
    let health = json!({ "http_path": "/", "port": 9, "interval_s": 1, "timeout_s": 1, "failure_threshold": 2, "start_timeout_s": 600 });
    let ways = [
        (1, Phase::Starting, json!({ "ports": ports, "health": health })),
        (2, Phase::Running, json!({ "restart": "never" })),
    ];
    for (n, phase, extra) in ways {
        let id = format!("0193bbbb-0000-7000-8000-00000000000{n}");
        let cgroup = w.cgroup(&format!("i-{id}-g1"));
        holds(&cgroup, 1 << 20, 0);
        hold_back(&cgroup);
        let s = w.start(&id, Ipv4Addr::new(127, 0, 0, 1), 1, &spec(extra));
        until(&s, "its task", |v| v.phase == phase).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        holds(&cgroup, LIMIT + 4096, 0);
        hold_back(&cgroup);
        let v = until(&s, "out of memory", |v| v.report.last_exit == Some(LastExit::Oom)).await;
        assert_eq!(v.report.exit_code, Some(137), "{n}: {v:?}");
        assert_eq!(w.runtime.ends().len(), n);
        s.desired.send_replace(None);
        until(&s, "gone", |v| v.phase == Phase::Gone).await;
    }
}

/// Writes a cgroup's `memory.pressure` every 100 ms as if every process of it
/// waited for memory `percent` of the time, and that its own limit held it back.
fn stall(dir: std::path::PathBuf, percent: Arc<std::sync::atomic::AtomicU64>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut total = 0u64;
        loop {
            total += 1_000 * percent.load(std::sync::atomic::Ordering::SeqCst);
            let line = |kind: &str| format!("{kind} avg10=0.00 avg60=0.00 avg300=0.00 total={total}\n");
            let _ = std::fs::write(dir.join("memory.pressure"), line("some") + &line("full"));
            let _ = std::fs::write(dir.join("memory.events.local"), format!("high 0\nmax {total}\n"));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
}

/// An app at its memory limit that only waits for memory is out of memory:
/// ended at once after 10 s of it, reported as after the kernel's kill,
/// restarted. One at its limit that still works is left alone, and so is
/// one that waits for the disk.
#[tokio::test(start_paused = true)]
async fn an_app_that_crawls_at_its_memory_limit_is_ended_as_out_of_memory() {
    use std::sync::atomic::{AtomicU64, Ordering};
    const LIMIT: u64 = 32 << 20;
    let w = World::plain();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 26), 1, &spec(json!({})));
    let cid = container_id(&running(&s).await);
    let cgroup = w.cgroup(&cid);
    let write =
        |name: &str, value: u64| std::fs::write(cgroup.join(name), value.to_string()).unwrap_or_else(|e| panic!("{e}"));
    let stat = |name: &str, unwritten: u64| {
        let text = format!("anon {}\nfile {}\n{name} {unwritten}\n", 12 << 20, 20 << 20);
        std::fs::write(cgroup.join("memory.stat"), text).unwrap_or_else(|e| panic!("{e}"));
    };
    let percent = Arc::new(AtomicU64::new(20));
    let writer = stall(cgroup.clone(), percent.clone());
    // At its limit for half a minute, waiting a fifth of the time: it works.
    write("memory.current", LIMIT - 4096);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(w.runtime.ends().is_empty(), "an app at its limit that works is left alone");
    assert_eq!(view(&s).phase, Phase::Running);
    // It writes for half a minute, above its limit, and waits for the disk nearly all of the time.
    percent.store(90, Ordering::SeqCst);
    write("memory.current", LIMIT + (1 << 20));
    for name in ["file_dirty", "file_writeback"] {
        stat(name, 15 << 20);
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
    assert!(w.runtime.ends().is_empty(), "an app that waits for the disk is left alone");
    assert_eq!(view(&s).report.memory_bytes, LIMIT, "nobody sees more than its limit");
    stat("file_dirty", 1 << 20);
    percent.store(20, Ordering::SeqCst);
    // Below its limit but still watched (93 %), then at it again, waiting 90 % of the time.
    write("memory.current", LIMIT * 93 / 100);
    tokio::time::sleep(Duration::from_secs(2)).await;
    percent.store(90, Ordering::SeqCst);
    write("memory.current", LIMIT - 4096);
    let began = tokio::time::Instant::now();
    eventually("the end", Duration::from_secs(30), || Some(()).filter(|()| !w.runtime.ends().is_empty())).await;
    let ended = began.elapsed();
    let v = within(&s, "out of memory", Duration::from_secs(30), |v| v.report.last_exit == Some(LastExit::Oom)).await;
    let took = began.elapsed();
    write("memory.current", 1 << 20);
    assert!(
        took >= Duration::from_secs(10) && took < Duration::from_secs(12),
        "ended after {ended:?}, out of memory after {took:?}"
    );
    assert_eq!(w.runtime.ends(), vec![cid.clone()], "every process ended at once");
    assert_eq!(v.report.exit_code, Some(137));
    assert!(v.message.unwrap_or_default().starts_with("out of memory (exit code 137)"));
    let v = running(&s).await;
    assert_eq!((v.restarts, v.report.last_exit), (1, Some(LastExit::Oom)), "restarted by the usual rules");
    assert_eq!(w.system_lines()[..3], ["started", "oom_killed: out of memory (exit code 137)", "started"]);
    // Well below the limit nothing more is looked at, and nothing ends.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(w.runtime.ends().len(), 1);
    writer.abort();
}

/// Below its own limit, but all containers together were at theirs: a higher limit would not help it, so its log says
/// whose memory it was.
#[tokio::test(start_paused = true)]
async fn an_app_that_ended_for_all_containers_together_says_so() {
    let w = World::plain();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 43), 1, &spec(json!({})));
    let cid = container_id(&running(&s).await);
    std::fs::write(w.cgroup(&cid).join("memory.events"), "low 0\nhigh 0\nmax 0\noom 0\noom_kill 1\n")
        .unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 137);
    let v = until(&s, "oom", |v| v.report.last_exit == Some(LastExit::Oom)).await;
    assert!(v.message.unwrap_or_default().starts_with("out of memory (exit code 137)"));
    running(&s).await;
    let line =
        "oom_killed: out of memory (exit code 137): all apps and databases together had used up the server's memory";
    assert_eq!(w.system_lines(), ["started", line, "started"]);
}

/// All containers together at their limit where none gets on, while each is below its own: the app ends that has taken more
/// than was counted for it, and not a larger one that has what it was promised. A limit that is full of cache, as it is on
/// every busy server, ends nobody.
#[tokio::test(start_paused = true)]
async fn when_all_containers_together_have_no_more_memory_the_app_that_took_more_than_was_counted_ends() {
    use std::sync::atomic::{AtomicU64, Ordering};
    const LIMIT: u64 = 512 << 20;
    const LARGE: &str = "0193cccc-0000-7000-8000-000000000044";
    let w = World::plain();
    let counted = |mib: u64| {
        let resources = json!({ "cpu_millis": 100, "memory_bytes": mib << 20, "memory_max_bytes": 1u64 << 30 });
        spec(json!({ "resources": resources }))
    };
    let large = w.start(LARGE, Ipv4Addr::new(10, 96, 7, 44), 1, &counted(512));
    let greedy = w.start(ID, Ipv4Addr::new(10, 96, 7, 45), 1, &counted(64));
    let (large_id, greedy_id) = (container_id(&running(&large).await), container_id(&running(&greedy).await));
    let write = |dir: &std::path::Path, name: &str, text: String| {
        std::fs::write(dir.join(name), text).unwrap_or_else(|e| panic!("{e}"));
    };
    let all = w.cgroup("all").parent().unwrap_or_else(|| panic!("no parent")).to_owned();
    // What they keep themselves; the rest is files, which the kernel could take back.
    let keeps = |dir: &std::path::Path, own: u64, all: u64| {
        write(dir, "memory.current", all.to_string());
        write(dir, "memory.stat", format!("anon {own}\nfile {}\n", all - own));
    };
    keeps(&w.cgroup(&large_id), 300 << 20, 300 << 20);
    keeps(&w.cgroup(&greedy_id), 200 << 20, 200 << 20);
    keeps(&all, LIMIT / 2, LIMIT - 4096);
    let percent = Arc::new(AtomicU64::new(20));
    let writer = stall(all.clone(), percent.clone());
    let watch = tokio::spawn(w.ctx.pressure.clone().watch(None, Alarms::start()));
    let none = || std::fs::read_to_string(all.join("memory.max")).ok().filter(|limit| limit == "max");
    eventually("this server has no limit", WAIT, none).await;
    write(&all, "memory.high", LIMIT.to_string());
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(w.runtime.ends().is_empty(), "they get on");
    percent.store(90, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(w.runtime.ends().is_empty(), "one reads more than fits, and the others have nothing to do");
    // Hardly a file has room there: a look within five seconds, and two more. And a little more room: ten seconds of it.
    for (times, own, most) in [(1, LIMIT - (12 << 20), 7), (2, LIMIT - (80 << 20), 17)] {
        let began = tokio::time::Instant::now();
        keeps(&all, own, LIMIT - 4096);
        within(&greedy, "out of memory", Duration::from_secs(40), |_| w.runtime.ends().len() == times).await;
        let took = began.elapsed();
        keeps(&all, LIMIT / 2, LIMIT / 2);
        assert!(took <= Duration::from_secs(most), "{took:?}");
        let v = until(&greedy, "another start", |v| v.phase == Phase::Running && v.restarts as usize == times).await;
        assert_eq!(v.report.last_exit, Some(LastExit::Oom));
        // Once is enough, also for the task after it.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(w.runtime.ends(), vec![greedy_id.clone(); times]);
    }
    assert_eq!((view(&large).phase, view(&large).restarts), (Phase::Running, 0));
    watch.abort();
    writer.abort();
}

/// On a server without memory containerd answers nobody, and the task of an app may just wait for it. The app ends for the
/// others all the same, and its task learns why.
#[tokio::test(start_paused = true)]
async fn an_app_ends_for_the_others_also_while_containerd_does_not_answer() {
    const LIMIT: u64 = 512 << 20;
    let w = World::plain();
    let s = w.start(ID, Ipv4Addr::new(10, 96, 7, 46), 1, &spec(json!({})));
    let id = container_id(&running(&s).await);
    let all = w.cgroup("all").parent().unwrap_or_else(|| panic!("no parent")).to_owned();
    // Less than its own limit.
    holds(&w.cgroup(&id), 24 << 20, 0);
    holds(&all, LIMIT / 2, 0);
    let writer = stall(all.clone(), Arc::new(90.into()));
    let watch = tokio::spawn(w.ctx.pressure.clone().watch(None, Alarms::start()));
    let none = || std::fs::read_to_string(all.join("memory.max")).ok().filter(|limit| limit == "max");
    eventually("this server has no limit", WAIT, none).await;
    std::fs::write(all.join("memory.high"), LIMIT.to_string()).unwrap_or_else(|e| panic!("{e}"));

    // It is asked for every app once a minute.
    w.runtime.hold_answers(true);
    tokio::time::sleep(Duration::from_secs(90)).await;
    assert!(w.runtime.task_running(&id));
    holds(&all, LIMIT - (12 << 20), (12 << 20) - 4096);
    eventually("its end", Duration::from_secs(7), || (!w.runtime.task_running(&id)).then_some(())).await;
    holds(&all, LIMIT / 2, 0);
    assert_eq!((view(&s).phase, view(&s).restarts), (Phase::Running, 0), "its task waits");

    w.runtime.hold_answers(false);
    let v = until(&s, "another start", |v| v.phase == Phase::Running && v.restarts == 1).await;
    assert_eq!(v.report.last_exit, Some(LastExit::Oom));
    let line =
        "oom_killed: out of memory (exit code 137): all apps and databases together had used up the server's memory";
    assert_eq!(w.system_lines(), ["started", line, "started"]);
    // And the task after it is not ended for that.
    tokio::time::sleep(Duration::from_secs(90)).await;
    assert_eq!((view(&s).phase, view(&s).restarts), (Phase::Running, 1));
    watch.abort();
    writer.abort();
}

// ---------------------------------------------------------------------------
// Build instances

const BUILD_ID: &str = "0193e2e0-0000-7000-8000-0000000000b1";
const BUILD_ID_2: &str = "0193e2e0-0000-7000-8000-0000000000b2";
const PUSH_TOKEN: &str = "push-token-3f9a7c1e5b";
const ARTIFACTS_URL: &str = "https://bucket.example.com/artifacts?X-Amz-Signature=77aa01f3c2";

fn build_spec(extra: Value) -> ContainerSpec {
    let mut v = json!({
        "image": IMAGE,
        "deployment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000003",
        "source": { "type": "archive", "url": "https://bucket.example.com/src.tar.zst?sig=5ce1a9d04b77",
                    "sha256": "c".repeat(64) },
        "services": [ { "name": "web", "root": ".", "builder": "auto", "repository": "registry.example.com/p/web" } ],
        "build_env": { "NEXT_PUBLIC_API_URL": "https://api.example.com", "SENTRY_AUTH_TOKEN": "build-env-value-8821" },
        "build_env_mark": "5f0c2a9b1e7d4c38", "build_env_unseen": ["STRIPE_SECRET_KEY"],
        "push": { "registry": "registry.example.com", "repository_prefix": "registry.example.com/p",
                  "username": "oxa-build", "token": PUSH_TOKEN },
        "cache": true,
        "static_base": null,
        "artifacts_url": ARTIFACTS_URL,
        "max_image_bytes": 1_073_741_824u64,
        "resources": { "cpu_millis": 1000, "memory_bytes": 402_653_184u64, "disk_bytes": 67_108_864u64, "pids": 512 },
        "weights": { "cpu": 10, "io": 10 },
        "timeout_s": 900
    });
    if let (Some(base), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
        for (k, value) in extra {
            base.insert(k.clone(), value.clone());
        }
    }
    oxarium_node::app::build::parse_build_spec(&v).unwrap_or_else(|e| panic!("{e:?}"))
}

fn build_of(v: &AppView) -> oxarium_node::app::build::BuildReport {
    v.build.clone().unwrap_or_else(|| panic!("no build block: {v:?}"))
}

#[tokio::test]
async fn a_build_runs_once_with_its_profile_and_reports_the_builder_status() {
    use oxarium_node::app::build::{BuildPhase, BuildReport};
    use std::os::unix::fs::PermissionsExt;
    let w = World::plain();
    let s = w.start(BUILD_ID, Ipv4Addr::new(10, 96, 7, 40), 1, &build_spec(json!({})));
    let v = running(&s).await;
    assert_eq!(build_of(&v), BuildReport::default(), "nothing from the builder yet");
    let cid = container_id(&v);
    let (_, c) = w.runtime.container(BUILD_ID).unwrap_or_else(|| panic!("no container"));
    // The profile: the root of a gVisor sandbox, with the limits of the spec.
    assert_eq!((c.sandbox, c.user, c.pids_limit), (Sandbox::Gvisor, Some((0, 0)), 512));
    let profile = c.builder.clone().unwrap_or_else(|| panic!("no profile"));
    assert_eq!((profile.cpu_weight, profile.workspace_bytes, c.repeatable), (10, 67_108_864, true));
    assert!(c.env.is_empty() && c.secret_env.is_empty(), "the spec travels in a file, not in the environment");
    let destinations: Vec<&str> = c.mounts.iter().map(|m| m.destination.as_str()).collect();
    assert_eq!(destinations, ["/run/oxarium/build"], "the workspace is the sandbox's own");
    let (spec_dir, workspace) = (c.mounts[0].source.clone(), profile.workspace);
    let spec_file = spec_dir.join("spec.json");
    assert_eq!(std::fs::metadata(&spec_file).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0), 0o400);
    let given: Value =
        serde_json::from_slice(&std::fs::read(&spec_file).unwrap_or_default()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(given["push"]["token"], PUSH_TOKEN);
    assert_eq!(given["artifacts_url"], ARTIFACTS_URL);
    assert!(workspace.is_dir());
    // Internet only.
    let isolation = build_spec(json!({})).app.and_then(|a| a.isolation).unwrap_or_else(|| panic!("no isolation"));
    assert!(isolation.ingress_from.is_empty() && isolation.egress_routers.is_empty());

    // One build at a time on this node: the second one waits.
    let second = w.start(BUILD_ID_2, Ipv4Addr::new(10, 96, 7, 41), 1, &build_spec(json!({})));
    let queued = until(&second, "queued", |v| v.message.as_deref().is_some_and(|m| m.starts_with("queued"))).await;
    assert_eq!(queued.state, InstanceState::Pending);
    assert!(w.runtime.container(BUILD_ID_2).is_none());

    // What the builder writes is reported while it runs.
    std::fs::write(spec_dir.join("status.json"), r#"{"phase":"building","current_service":"web","services":[]}"#)
        .unwrap_or_else(|e| panic!("{e}"));
    let v = until(&s, "status", |v| build_of(v).phase == Some(BuildPhase::Building)).await;
    assert_eq!(build_of(&v).current_service.as_deref(), Some("web"));
    std::fs::write(
        spec_dir.join("status.json"),
        json!({ "phase": "done", "current_service": null, "failure": null,
                "services": [ { "name": "web", "state": "succeeded", "builder": "nextjs", "framework": "Next.js",
                                "runtime": "container", "digest": format!("sha256:{}", "e".repeat(64)),
                                "image_bytes": 81_234_567u64, "port": 8080, "start": "next start -p $PORT",
                                "needs": { "release": "prisma migrate deploy" }, "duration_ms": 84_211 } ] })
        .to_string(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 0);
    let v = until(&s, "stopped", |v| v.phase == Phase::Stopped).await;
    assert_eq!((v.state, v.report.exit_code, v.message.clone()), (InstanceState::Stopped, Some(0), None));
    let report = build_of(&v);
    assert_eq!((report.phase, report.failure), (Some(BuildPhase::Done), None));
    let service = &report.services[0];
    assert_eq!(service.digest.as_deref(), Some(format!("sha256:{}", "e".repeat(64)).as_str()));
    assert_eq!((service.framework.as_deref(), service.port), (Some("Next.js"), Some(8080)));
    assert_eq!(service.needs, Some(json!({ "release": "prisma migrate deploy" })));
    // Never started again, also by a new agent process; the report stays.
    let (_, c) = w.runtime.container(BUILD_ID).unwrap_or_else(|| panic!("no container"));
    assert_eq!(c.starts, 1);
    s.task.abort();
    let s = w.adopt(BUILD_ID, Ipv4Addr::new(10, 96, 7, 40), 1, &build_spec(json!({}))).await;
    let v = until(&s, "stopped again", |v| v.phase == Phase::Stopped).await;
    assert_eq!(build_of(&v), report);
    assert_eq!(w.runtime.container(BUILD_ID).map(|(_, c)| c.starts), Some(1));

    // Its slot is free: the queued build runs.
    running(&second).await;

    // No secret of the spec in the agent's state or log.
    let state = std::fs::read_to_string(w.state_file(BUILD_ID)).unwrap_or_default();
    let logged = common::captured_logs();
    for secret in [PUSH_TOKEN, ARTIFACTS_URL, "build-env-value-8821", "5ce1a9d04b77"] {
        assert!(!state.contains(secret) && !logged.contains(secret), "{secret} leaked");
    }
    // Removing the instance removes the workspace and the spec file.
    s.desired.send_replace(None);
    until(&s, "gone", |v| v.phase == Phase::Gone).await;
    assert!(!workspace.exists() && !spec_dir.exists());
    assert!(w.runtime.container(BUILD_ID).is_none());
}

#[tokio::test(start_paused = true)]
async fn a_build_that_breaks_a_limit_ends_with_the_reason() {
    use oxarium_node::app::build::{BuildFailure, BuildPhase};
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 42);

    // Wall time.
    let s = w.start(BUILD_ID, address, 1, &build_spec(json!({ "timeout_s": 30 })));
    let v = running(&s).await;
    let started = tokio::time::Instant::now();
    let (_, c) = w.runtime.container(BUILD_ID).unwrap_or_else(|| panic!("no container"));
    std::fs::write(c.mounts[0].source.join("status.json"), r#"{"phase":"building","current_service":"web"}"#)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v.state, InstanceState::Running);
    let v = within(&s, "timeout", Duration::from_secs(120), |v| v.phase == Phase::Stopped).await;
    let ran = started.elapsed();
    assert!(ran >= Duration::from_secs(30) && ran < Duration::from_secs(45), "{ran:?}");
    let report = build_of(&v);
    assert_eq!(report.failure, Some(BuildFailure::BuildTimeout));
    assert_eq!(report.failure_detail.as_deref(), Some("the build did not finish within 30 s"));
    assert_eq!(report.phase, Some(BuildPhase::Building), "where it was");
    assert_eq!(v.message.as_deref(), Some("build_timeout: the build did not finish within 30 s"));
    assert_eq!(v.state, InstanceState::Stopped);

    // A new generation builds again. Memory: the cgroup's OOM counter decides.
    s.desired.send_replace(Some(desired(2, &build_spec(json!({})))));
    let v = until(&s, "generation 2", |v| v.phase == Phase::Running && v.generation == 2).await;
    assert_eq!(build_of(&v).failure, None, "the previous result is gone");
    let cid = container_id(&v);
    assert_eq!(cid, format!("i-{BUILD_ID}-g2"));
    std::fs::write(w.cgroup(&cid).join("memory.events"), "low 0\nhigh 0\nmax 3\noom 1\noom_kill 4\n")
        .unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 137);
    let v = until(&s, "oom", |v| v.phase == Phase::Stopped).await;
    assert_eq!(build_of(&v).failure, Some(BuildFailure::BuildOutOfMemory));
    assert_eq!((v.report.exit_code, v.report.last_exit), (Some(137), Some(LastExit::Oom)));
    assert!(v.message.unwrap_or_default().starts_with("build_out_of_memory: "));

    // Disk: the sandbox refuses what does not fit. Should it not, the workspace is measured while the build runs.
    s.desired.send_replace(Some(desired(3, &build_spec(json!({})))));
    let v = until(&s, "generation 3", |v| v.phase == Phase::Running && v.generation == 3).await;
    let (_, c) = w.runtime.container(BUILD_ID).unwrap_or_else(|| panic!("no container"));
    let workspace = c.builder.map(|b| b.workspace).unwrap_or_default();
    std::fs::write(workspace.join("layer.tar"), vec![7u8; 76 * 1024 * 1024]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(build_of(&v).failure, None);
    let v = within(&s, "disk", Duration::from_secs(60), |v| v.phase == Phase::Stopped).await;
    let report = build_of(&v);
    assert_eq!(report.failure, Some(BuildFailure::BuildFailed));
    assert_eq!(report.failure_detail.as_deref(), Some("no space left: the workspace holds more than 67108864 bytes"));

    // The builder's own verdict is reported as it is; a silent failure is a build_failed.
    s.desired.send_replace(Some(desired(4, &build_spec(json!({})))));
    let v = until(&s, "generation 4", |v| v.phase == Phase::Running && v.generation == 4).await;
    let cid = container_id(&v);
    let (_, c) = w.runtime.container(BUILD_ID).unwrap_or_else(|| panic!("no container"));
    std::fs::write(
        c.mounts[0].source.join("status.json"),
        format!(r#"{{"phase":"detecting","failure":"detection_failed","failure_detail":"no framework found, token {PUSH_TOKEN}"}}"#),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 3);
    let v = until(&s, "failed detection", |v| v.phase == Phase::Stopped).await;
    let report = build_of(&v);
    assert_eq!(report.failure, Some(BuildFailure::DetectionFailed));
    assert_eq!(report.failure_detail.as_deref(), Some("no framework found, token <redacted>"));
    assert_eq!(v.report.exit_code, Some(3));
    s.desired.send_replace(Some(desired(5, &build_spec(json!({})))));
    let v = until(&s, "generation 5", |v| v.phase == Phase::Running && v.generation == 5).await;
    w.exit(&container_id(&v), 1);
    let v = until(&s, "silent failure", |v| v.phase == Phase::Stopped).await;
    assert_eq!(build_of(&v).failure, Some(BuildFailure::BuildFailed));
    assert_eq!(build_of(&v).failure_detail.as_deref(), Some("the builder exited with code 1"));
}

/// A build without an address for what it leaves behind.
fn brought_by_the_agent() -> ContainerSpec {
    build_spec(json!({ "artifacts_url": null }))
}

/// The same, and a compose file of the repository says what is built.
fn build_of_compose() -> ContainerSpec {
    let compose = json!({ "file": "compose.yaml", "settings": null });
    build_spec(json!({ "artifacts_url": null, "services": [], "compose": compose }))
}

const DONE: &str =
    r#"{"phase":"done","current_service":null,"services":[{"name":"web","state":"succeeded"}],"failure":null}"#;

impl World {
    /// Where the builder of this build has its files.
    fn build_dir(&self) -> std::path::PathBuf {
        let (_, c) = self.runtime.container(BUILD_ID).unwrap_or_else(|| panic!("no container"));
        c.mounts[0].source.clone()
    }

    /// The builder leaves something behind and says that it is done.
    fn builder_is_done(&self) {
        let dir = self.build_dir();
        std::fs::write(dir.join("artifacts.tar.zst"), "what it leaves behind").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("status.json"), DONE).unwrap_or_else(|e| panic!("{e}"));
    }

    fn asked(&self) -> usize {
        self.artifacts.asked.load(Ordering::SeqCst)
    }

    fn brought(&self) -> Vec<(String, Vec<u8>)> {
        self.artifacts.taken.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

#[tokio::test(start_paused = true)]
async fn a_build_is_done_once_the_control_plane_has_what_it_leaves_behind() {
    use oxarium_node::app::build::BuildPhase;
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 43);
    w.artifacts.away.store(true, Ordering::SeqCst);
    let s = w.start(BUILD_ID, address, 1, &brought_by_the_agent());
    let cid = container_id(&running(&s).await);

    // The control plane is away for a while: the build is not done yet, and that it has ended is not said either.
    w.builder_is_done();
    let v = until(&s, "pushing", |v| build_of(v).phase == Some(BuildPhase::Pushing)).await;
    assert_eq!(build_of(&v).services[0].name, "web");
    w.exit(&cid, 0);
    tokio::time::sleep(Duration::from_secs(60)).await;
    let v = view(&s);
    assert_eq!((v.phase, build_of(&v).phase), (Phase::Running, Some(BuildPhase::Pushing)));
    let asked = w.asked();
    assert!((4..=12).contains(&asked), "asked {asked} times within a minute");

    // It is back, and first has no room for it.
    let busy = ApiError::Http { status: 503, code: None, retry_after: Some(Duration::from_secs(40)) };
    w.artifacts.answers.lock().unwrap_or_else(|p| p.into_inner()).push_back(busy);
    w.artifacts.away.store(false, Ordering::SeqCst);
    eventually("asked again", MINUTES, || (w.asked() == asked + 1).then_some(())).await;
    let told = tokio::time::Instant::now();
    let v = within(&s, "done", Duration::from_secs(120), |v| v.phase == Phase::Stopped).await;
    assert!(told.elapsed() >= Duration::from_secs(38), "it has said when: {:?}", told.elapsed());
    assert_eq!((build_of(&v).phase, build_of(&v).failure), (Some(BuildPhase::Done), None));
    assert_eq!((v.state, v.report.exit_code, v.message.clone()), (InstanceState::Stopped, Some(0), None));
    let id = "0193aaaa-bbbb-7ccc-8ddd-000000000003".to_owned();
    assert_eq!(w.brought(), [(id, b"what it leaves behind".to_vec())]);

    // Once is enough, also for the next agent.
    s.task.abort();
    let s = w.adopt(BUILD_ID, address, 1, &brought_by_the_agent()).await;
    let v = until(&s, "stopped again", |v| v.phase == Phase::Stopped).await;
    assert_eq!(build_of(&v).phase, Some(BuildPhase::Done));
    assert_eq!(w.brought().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_next_agent_brings_what_a_build_has_left_behind_in_the_meantime() {
    use oxarium_node::app::build::BuildPhase;
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 44);
    let s = w.start(BUILD_ID, address, 1, &brought_by_the_agent());
    let cid = container_id(&running(&s).await);
    s.task.abort();
    w.builder_is_done();
    w.exit(&cid, 0);
    assert_eq!(w.asked(), 0);

    // The new one says from its first word on how far the build is: one that says nothing has not got its source.
    w.artifacts.away.store(true, Ordering::SeqCst);
    let s = w.adopt(BUILD_ID, address, 1, &brought_by_the_agent()).await;
    let first = until(&s, "the first word", |v| v.phase == Phase::Running).await;
    assert_eq!(build_of(&first).phase, Some(BuildPhase::Pushing));
    w.artifacts.away.store(false, Ordering::SeqCst);
    let v = within(&s, "done", Duration::from_secs(60), |v| v.phase == Phase::Stopped).await;
    assert_eq!((build_of(&v).phase, build_of(&v).failure), (Some(BuildPhase::Done), None));
    assert_eq!(w.brought().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn what_the_control_plane_does_not_take_ends_the_build() {
    use oxarium_node::app::build::BuildFailure;
    let w = World::plain();
    let address = Ipv4Addr::new(10, 96, 7, 45);
    let s = w.start(BUILD_ID, address, 1, &brought_by_the_agent());
    let next = async |generation: u64| {
        s.desired.send_replace(Some(desired(generation, &brought_by_the_agent())));
        until(&s, "the next build", |v| v.phase == Phase::Running && v.generation == generation).await
    };
    running(&s).await;

    // A plain no.
    let no = ApiError::Http { status: 404, code: Some("not_found".to_owned()), retry_after: None };
    w.artifacts.answers.lock().unwrap_or_else(|p| p.into_inner()).push_back(no);
    w.builder_is_done();
    let v = until(&s, "refused", |v| v.phase == Phase::Stopped).await;
    assert_eq!((build_of(&v).failure, w.asked()), (Some(BuildFailure::BuildFailed), 1));
    let detail = build_of(&v).failure_detail.unwrap_or_default();
    assert_eq!(detail, "the control plane did not take what the build left behind: HTTP 404 (not_found)");

    // Nothing there although the builder is done: its image is another one than this agent's.
    next(2).await;
    std::fs::write(w.build_dir().join("status.json"), DONE).unwrap_or_else(|e| panic!("{e}"));
    let v = until(&s, "nothing there", |v| v.phase == Phase::Stopped).await;
    assert_eq!((build_of(&v).failure, w.asked()), (Some(BuildFailure::BuildFailed), 1));
    let detail = build_of(&v).failure_detail.unwrap_or_default();
    assert!(detail.starts_with("what the build left behind cannot be read: "), "{detail}");

    // One that has failed leaves nothing behind that anybody needs.
    let cid = container_id(&next(3).await);
    let failed = r#"{"phase":"done","failure":"build_failed","failure_detail":"a step has failed"}"#;
    std::fs::write(w.build_dir().join("artifacts.tar.zst"), "half").unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(w.build_dir().join("status.json"), failed).unwrap_or_else(|e| panic!("{e}"));
    w.exit(&cid, 1);
    let v = until(&s, "failed", |v| v.phase == Phase::Stopped).await;
    assert_eq!(build_of(&v).failure_detail.as_deref(), Some("a step has failed"));
    assert_eq!((w.asked(), w.brought().len()), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_build_that_failed_brings_the_compose_file_that_can_be_chosen_first() {
    use oxarium_node::app::build::{BuildFailure, BuildPhase, BuildReport};
    let w = World::plain();
    let s = w.start(BUILD_ID, Ipv4Addr::new(10, 96, 7, 47), 1, &brought_by_the_agent());
    let compose = json!({ "file": "compose.yaml", "services": [{ "name": "vote", "built": true, "started": true }] });
    // The builder of this generation says what there is, and ends.
    let fails = async |generation: u64, archive: Option<usize>| {
        s.desired.send_replace(Some(desired(generation, &brought_by_the_agent())));
        let v = until(&s, "running", |v| v.phase == Phase::Running && v.generation == generation).await;
        if let Some(bytes) = archive {
            std::fs::write(w.build_dir().join("artifacts.tar.zst"), vec![7; bytes]).unwrap_or_else(|e| panic!("{e}"));
        }
        let status = json!({ "phase": "detecting", "failure": "detection_failed", "failure_detail": "several apps",
                             "choice": { "service": "web", "apps": [], "compose": compose } });
        std::fs::write(w.build_dir().join("status.json"), status.to_string()).unwrap_or_else(|e| panic!("{e}"));
        w.exit(&container_id(&v), 1);
    };
    let ended = async || within(&s, "the end", Duration::from_secs(120), |v| v.phase == Phase::Stopped).await;
    let failed = |v: &AppView, choice: Value| {
        let report = build_of(v);
        assert_eq!((report.failure, report.choice), (Some(BuildFailure::DetectionFailed), Some(choice)));
        assert_eq!(v.message.as_deref(), Some("detection_failed: several apps"));
    };
    let without = json!({ "service": "web", "apps": [] });

    // Nobody hears of the failure while the control plane is away for a moment.
    w.artifacts.away.store(true, Ordering::SeqCst);
    fails(2, Some(20)).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let v = view(&s);
    let nothing_yet = BuildReport { phase: Some(BuildPhase::Detecting), ..Default::default() };
    assert_eq!((v.phase, build_of(&v)), (Phase::Running, nothing_yet));
    assert!(w.asked() > 1);
    w.artifacts.away.store(false, Ordering::SeqCst);
    failed(&ended().await, json!({ "service": "web", "apps": [], "compose": compose }));
    assert_eq!(w.brought().len(), 1);

    // It stays away: a minute later the failure goes without the file, also when the build's own time is up meanwhile.
    fails(3, None).await;
    let v = until(&s, "nothing to bring", |v| v.phase == Phase::Stopped).await;
    failed(&v, without.clone());
    s.desired.send_replace(Some(desired(4, &brought_by_the_agent())));
    until(&s, "running", |v| v.phase == Phase::Running && v.generation == 4).await;
    tokio::time::sleep(Duration::from_secs(870)).await;
    w.artifacts.away.store(true, Ordering::SeqCst);
    fails(4, Some(20)).await;
    let began = tokio::time::Instant::now();
    failed(&ended().await, without.clone());
    assert!((55..=70).contains(&began.elapsed().as_secs()), "after {:?}", began.elapsed());

    // What nobody takes holds nothing up.
    w.artifacts.away.store(false, Ordering::SeqCst);
    let asked = w.asked();
    fails(5, Some((2 << 20) + 1)).await;
    failed(&until(&s, "too large", |v| v.phase == Phase::Stopped && v.generation == 5).await, without.clone());
    assert_eq!(w.asked(), asked);
    let no = ApiError::Http { status: 404, code: Some("not_found".to_owned()), retry_after: None };
    w.artifacts.answers.lock().unwrap_or_else(|p| p.into_inner()).push_back(no);
    fails(6, Some(20)).await;
    failed(&until(&s, "refused", |v| v.phase == Phase::Stopped && v.generation == 6).await, without);
    assert_eq!((w.asked(), w.brought().len()), (asked + 1, 1));
}

#[tokio::test(start_paused = true)]
async fn whatever_ends_the_build_of_a_compose_file_what_it_left_goes_first() {
    use oxarium_node::app::build::{BuildFailure, BuildPhase, BuildReport};
    let w = World::plain();
    let s = w.start(BUILD_ID, Ipv4Addr::new(10, 96, 7, 48), 1, &build_of_compose());
    let write = |name: &str, content: &str| {
        std::fs::write(w.build_dir().join(name), content).unwrap_or_else(|e| panic!("{e}"));
    };
    let begins = async |generation: u64| {
        s.desired.send_replace(Some(desired(generation, &build_of_compose())));
        container_id(&until(&s, "running", |v| v.phase == Phase::Running && v.generation == generation).await)
    };
    let ended =
        async |limit: u64| within(&s, "the end", Duration::from_secs(limit), |v| v.phase == Phase::Stopped).await;
    let is_wrong = r#"{"phase":"detecting","failure":"config_invalid","failure_detail":"PASSWORD has no value"}"#;

    // The builder says what is wrong, without a choice. Nobody hears of it before the control plane has the file.
    let id = begins(2).await;
    w.artifacts.away.store(true, Ordering::SeqCst);
    write("artifacts.tar.zst", "the compose file");
    write("status.json", is_wrong);
    w.exit(&id, 1);
    tokio::time::sleep(Duration::from_secs(20)).await;
    let v = view(&s);
    let nothing_yet = BuildReport { phase: Some(BuildPhase::Detecting), ..Default::default() };
    assert_eq!((v.phase, build_of(&v)), (Phase::Running, nothing_yet));
    w.artifacts.away.store(false, Ordering::SeqCst);
    let v = ended(60).await;
    assert_eq!(build_of(&v).failure, Some(BuildFailure::ConfigInvalid));
    assert_eq!(v.message.as_deref(), Some("config_invalid: PASSWORD has no value"));
    assert_eq!(w.brought().len(), 1);

    // Nothing was left: the repository was not even there.
    let asked = w.asked();
    let id = begins(3).await;
    write("status.json", r#"{"phase":"fetching","failure":"source_fetch_failed","failure_detail":"not found"}"#);
    w.exit(&id, 1);
    let v = ended(5).await;
    assert_eq!((build_of(&v).failure, w.asked()), (Some(BuildFailure::SourceFetchFailed), asked));

    // The builder ends in the middle of its work: by itself, and by the agent when its time is up.
    let id = begins(4).await;
    write("artifacts.tar.zst", "the compose file");
    write("status.json", r#"{"phase":"building","failure":null}"#);
    w.exit(&id, 137);
    let v = ended(5).await;
    assert_eq!((build_of(&v).failure, w.brought().len()), (Some(BuildFailure::BuildFailed), 2));
    begins(5).await;
    write("artifacts.tar.zst", "the compose file");
    write("status.json", r#"{"phase":"building","failure":null}"#);
    let v = ended(1_000).await;
    assert_eq!((build_of(&v).failure, w.brought().len()), (Some(BuildFailure::BuildTimeout), 3));

    // Without a compose file a failure waits for nothing.
    s.desired.send_replace(Some(desired(6, &brought_by_the_agent())));
    let v = until(&s, "running", |v| v.phase == Phase::Running && v.generation == 6).await;
    write("artifacts.tar.zst", "what it left behind");
    write("status.json", is_wrong);
    w.exit(&container_id(&v), 1);
    let v = ended(5).await;
    assert_eq!((build_of(&v).failure, w.brought().len()), (Some(BuildFailure::ConfigInvalid), 3));
}

#[tokio::test(start_paused = true)]
async fn a_build_that_is_done_does_not_fail_with_its_layer_cache() {
    use oxarium_node::app::build::BuildPhase;
    let w = World::plain();
    for (nth, spec) in [brought_by_the_agent(), build_spec(json!({}))].iter().enumerate() {
        let s = w.start(BUILD_ID, Ipv4Addr::new(10, 96, 7, 46), nth as u64 + 1, spec);
        let v = until(&s, "running", |v| v.phase == Phase::Running && v.generation == nth as u64 + 1).await;
        let cid = container_id(&v);
        w.builder_is_done();
        until(&s, "done", |v| build_of(v).phase == Some(BuildPhase::Done)).await;
        // The images are pushed. The export of the cache needs more memory than there is.
        std::fs::write(w.cgroup(&cid).join("memory.events"), "low 0\nhigh 0\nmax 3\noom 1\noom_kill 1\n")
            .unwrap_or_else(|e| panic!("{e}"));
        w.exit(&cid, 137);
        let v = until(&s, "stopped", |v| v.phase == Phase::Stopped).await;
        assert_eq!((build_of(&v).phase, build_of(&v).failure), (Some(BuildPhase::Done), None));
        assert_eq!((v.report.last_exit, v.message), (Some(LastExit::Oom), None), "what happened is still said");
        s.desired.send_replace(None);
        until(&s, "gone", |v| v.phase == Phase::Gone).await;
    }
    assert_eq!(w.brought().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_build_that_did_not_start_begins_with_a_workspace_that_nobody_has_used() {
    let w = World::plain();
    w.runtime.refuse_starts(1);
    let s = w.start(BUILD_ID, Ipv4Addr::new(10, 96, 7, 48), 1, &build_spec(json!({})));
    let v = until(&s, "the start that fails", |v| v.phase == Phase::Failed).await;
    assert!(v.message.unwrap_or_default().starts_with("start failed: "));
    // As a sandbox that has died on its way leaves it.
    let workspace = w.ctx.build_dir.join(BUILD_ID);
    std::fs::write(workspace.join(".gvisor.filestore.x"), "of the first one").unwrap_or_else(|e| panic!("{e}"));
    running(&s).await;
    assert_eq!(std::fs::read_dir(&workspace).map(Iterator::count).unwrap_or(9), 0);
    assert_eq!(w.runtime.container(BUILD_ID).map(|(_, c)| c.starts), Some(1));
}

#[tokio::test(start_paused = true)]
async fn a_build_goes_on_when_what_opened_its_repository_is_left_out() {
    let w = World::plain();
    let source = |token: Value| {
        json!({ "source": { "type": "git", "clone_url": "https://git.example.com/a/b.git", "username": "ayu",
                            "token": token } })
    };
    let push = json!({ "registry": "registry.example.com", "repository_prefix": "registry.example.com/p",
                       "username": "oxa-build", "token": "the-next-push-token-6612" });
    let s = w.start(BUILD_ID, Ipv4Addr::new(10, 96, 7, 47), 1, &build_spec(source(json!("what-opens-it-9041"))));
    let v = running(&s).await;
    let given = std::fs::read_to_string(w.build_dir().join("spec.json")).unwrap_or_default();
    assert!(given.contains("what-opens-it-9041"));

    // The control plane leaves it out once the source is there, and the push token is a new one with every answer.
    let mut later = source(json!(null));
    later["push"] = push;
    s.desired.send_replace(Some(desired(1, &build_spec(later))));
    tokio::time::sleep(Duration::from_secs(10)).await;
    let after = view(&s);
    assert_eq!((after.phase, container_id(&after)), (Phase::Running, container_id(&v)));
    assert_eq!(w.runtime.container(BUILD_ID).map(|(_, c)| c.starts), Some(1));
    let still = std::fs::read_to_string(w.build_dir().join("spec.json")).unwrap_or_default();
    assert_eq!(still, given, "the builder has read it");

    // What the build says is still searched for the values it was started with.
    let sent = data_encoding::BASE64.encode(b"ayu:what-opens-it-9041");
    let told = json!({ "phase": "building", "source": { "branch": "main", "message": "it is what-opens-it-9041" },
                       "failure": "build_failed", "failure_detail": format!("{sent} {PUSH_TOKEN}") });
    std::fs::write(w.build_dir().join("status.json"), told.to_string()).unwrap_or_else(|e| panic!("{e}"));
    let v = until(&s, "status", |v| build_of(v).source.is_some()).await;
    let source = build_of(&v).source.unwrap_or_default();
    assert_eq!(source.message.as_deref(), Some("it is <redacted>"));
    assert_eq!(build_of(&v).failure_detail.as_deref(), Some("<redacted> <redacted>"));
}
