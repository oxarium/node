//! The backups of the apps' disks and databases by the whole agent: the control plane asks, the agent's
//! own program does the work against a bucket, and the app runs on. In memory: the runtime, whose
//! containers do nothing, and which runs the program without one.

#[path = "common/bucket.rs"]
mod bucket;
#[path = "common/cluster.rs"]
mod cluster;
mod common;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use bucket::{Fault, KEY, SECRET, Shop, lock, noise, ok, params};
use cluster::Cluster;
use common::{FakeNetwork, FakeRuntime, eventually};
use http::Method;
use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::daemon::run_with;
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(60);
const APP: &str = "0193ffff-0000-7000-8000-000000000301";
const SET: &str = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";
const MIB: usize = 1 << 20;

/// A server with an agent, its control plane, and the bucket for the backups.
struct World {
    temp: tempfile::TempDir,
    cp: Handle,
    config: Config,
    node: String,
    runtime: Arc<FakeRuntime>,
    shop: Arc<Shop>,
    at: SocketAddr,
    agent: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
}

fn volume(n: u8) -> String {
    format!("0193aaaa-bbbb-7ccc-8ddd-0000000000{n:02}")
}

/// An app that has these volumes, the first at `/disks/1`.
fn app(generation: u64, volumes: &[String]) -> Value {
    let volumes = volumes.iter().enumerate().map(|(n, id)| json!({ "id": id, "path": format!("/disks/{}", n + 1) }));
    json!({
        "id": APP,
        "workload_id": "0193aaaa-0000-7000-8000-000000000001",
        "generation": generation,
        "kind": "container",
        "desired_state": "running",
        "spec": {
            "image": format!("registry.example.com/app@sha256:{}", "a".repeat(64)),
            "sandbox": "runc",
            "env": {},
            "resources": { "cpu_millis": 100, "memory_bytes": 67108864 },
            "ports": [],
            "health": null,
            "restart": "always",
            "stop_grace_s": 5,
            "service": { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000001",
                         "environment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000002", "kind": "worker" },
            "volumes": volumes.collect::<Vec<_>>()
        }
    })
}

fn disks(volumes: &[(&str, String)]) -> Value {
    volumes.iter().map(|(name, id)| json!({ "name": name, "volume_id": id })).collect()
}

fn backup(n: u8, disks: &Value) -> Value {
    json!({ "backup_id": format!("0193f5a0-1c2d-7e3f-8a4b-0000000000{n:02}"), "why": "night", "disks": disks,
            "keep": { "days": 40_000, "weeks": 4 } })
}

impl World {
    async fn new() -> Self {
        common::init_logs();
        let temp = ok(tempfile::tempdir(), "a directory");
        let options = Options {
            agent_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            state_path: Some(temp.path().join("cp.json")),
            report_interval_seconds: 1,
            ..Default::default()
        };
        let cp = oxarium_fakecp::start(options).await.unwrap_or_else(|e| panic!("the control plane: {e}"));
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
            ..Config::default()
        };
        let url = format!("https://127.0.0.1:{}", cp.agent_addr.port());
        let args = JoinArgs { server: url, token: cp.create_token("compute", 900), ca_pin: cp.ca_pin.clone() };
        let node = join(&config, args).await.unwrap_or_else(|e| panic!("join: {e}")).node_id;
        let runtime = Arc::new(FakeRuntime::default());
        *lock(&runtime.cgroup_root) = Some(server.join("cgroup"));
        let shop = Arc::new(Shop::default());
        let at = shop.open();
        let mut world = Self { temp, cp, config, node, runtime, shop, at, agent: None };
        world.start();
        world
    }

    fn start(&mut self) {
        let state = ok(StateDir::open(&self.config.state_dir), "the state");
        let key = state.read_limited(&state.wireguard_key_path(), 4096).unwrap_or_default();
        let key = ok(WireguardKey::from_base64(String::from_utf8_lossy(&key).trim()), "a key").public_bytes();
        let (stop, stopped) = oneshot::channel::<()>();
        let (config, runtime, network) = (self.config.clone(), self.runtime.clone(), Arc::new(FakeNetwork::default()));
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

    fn data(&self, volume: &str) -> PathBuf {
        self.config.storage_dir.join(volume).join("data")
    }

    /// The app runs with these volumes. Its cgroup says that it stands still, whenever it is asked.
    async fn runs(&self, generation: u64, volumes: &[String]) -> PathBuf {
        self.runs_beside(Vec::new(), generation, volumes).await
    }

    async fn runs_beside(&self, mut others: Vec<Value>, generation: u64, volumes: &[String]) -> PathBuf {
        others.push(app(generation, volumes));
        self.cp.set_instances(&self.node, others);
        let name = format!("i-{APP}-g{generation}");
        eventually("the app runs", WAIT, || self.runtime.task_running(&name).then_some(())).await;
        for volume in volumes {
            ok(fs::create_dir_all(self.data(volume)), "a volume");
        }
        let cgroup = self.config.disk_path.join("cgroup").join(name);
        ok(fs::create_dir_all(&cgroup), "a cgroup");
        ok(fs::write(cgroup.join("cgroup.events"), "populated 1\nfrozen 1\n"), "a cgroup");
        ok(fs::write(cgroup.join("cgroup.freeze"), "0\n"), "a cgroup");
        cgroup
    }

    fn order(&self, n: u8, kind: &str, more: Value) -> (String, Value) {
        let id = format!("0193ffff-5555-7000-8000-0000000000{n:02}");
        let mut params = params(self.at, SET);
        for (name, value) in more.as_object().into_iter().flatten() {
            params[name] = value.clone();
        }
        let order = json!({ "id": id, "kind": kind, "params": params });
        (id, order)
    }

    fn ask(&self, n: u8, kind: &str, more: Value) -> String {
        let (id, order) = self.order(n, kind, more);
        self.cp.set_operations(&self.node, vec![order]);
        id
    }

    fn report(&self) -> Value {
        self.cp.node(&self.node).and_then(|node| node.last_report).unwrap_or_default()
    }

    async fn ended(&self, id: &str) -> Value {
        eventually("an operation's end", WAIT, || {
            let report = self.report();
            report["operations"].as_array()?.iter().find(|op| op["id"] == id && op["state"] != "running").cloned()
        })
        .await
    }

    async fn done(&self, n: u8, kind: &str, more: Value) -> Value {
        let ended = self.ended(&self.ask(n, kind, more)).await;
        assert_eq!(ended["state"], "succeeded", "{ended}");
        ended["result"].clone()
    }

    async fn refused(&self, n: u8, kind: &str, more: Value) -> String {
        let ended = self.ended(&self.ask(n, kind, more)).await;
        assert_eq!(ended["state"], "failed", "{ended}");
        ended["message"].as_str().unwrap_or_default().to_owned()
    }

    /// The names in a folder of the server.
    fn names(&self, folder: &str) -> Vec<String> {
        let entries = fs::read_dir(self.config.disk_path.join(folder)).into_iter().flatten().flatten();
        entries.map(|entry| entry.file_name().to_string_lossy().into_owned()).collect()
    }

    fn lists(&self) -> usize {
        lock(&self.shop.objects).keys().filter(|name| name.contains("/backups/")).count()
    }
}

/// What the app does: it writes a number to one place and then to the other, again and again, unless its
/// cgroup is frozen. So the first is at most one ahead, at any moment.
struct Counts {
    enough: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Counts {
    /// Both places are files.
    fn begin(cgroup: &Path, files: [PathBuf; 2]) -> Self {
        Self::write(cgroup, move |place, n| ok(fs::write(&files[place], n.to_string()), "a file"))
    }

    fn write(cgroup: &Path, to: impl Fn(usize, u64) + Send + 'static) -> Self {
        let enough = Arc::new(AtomicBool::new(false));
        let (told, cgroup) = (enough.clone(), cgroup.to_owned());
        let say = move |frozen: u8| {
            let state = format!("populated 1\nfrozen {frozen}\n");
            ok(fs::write(cgroup.join("events.new"), state), "a cgroup");
            ok(fs::rename(cgroup.join("events.new"), cgroup.join("cgroup.events")), "a cgroup");
            cgroup.join("cgroup.freeze")
        };
        let freeze = say(0);
        let count = move || {
            let is_frozen = || fs::read(&freeze).is_ok_and(|state| state.starts_with(b"1"));
            let mut n = 0;
            while !told.load(SeqCst) {
                n += 1;
                for place in 0..2 {
                    if is_frozen() {
                        say(1);
                        while is_frozen() {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        say(0);
                    }
                    to(place, n);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            n
        };
        Self { enough, thread: Some(std::thread::spawn(count)) }
    }

    /// How far it came.
    fn end(mut self) -> u64 {
        self.enough.store(true, SeqCst);
        self.thread.take().map_or(0, |thread| thread.join().unwrap_or_default())
    }
}

fn number(file: &Path) -> u64 {
    let text = ok(fs::read_to_string(file), "a number");
    ok(text.parse(), "a number")
}

/// Every file below `dir` with what is in it.
fn texts(dir: &Path) -> Vec<(PathBuf, String)> {
    let (mut found, mut left) = (Vec::new(), vec![dir.to_owned()]);
    while let Some(dir) = left.pop() {
        for path in fs::read_dir(&dir).into_iter().flatten().flatten().map(|entry| entry.path()) {
            if path.is_dir() {
                left.push(path);
            } else {
                let text = String::from_utf8_lossy(&fs::read(&path).unwrap_or_default()).into_owned();
                found.push((path, text));
            }
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apps_disks_are_saved_and_come_back_on_others() {
    let mut w = World::new().await;
    let old = [volume(1), volume(2)];
    let cgroup = w.runs(1, &old).await;
    let rows = noise(1, 3 * MIB);
    ok(fs::write(w.data(&old[0]).join("rows"), &rows), "a file");
    ok(fs::create_dir(w.data(&old[1]).join("2026")), "a directory");
    ok(fs::write(w.data(&old[1]).join("2026/photo"), "a photo"), "a file");
    let of = disks(&[("db", old[0].clone()), ("files", old[1].clone()), ("cache", volume(3))]);
    let counts = Counts::begin(&cgroup, [w.data(&old[0]).join("n"), w.data(&old[1]).join("n")]);
    let helper = w.config.disk_path.join("cgroup").join(format!("disks-{}", w.order(1, "", json!({})).0));
    ok(fs::create_dir_all(&helper), "a cgroup");
    for (file, text) in
        [("memory.stat", "slab_reclaimable 200000000\n"), ("memory.current", "250000000\n"), ("memory.reclaim", "")]
    {
        ok(fs::write(helper.join(file), text), "a cgroup");
    }
    let saved = w.done(1, "disks.backup", backup(1, &of)).await;
    let last = counts.end();
    let back = ok(fs::read_to_string(helper.join("memory.reclaim")), "a cgroup");
    assert_eq!(back, "250000000", "the names of all the files are in memory no longer than they are needed");
    assert_eq!(saved["whole"], json!(true), "{saved}");
    let trees = saved["trees"].as_array().into_iter().flatten();
    let trees: Value = trees.map(|tree| json!([tree["name"], tree["files"]])).collect();
    assert_eq!(trees, json!([["cache", 0], ["db", 2], ["files", 2]]));
    assert_eq!(ok(fs::read_to_string(cgroup.join("cgroup.freeze")), "a cgroup"), "0", "it stood still, and goes on");
    let checked = w.done(2, "disks.check", json!({ "newest": true })).await;
    assert_eq!((&checked["backup_id"], &checked["damaged"]), (&saved["id"], &json!([])));

    // Nobody writes over what an app has, or had.
    let refused = w.refused(3, "disks.restore", json!({ "newest": true, "disks": of })).await;
    assert!(refused.starts_with("volume_attached: "), "{refused}");
    w.cp.set_instances(&w.node, vec![]);
    eventually("the app is gone", WAIT, || w.runtime.containers().is_empty().then_some(())).await;
    let refused = w.refused(4, "disks.restore", json!({ "newest": true, "disks": of })).await;
    assert!(refused.starts_with("not_empty: "), "{refused}");
    assert!(ok(fs::read(w.data(&old[0]).join("rows")), "a file") == rows);

    // The app gets its new volumes when everything is back, and not when half of it is.
    let new = [volume(4), volume(5)];
    let back = json!({ "newest": true, "disks": disks(&[("db", new[0].clone()), ("files", new[1].clone())]) });
    w.shop.goes_wrong(&[Fault::Says(403, "AccessDenied")]);
    let refused = w.refused(5, "disks.restore", back.clone()).await;
    assert!(refused.starts_with("storage_refused: "), "{refused}");
    w.cp.set_instances(&w.node, vec![app(2, &new)]);
    let waits = |report: &Value| {
        let message = report["instances"][0]["message"].as_str().unwrap_or_default();
        message.contains("backup").then_some(())
    };
    eventually("the app waits for its files", WAIT, || waits(&w.report())).await;
    assert!(w.runtime.containers().is_empty());
    let restored = w.done(6, "disks.restore", back).await;
    assert_eq!((&restored["disks"], &restored["files"]), (&json!(["db", "files"]), &json!(4)), "{restored}");
    assert!(ok(fs::read(w.data(&new[0]).join("rows")), "a file") == rows);
    let (first, then) = (number(&w.data(&new[0]).join("n")), number(&w.data(&new[1]).join("n")));
    assert!((then..=then + 1).contains(&first) && first <= last, "{first} and {then} of {last}");
    assert_eq!(ok(fs::read_to_string(w.data(&new[1]).join("2026/photo")), "a file"), "a photo");
    eventually("the app runs", WAIT, || (w.runtime.running().len() == 1).then_some(())).await;

    // What the operations needed is gone, but for what the next backup wants to know.
    assert_eq!((w.names("run/disks"), w.names("volumes/.backups")), (vec![], vec![SET.to_owned()]));
    w.stop().await;
    for (path, text) in texts(&w.config.disk_path) {
        assert!(!text.contains(SECRET) && !text.contains(KEY), "{} has a secret", path.display());
    }
    let log = common::captured_logs();
    assert!(!log.contains(SECRET) && !log.contains(KEY));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_goes_on_while_the_agent_restarts() {
    let mut w = World::new().await;
    let volumes = [volume(11)];
    let cgroup = w.runs(1, &volumes).await;
    ok(fs::write(w.data(&volumes[0]).join("film"), noise(2, 200 * MIB)), "a file");
    w.shop.holds(Method::PUT, 2);
    let id = w.ask(11, "disks.backup", backup(11, &disks(&[("films", volumes[0].clone())])));
    let on_its_way = || {
        let report = w.report();
        let now = report["disks"].as_array()?.iter().find(|disks| disks["operation_id"] == id)?;
        (now["done_bytes"].as_u64()? > 0).then(|| now.clone())
    };
    let point = eventually("it is on its way", WAIT, on_its_way).await;
    // Also in the middle of a file: one may take an hour.
    let is_in_it = point["done_bytes"].as_u64().is_some_and(|done| done < 200 * MIB as u64);
    assert!(point["phase"] == "reading" && is_in_it, "{point}");
    w.stop().await;
    assert_eq!(w.runtime.helpers(), [format!("disks-{id}")]);
    w.start();
    w.shop.goes_on();
    let ended = w.ended(&id).await;
    assert_eq!((&ended["state"], &ended["result"]["whole"]), (&json!("succeeded"), &json!(true)), "{ended}");
    assert_eq!((w.lists(), w.runtime.helpers().len(), w.names("run/disks").len()), (1, 0, 0));
    assert_eq!(ok(fs::read_to_string(cgroup.join("cgroup.freeze")), "a cgroup").trim(), "0");
    assert_eq!(w.runtime.running().iter().map(|c| c.starts).collect::<Vec<_>>(), [1]);
    w.stop().await;
}

/// It may take hours to read everything that is stored: neither waits for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_goes_on_beside_a_backup() {
    let mut w = World::new().await;
    let volumes = [volume(41)];
    w.runs(1, &volumes).await;
    let of = disks(&[("films", volumes[0].clone())]);
    ok(fs::write(w.data(&volumes[0]).join("film"), "a short one"), "a file");
    let first = w.done(41, "disks.backup", backup(41, &of)).await;
    ok(fs::write(w.data(&volumes[0]).join("long film"), noise(4, 200 * MIB)), "a file");
    w.shop.holds(Method::PUT, 2);
    let (long, backup) = w.order(42, "disks.backup", backup(42, &of));
    w.cp.set_operations(&w.node, vec![backup.clone()]);
    let on_its_way = || {
        let report = w.report();
        let now = report["disks"].as_array()?.iter().find(|disks| disks["operation_id"] == long)?;
        (now["done_bytes"].as_u64()? > 0).then_some(())
    };
    eventually("it is on its way", WAIT, on_its_way).await;
    let (id, check) = w.order(43, "disks.check", json!({ "newest": true }));
    w.cp.set_operations(&w.node, vec![backup, check]);
    let checked = w.ended(&id).await;
    assert_eq!((&checked["state"], &checked["result"]["backup_id"]), (&json!("succeeded"), &first["id"]), "{checked}");
    let goes_on = w.report()["disks"].as_array().is_some_and(|disks| disks.iter().any(|d| d["operation_id"] == long));
    assert!(goes_on, "the backup is not over: {}", w.report());
    w.shop.goes_on();
    assert_eq!(w.ended(&long).await["state"], "succeeded");
    w.stop().await;
}

const POSTGRES: &str = "0193ffff-0000-7000-8000-000000000302";
const ONE: &str = "a_aaaaaaa1";
const TWO: &str = "a_bbbbbbb2";

/// The Postgres that apps share, with these databases.
fn shared(generation: u64, names: &[&str]) -> Value {
    let key = "YS1zdG9yZWQta2V5LW9mLTMyLWJ5dGVzLW9mLXRlc3Q=";
    let verifier = format!("SCRAM-SHA-256$4096:YS1zYWx0LWZvci10ZXN0cw==${key}:{key}");
    let role = |name: &&str| json!({ "name": name, "verifier": verifier });
    let database = |name: &&str| json!({ "name": name, "verifier": verifier, "connections": 20 });
    let roles: Value = ["app", "migration", "readonly"].iter().map(role).collect();
    let apps: Value = names.iter().map(database).collect();
    json!({
        "id": POSTGRES,
        "workload_id": "0193aaaa-0000-7000-8000-000000000002",
        "generation": generation,
        "kind": "postgres",
        "desired_state": "running",
        "spec": {
            "database_id": "0193aaaa-bbbb-7ccc-8ddd-000000000003",
            "ref": "k3x9p2m7q4r8tz",
            "kind": "apps",
            "image": "oxarium-registry:5000/oxarium/postgres:18.7-1",
            "resources": { "cpu_millis": 500, "memory_bytes": 268435456 },
            "volume": { "id": volume(90), "quota_bytes": 2147483648_u64 },
            "statement_timeout_ms": 30000,
            "roles": roles,
            "apps": apps,
            "init": { "mode": "new" }
        }
    })
}

fn database(name: &str) -> Value {
    json!([{ "name": "db", "instance_id": POSTGRES, "database": name }])
}

/// Its server, and the app beside it with one volume. `rows`: how many of about a KiB it begins with.
async fn with_a_database(w: &World, rows: u32) -> (Arc<Cluster>, PathBuf) {
    // The server is somebody else, who has to get to its socket and makes a directory of its own.
    for dir in [w.temp.path(), &w.config.disk_path, &w.config.storage_dir] {
        ok(fs::create_dir_all(dir), "a directory");
        ok(fs::set_permissions(dir, fs::Permissions::from_mode(0o755)), "a directory");
    }
    ok(fs::set_permissions(w.temp.path(), fs::Permissions::from_mode(0o777)), "a directory");
    let place = w.config.storage_dir.join(volume(90));
    let server = Arc::new(Cluster::start(w.temp.path(), &place));
    server.is_ready(&place);
    let volumes = [volume(1)];
    let cgroup = w.runs_beside(vec![shared(1, &[ONE])], 1, &volumes).await;
    let is_there = "SELECT count(*) FROM pg_roles WHERE rolname = 'a_aaaaaaa1' AND rolcanlogin";
    eventually("the app has its database", WAIT, || (server.ask("template1", is_there) == "1").then_some(())).await;
    let fill = format!(
        "SET ROLE {ONE}; CREATE TABLE counted (n bigint); INSERT INTO counted VALUES (0); \
         CREATE TABLE rows AS SELECT n, (SELECT string_agg(md5(random()::text || n || m), '') \
             FROM generate_series(1, 32) m) AS text FROM generate_series(1, {rows}) n"
    );
    server.ask(ONE, &fill);
    (server, cgroup)
}

/// One moment for all that an app has: what it wrote to a file and what it wrote to its database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and PostgreSQL 18 (OXA_TEST_PG_BIN)"]
async fn an_apps_database_is_saved_and_comes_back_with_its_disks() {
    let mut w = World::new().await;
    let (server, cgroup) = with_a_database(&w, 2000).await;
    let (file, there) = (w.data(&volume(1)).join("n"), server.clone());
    let counts = Counts::write(&cgroup, move |place, n| {
        if place == 0 {
            ok(fs::write(&file, n.to_string()), "a file");
        } else {
            there.ask(ONE, &format!("SET ROLE {ONE}; UPDATE counted SET n = {n}"));
        }
    });
    let mut both = backup(51, &disks(&[("files", volume(1))]));
    both["databases"] = database(ONE);
    let saved = w.done(51, "disks.backup", both.clone()).await;
    let last = counts.end();
    assert_eq!(saved["whole"], json!(true), "{saved}");
    let trees = saved["trees"].as_array().into_iter().flatten();
    let trees: Value = trees.map(|tree| json!([tree["kind"], tree["name"], tree["volume_id"]])).collect();
    assert_eq!(trees, json!([["disk", "files", volume(1)], ["postgres", "db", ONE]]));
    assert_eq!(saved["backups"][0]["databases"], json!(["db"]), "{saved}");
    assert!(w.runtime.known_commands().is_empty(), "{:?}", w.runtime.known_commands());

    let mut gone = backup(52, &disks(&[]));
    gone["databases"] = database("a_nobody00");
    let refused = w.refused(52, "disks.backup", gone).await;
    assert_eq!(refused, "database: the database db: its server does not have it");

    // Its new database is made while the restore already waits for it.
    let of = json!({ "newest": true, "disks": disks(&[("files", volume(2))]), "databases": database(TWO) });
    let id = w.ask(53, "disks.restore", of);
    eventually("it has begun", WAIT, || w.runtime.helpers().first().cloned()).await;
    w.cp.set_instances(&w.node, vec![shared(2, &[ONE, TWO]), app(1, &[volume(1)])]);
    let restored = w.ended(&id).await;
    assert_eq!(
        (&restored["state"], &restored["result"]["databases"]),
        (&json!("succeeded"), &json!(["db"])),
        "{restored}"
    );
    let first = number(&w.data(&volume(2)).join("n"));
    let then: u64 = ok(server.ask(TWO, "SELECT n FROM counted").parse(), "a number");
    assert!((then..=then + 1).contains(&first) && first > 0 && first <= last, "{first} and {then} of {last}");
    let rows = "SELECT count(*) || md5(string_agg(text, '' ORDER BY n)) FROM rows";
    assert_eq!(server.ask(TWO, rows), server.ask(ONE, rows));
    assert_eq!(server.ask(TWO, "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'"), TWO);
    assert!(w.runtime.known_commands().is_empty(), "{:?}", w.runtime.known_commands());
    assert_eq!(w.names("run/disks"), Vec::<String>::new());

    let again = json!({ "newest": true, "databases": database(TWO) });
    let refused = w.refused(54, "disks.restore", again).await;
    assert_eq!(refused, "database: the database db: the new database holds something already");
    w.stop().await;
}

/// Its programs go on beside the server, and the next agent answers for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and PostgreSQL 18 (OXA_TEST_PG_BIN)"]
async fn a_database_goes_on_its_way_while_the_agent_restarts() {
    let mut w = World::new().await;
    let (server, _) = with_a_database(&w, 200_000).await;
    let on_its_way = |w: &World, id: &str| {
        let report = w.report();
        let now = report["disks"].as_array()?.iter().find(|disks| disks["operation_id"] == id)?;
        (now["done_bytes"].as_u64()? > 5 << 20).then_some(())
    };
    w.shop.holds(Method::PUT, 2);
    let id = w.ask(
        61,
        "disks.backup",
        json!({ "backup_id": "0193f5a0-1c2d-7e3f-8a4b-000000000061", "why": "night",
        "databases": database(ONE), "keep": { "days": 40_000, "weeks": 4 } }),
    );
    eventually("a dump is on its way", WAIT, || on_its_way(&w, &id)).await;
    w.stop().await;
    assert_eq!(w.runtime.known_commands(), [format!("dump-{id}-0")]);
    w.start();
    w.shop.goes_on();
    let saved = w.ended(&id).await;
    assert_eq!((&saved["state"], &saved["result"]["whole"]), (&json!("succeeded"), &json!(true)), "{saved}");

    let restore = |n: u8| json!({ "newest": true, "databases": database(if n == 62 { TWO } else { "a_ccccccc3" }) });
    w.cp.set_instances(&w.node, vec![shared(2, &[ONE, TWO, "a_ccccccc3"]), app(1, &[volume(1)])]);
    w.shop.holds(Method::GET, 8);
    let id = w.ask(62, "disks.restore", restore(62));
    eventually("a restore is on its way", WAIT, || on_its_way(&w, &id)).await;
    w.stop().await;
    w.start();
    w.shop.goes_on();
    let restored = w.ended(&id).await;
    assert_eq!(restored["state"], "succeeded", "{restored}");
    let rows = "SELECT count(*) || md5(string_agg(text, '' ORDER BY n)) FROM rows";
    assert_eq!(server.ask(TWO, rows), server.ask(ONE, rows));

    // The one who writes into the pipe is killed: what reads there does not wait for ever.
    w.shop.holds(Method::GET, 8);
    let id = w.ask(63, "disks.restore", restore(63));
    eventually("another is on its way", WAIT, || on_its_way(&w, &id)).await;
    w.runtime.kill_helper(&format!("disks-{id}"));
    let killed = w.ended(&id).await;
    assert_eq!(
        (&killed["state"], &killed["message"]),
        (&json!("failed"), &json!("interrupted: its program ended too early"))
    );
    assert!(w.runtime.known_commands().is_empty(), "{:?}", w.runtime.known_commands());
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_that_ends_for_its_backup_starts_again_after_it() {
    let mut w = World::new().await;
    let volumes = [volume(21)];
    w.runs(1, &volumes).await;
    ok(fs::write(w.data(&volumes[0]).join("rows"), "rows"), "a file");
    let mut more = backup(21, &disks(&[("db", volumes[0].clone())]));
    more["stop_app"] = json!(true);
    let saved = w.done(21, "disks.backup", more).await;
    assert_eq!(saved["whole"], json!(true), "{saved}");
    let container = format!("i-{APP}-g1");
    assert_eq!(w.runtime.stops(), std::slice::from_ref(&container));
    eventually("the app runs again", WAIT, || w.runtime.task_running(&container).then_some(())).await;
    let app = &w.runtime.running()[0];
    assert_eq!(app.starts, 2);
    let report = w.report();
    assert_eq!(report["instances"][0]["restarts"], json!(0), "it did nothing wrong: {report}");
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_that_is_killed_leaves_the_app_alone() {
    let mut w = World::new().await;
    let volumes = [volume(31)];
    w.runs(1, &volumes).await;
    ok(fs::write(w.data(&volumes[0]).join("film"), noise(3, 120 * MIB)), "a file");
    let of = disks(&[("films", volumes[0].clone())]);
    let id = w.ask(31, "disks.backup", backup(31, &of));
    let helper = format!("disks-{id}");
    eventually("the program runs", WAIT, || (w.runtime.helpers() == [helper.clone()]).then_some(())).await;
    let cgroup = w.config.disk_path.join("cgroup").join(&helper);
    ok(fs::create_dir_all(&cgroup), "a cgroup");
    ok(fs::write(cgroup.join("memory.events"), "low 0\noom 1\noom_kill 1\n"), "a cgroup");
    w.runtime.kill_helper(&helper);
    let ended = w.ended(&id).await;
    assert_eq!(ended["message"], json!("interrupted: the server was short of memory"), "{ended}");
    assert_eq!((w.runtime.running().len(), w.lists()), (1, 0));
    ok(fs::write(w.data(&volumes[0]).join("film"), "a short one"), "a file");
    assert_eq!(w.done(32, "disks.backup", backup(32, &of)).await["whole"], json!(true));
    w.stop().await;
}
