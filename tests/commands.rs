//! Commands in the containers of apps by the whole agent: the control plane asks, the runtime runs
//! real processes behind the agent's pipes, and the agent ends in the middle of it. A command runs
//! once at most, and what is said of it is true.

mod common;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Client, FakeNetwork, FakeRuntime, Mortal, Silent, eventually};
use data_encoding::BASE64;
use oxarium_fakecp::{Handle, Options};
use oxarium_node::agent::daemon::run_with;
use oxarium_node::agent::join::{JoinArgs, join};
use oxarium_node::config::Config;
use oxarium_node::identity::WireguardKey;
use oxarium_node::state::StateDir;
use serde_json::{Value, json};
use sha2::Digest as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const WAIT: Duration = Duration::from_secs(30);
const APP: &str = "0193ffff-0000-7000-8000-000000000401";
const OTHER: &str = "0193ffff-0000-7000-8000-000000000402";

fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|e| panic!("{e}"))
}

/// A server with an agent, and its control plane.
struct World {
    temp: tempfile::TempDir,
    cp: Handle,
    config: Config,
    node: String,
    runtime: Arc<FakeRuntime>,
    agent: Option<Mortal>,
}

impl World {
    /// With `APP`, which runs.
    async fn new() -> Self {
        common::init_logs();
        let temp = ok(tempfile::tempdir());
        let options = Options {
            agent_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            state_path: Some(temp.path().join("cp.json")),
            report_interval_seconds: 1,
            ..Default::default()
        };
        let cp = ok(oxarium_fakecp::start(options).await);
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
        let node = ok(join(&config, args).await).node_id;
        let runtime = Arc::new(FakeRuntime::default());
        let mut world = Self { temp, cp, config, node, runtime, agent: None };
        world.start();
        world.cp.set_instances(&world.node, vec![app(APP, json!({}))]);
        world.container(APP).await;
        world
    }

    fn start(&mut self) {
        let state = ok(StateDir::open(&self.config.state_dir));
        let key = ok(state.read_limited(&state.wireguard_key_path(), 4096));
        let key = ok(WireguardKey::from_base64(String::from_utf8_lossy(&key).trim())).public_bytes();
        let (config, runtime, network) = (self.config.clone(), self.runtime.clone(), Arc::new(FakeNetwork::default()));
        let agent = Mortal::start();
        agent.handle.spawn(run_with(config, state, runtime, network, key, std::future::pending()));
        self.agent = Some(agent);
    }

    fn kill(&mut self) {
        self.agent = None;
    }

    /// The container of an instance that the control plane knows as running.
    async fn container(&self, id: &str) -> String {
        eventually("an instance that runs", WAIT, || {
            let report = self.cp.node(&self.node)?.last_report?;
            let found = report["instances"].as_array()?.iter().find(|i| i["id"] == id && i["state"] == "running");
            found.and_then(|_| self.runtime.container(id)).map(|(container, _)| container)
        })
        .await
    }

    /// The control plane lists these commands from now on.
    fn ask(&self, commands: &[Value]) {
        self.cp.set_operations(&self.node, commands.to_vec());
    }

    /// Asks for a command, and is its client.
    async fn client(&self, command: &Value) -> Client {
        let stream = self.cp.expect_stream(command["id"].as_str().unwrap_or_default(), 0);
        self.ask(std::slice::from_ref(command));
        Client::joined(stream).await
    }

    /// The first end that the control plane was told.
    async fn end(&self, n: u8) -> Value {
        let found = || self.cp.node(&self.node)?.operation_results.get(&id(n)).cloned();
        eventually(&format!("the end of command {n}"), WAIT, found).await
    }

    /// The word for one that has no exit code.
    async fn word(&self, n: u8) -> String {
        let end = self.end(n).await;
        assert_eq!(end["state"], "failed", "{end}");
        end["message"].as_str().unwrap_or_default().to_owned()
    }

    async fn told_to_run(&self, n: u8) {
        eventually(&format!("command {n} is told to run"), WAIT, || {
            let report = self.cp.node(&self.node)?.last_report?;
            report["operations"].as_array()?.iter().any(|o| o["id"] == id(n) && o["state"] == "running").then_some(())
        })
        .await;
    }

    /// With all that it is to read.
    async fn noted_to_run(&self, n: u8) {
        eventually(&format!("command {n} runs"), WAIT, || (self.notes()[id(n)]["runs"] == true).then_some(())).await;
    }

    /// A few reports later the same things ran as before.
    async fn a_while(&self) {
        let reports = self.cp.node(&self.node).map_or(0, |node| node.reports);
        eventually("reports", WAIT, || self.cp.node(&self.node).filter(|node| node.reports > reports + 2)).await;
    }

    fn file(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// What the agent has noted of its commands.
    fn notes(&self) -> Value {
        let notes = fs::read(self.config.state_dir.join("commands.json")).unwrap_or_default();
        serde_json::from_slice(&notes).unwrap_or_default()
    }

    /// Nothing of the agent's has one of `secrets` in it.
    fn nowhere(&self, secrets: &[&str]) {
        let has = |bytes: &[u8]| secrets.iter().any(|s| bytes.windows(s.len()).any(|part| part == s.as_bytes()));
        for folder in [&self.config.state_dir, &self.config.run_dir, &self.config.log_dir] {
            files(folder, &mut |path| assert!(!has(&fs::read(path).unwrap_or_default()), "{}", path.display()));
        }
        assert!(!has(common::captured_logs().as_bytes()), "the log");
    }
}

/// Every regular file below `folder`.
fn files(folder: &Path, look: &mut dyn FnMut(&Path)) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => files(&entry.path(), look),
            Ok(kind) if kind.is_file() => look(&entry.path()),
            _ => {}
        }
    }
}

/// A service of a project.
fn app(id: &str, more: Value) -> Value {
    let mut spec = json!({
        "image": format!("registry.example.com/app@sha256:{}", "a".repeat(64)),
        "sandbox": "runc",
        "env": {},
        "resources": { "cpu_millis": 100, "memory_bytes": 67108864 },
        "ports": [],
        "health": null,
        "restart": "always",
        "stop_grace_s": 5,
        "service": { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000001",
                     "environment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000002", "kind": "worker" }
    });
    if let (Some(spec), Some(more)) = (spec.as_object_mut(), more.as_object()) {
        spec.extend(more.clone());
    }
    json!({ "id": id, "workload_id": "0193aaaa-0000-7000-8000-000000000001", "generation": 1, "kind": "container",
            "desired_state": "running", "spec": spec })
}

fn id(n: u8) -> String {
    format!("0193ffff-5555-7000-8000-0000000000{n:02}")
}

/// A command as the control plane lists it at first.
fn command(n: u8, words: &[&str], more: Value) -> Value {
    let mut params = json!({ "instance_id": APP, "command": words, "env": {}, "stdin": null, "terminal": null,
                             "timeout_s": 60, "stream": false });
    if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
        params.extend(more.clone());
    }
    let deadline = ok((OffsetDateTime::now_utc() + Duration::from_secs(30)).format(&Rfc3339));
    json!({ "id": id(n), "kind": "instance.exec", "params": params, "deadline": deadline })
}

fn shell(n: u8, script: &str, more: Value) -> Value {
    command(n, &["sh", "-c", script], more)
}

/// One with a client in front of it.
fn streamed(n: u8, script: &str, more: Value) -> Value {
    let mut command = shell(n, script, json!({ "timeout_s": null, "stream": true }));
    if let (Some(params), Some(more)) = (command["params"].as_object_mut(), more.as_object()) {
        params.extend(more.clone());
    }
    command
}

/// The same once the control plane has heard of it: without its secrets, and too late for a start.
fn listed_again(command: &Value) -> Value {
    let mut again = command.clone();
    again["params"]["env"] = json!({});
    again["params"]["stdin"] = Value::Null;
    again["deadline"] = json!("1970-01-01T00:00:00Z");
    again
}

/// A script that says `begun`, waits for the file and says `done`.
fn waits_for(file: &Path) -> String {
    format!("echo begun; until [ -e {} ]; do sleep 0.02; done; echo done", file.display())
}

/// Exit code, output, and whether all of it is there.
fn result(end: &Value) -> (Value, String, String, Value) {
    let result = &end["result"];
    let text = |name: &str| {
        let bytes = ok(BASE64.decode(result[name].as_str().unwrap_or_default().as_bytes()));
        String::from_utf8_lossy(&bytes).into_owned()
    };
    (result["exit_code"].clone(), text("stdout"), text("stderr"), result["truncated"].clone())
}

/// One that has ended by itself and wrote only to its first stream.
fn ended(code: u32, stdout: &str) -> (Value, String, String, Value) {
    (json!(code), stdout.to_owned(), String::new(), json!(false))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_answers_with_its_output_and_its_exit_code() {
    const VALUE: &str = "leaktest-command-env-value";
    const INPUT: &str = "leaktest-command-input";
    let world = World::new().await;
    let more = json!({ "env": { "WORD": VALUE }, "stdin": BASE64.encode(INPUT.as_bytes()) });
    let script = format!("cat; echo \"$WORD\" >&2; {}; exit 3", waits_for(&world.file("go")));
    world.ask(&[shell(1, &script, more)]);
    // While it runs neither its variables nor what it reads are in a file.
    world.noted_to_run(1).await;
    world.told_to_run(1).await;
    assert_eq!(fs::read_dir(world.config.run_dir.join("commands")).map_or(0, Iterator::count), 1);
    for folder in [&world.config.state_dir, &world.config.log_dir] {
        files(folder, &mut |path| {
            let text = String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned();
            assert!(!text.contains(VALUE) && !text.contains(INPUT), "{}", path.display());
        });
    }
    ok(fs::write(world.file("go"), ""));
    let end = world.end(1).await;
    assert_eq!((&end["state"], &end["message"]), (&json!("succeeded"), &Value::Null));
    let output = format!("{INPUT}begun\ndone\n");
    assert_eq!(result(&end), (json!(3), output, format!("{VALUE}\n"), json!(false)));
    // What it wrote is gone once it was taken, and so is the process.
    let gone = || (fs::read_dir(world.config.run_dir.join("commands")).ok()?.count() == 0).then_some(());
    eventually("its output is gone", WAIT, gone).await;
    eventually("it is forgotten", WAIT, || world.runtime.known_commands().is_empty().then_some(())).await;
    world.nowhere(&[VALUE, INPUT]);
    assert_eq!(world.notes()[id(1)]["end"], json!({ "how": { "exit_code": 3 }, "cut": false }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_is_bash_or_sh_or_not_there() {
    let world = World::new().await;
    let input = |text: &str| json!({ "command": null, "stdin": BASE64.encode(text.as_bytes()) });
    world.runtime.without(&["bash"]);
    world.ask(&[command(1, &[], input("echo here"))]);
    assert_eq!(result(&world.end(1).await), ended(0, "here\n"));
    world.runtime.without(&["bash", "sh"]);
    world.ask(&[command(2, &[], input("echo here"))]);
    assert_eq!(world.word(2).await, "no_shell");
    assert_eq!(world.runtime.started_commands(), [id(1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_does_not_run_says_why_in_one_word() {
    let world = World::new().await;
    let (cron, plain, stopped) = (
        "0193ffff-0000-7000-8000-000000000403",
        "0193ffff-0000-7000-8000-000000000404",
        "0193ffff-0000-7000-8000-000000000405",
    );
    let mut at_rest = app(stopped, json!({}));
    at_rest["desired_state"] = json!("stopped");
    world.cp.set_instances(
        &world.node,
        vec![
            app(APP, json!({})),
            app(cron, json!({ "schedule": { "cron": "17 3 1 1 *", "timeout_s": 60 } })),
            app(plain, json!({ "service": null })),
            at_rest,
        ],
    );
    world.container(plain).await;
    let of = |instance: &str| json!({ "instance_id": instance });
    let mut late = command(9, &["true"], json!({}));
    late["deadline"] = json!("2026-12-26T00:00:00Z");
    world.ask(&[
        command(1, &["true"], of(OTHER)),
        command(2, &["true"], of(cron)),
        command(3, &["true"], of(stopped)),
        command(4, &["true"], of(plain)),
        command(5, &["no-such-program", "with", "words"], json!({})),
        command(6, &["/etc/passwd"], json!({})),
        command(7, &[], json!({ "command": [] })),
        command(8, &["true"], json!({ "timeout_s": 0 })),
        late,
    ]);
    let words = [
        "not_running",
        "not_running",
        "not_running",
        "not_an_app",
        "not_found",
        "not_found",
        "not_started",
        "not_started",
        "not_started",
    ];
    for (n, word) in (1..).zip(words) {
        assert_eq!((n, world.word(n).await.as_str()), (n, word));
        assert_eq!(world.end(n).await["result"], json!({}), "nothing was written");
    }
    assert!(world.runtime.started_commands().is_empty() && world.runtime.known_commands().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eight_commands_run_in_one_instance() {
    let world = World::new().await;
    let script = waits_for(&world.file("go"));
    world.ask(&(1..=9).map(|n| shell(n, &script, json!({}))).collect::<Vec<_>>());
    let refused = |n: &u8| world.cp.node(&world.node).is_some_and(|node| node.operation_results.contains_key(&id(*n)));
    let refused = eventually("one is refused", WAIT, || (1..=9).find(refused)).await;
    assert_eq!(world.word(refused).await, "too_many");
    let reports = || world.cp.node(&world.node).map_or(0, |node| node.reports);
    let (before, since) = (reports(), Instant::now());
    ok(fs::write(world.file("go"), ""));
    for n in (1..=9).filter(|n| *n != refused) {
        assert_eq!(result(&world.end(n).await), ended(0, "begun\ndone\n"));
    }
    // They ended together and are told together, at most ten times a second.
    let (told, took) = (reports() - before, since.elapsed());
    assert!(u128::from(told) <= 2 + took.as_millis() / 100, "{told} reports in {took:?}");
    world.ask(&[shell(10, "echo free", json!({}))]);
    assert_eq!(result(&world.end(10).await), ended(0, "free\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_ends_with_its_time_and_not_with_its_children() {
    let world = World::new().await;
    let second = json!({ "timeout_s": 1 });
    let began = Instant::now();
    world.ask(&[
        shell(1, "echo begun; exec sleep 60", second.clone()),
        shell(2, "trap '' TERM; echo begun; while :; do sleep 0.1; done", second.clone()),
        command(3, &["yes", "a line without end"], second),
        shell(4, "sleep 60 & echo done", json!({})),
    ]);
    assert_eq!(result(&world.end(4).await), ended(0, "done\n"));
    let timed_out = |stdout: &str| (Value::Null, stdout.to_owned(), String::new(), json!(false));
    for n in 1..=2 {
        assert_eq!(world.word(n).await, "timed_out");
        assert_eq!(result(&world.end(n).await), timed_out("begun\n"));
        println!("command {n} ended after {:?}", began.elapsed());
    }
    assert!(began.elapsed() >= Duration::from_secs(6), "the second one was asked first");
    assert_eq!(world.word(3).await, "timed_out");
    let (_, stdout, _, truncated) = result(&world.end(3).await);
    assert_eq!((stdout.len(), truncated), (64 * 1024, json!(true)));
    assert!(stdout.contains("\na line without end\n"));
    eventually("they are forgotten", WAIT, || world.runtime.known_commands().is_empty().then_some(())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_ends_with_its_container() {
    let mut world = World::new().await;
    let container = world.container(APP).await;
    let begun = world.file("begun");
    world.ask(&[shell(1, &format!("echo begun; touch {}; exec sleep 60", begun.display()), json!({}))]);
    // Told to run is one that is only about to start, too.
    world.noted_to_run(1).await;
    eventually("command 1 has begun", WAIT, || begun.exists().then_some(())).await;
    world.runtime.crash(&container, 137);
    let ended = (Value::Null, "begun\n".to_owned(), String::new(), json!(false));
    assert_eq!((world.word(1).await.as_str(), result(&world.end(1).await)), ("container_ended", ended));

    // The same while no agent is there. It runs in the container's next task by then.
    eventually("the app runs again", WAIT, || world.runtime.task_running(&container).then_some(())).await;
    world.ask(&[shell(2, "echo begun; exec sleep 60", json!({}))]);
    world.noted_to_run(2).await;
    world.kill();
    world.runtime.crash(&container, 137);
    world.runtime.revive(&container);
    world.start();
    assert_eq!(world.word(2).await, "container_ended");
    assert_eq!(world.runtime.started_commands(), [id(1), id(2)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_goes_on_without_the_agent_and_the_next_one_finds_it() {
    let mut world = World::new().await;
    let begun = shell(1, &waits_for(&world.file("one")), json!({}));
    let ends = shell(2, &format!("{}; exit 7", waits_for(&world.file("two"))), json!({}));
    let begins = [begun.clone(), ends.clone()];
    world.ask(&begins);
    world.noted_to_run(1).await;
    world.noted_to_run(2).await;
    world.kill();
    ok(fs::write(world.file("two"), ""));
    tokio::time::sleep(Duration::from_millis(200)).await;
    world.ask(&begins.map(|command| listed_again(&command)));
    world.start();
    // It ended while nobody read: nobody can say that all of its output is there.
    let (code, stdout, _, truncated) = result(&world.end(2).await);
    assert_eq!((code, truncated), (json!(7), json!(true)));
    assert!(stdout.starts_with("begun\n"), "{stdout}");
    world.a_while().await;
    ok(fs::write(world.file("one"), ""));
    assert_eq!(result(&world.end(1).await), ended(0, "begun\ndone\n"));
    // Listed for as long as the control plane likes, they do not run again.
    world.ask(&[listed_again(&begun), listed_again(&ends)]);
    world.a_while().await;
    assert_eq!(world.runtime.started_commands().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_that_is_killed_at_a_start_does_not_start_it_again() {
    // The runtime was not asked yet: it has not run, and that is what is said.
    let mut world = World::new().await;
    world.runtime.silence(Some(Silent::BeforeStart));
    world.ask(&[shell(1, "echo ran", json!({}))]);
    eventually("it is made", WAIT, || world.runtime.known_commands().contains(&id(1)).then_some(())).await;
    world.kill();
    world.runtime.silence(None);
    world.start();
    assert_eq!(world.word(1).await, "not_started");
    assert!(world.runtime.started_commands().is_empty() && world.runtime.known_commands().is_empty());

    // It runs, and nobody has heard of it.
    world.runtime.silence(Some(Silent::AfterStart));
    let input = json!({ "stdin": BASE64.encode(b"leaktest-half-an-input") });
    let _client = world.cp.expect_stream(&id(4), 0);
    world.ask(&[
        shell(2, &waits_for(&world.file("go")), json!({})),
        shell(3, "cat; echo end", input),
        streamed(4, LISTENS, json!({})),
    ]);
    eventually("they run", WAIT, || (world.runtime.started_commands().len() == 3).then_some(())).await;
    world.kill();
    world.runtime.silence(None);
    world.start();
    // One that did not get what it was to read is ended: the end of its input would be a lie.
    assert_eq!(world.word(3).await, "unknown_end");
    // And so is one whose client was gone with the agent.
    assert_eq!(world.end(4).await["result"], json!({ "exit_code": 5 }));
    ok(fs::write(world.file("go"), ""));
    assert_eq!(result(&world.end(2).await), ended(0, "begun\ndone\n"));
    world.a_while().await;
    assert_eq!(world.runtime.started_commands().len(), 3);
    eventually("they are forgotten", WAIT, || world.runtime.known_commands().is_empty().then_some(())).await;
    world.nowhere(&["leaktest-half-an-input"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_that_is_killed_at_an_end_tells_it_as_it_was() {
    let mut world = World::new().await;
    world.runtime.silence(Some(Silent::BeforeForget));
    let command = shell(1, "echo ran; exit 4", json!({}));
    world.ask(std::slice::from_ref(&command));
    eventually("its end is noted", WAIT, || world.notes()[id(1)]["end"].is_object().then_some(())).await;
    assert_eq!(world.runtime.known_commands(), [id(1)], "the runtime was not told");
    world.kill();
    world.runtime.silence(None);
    world.ask(&[listed_again(&command)]);
    world.start();
    // Told again if it is listed, and with the same code.
    let told = || {
        let report = world.cp.node(&world.node)?.last_report?;
        let of_it = report["operations"].as_array()?.iter().find(|o| o["id"] == id(1))?.clone();
        (of_it["state"] != "running").then_some(of_it)
    };
    let end = eventually("the next agent tells it", WAIT, told).await;
    assert_eq!((&end["state"], &end["result"]["exit_code"]), (&json!("succeeded"), &json!(4)));
    assert_eq!(world.end(1).await["result"]["exit_code"], 4);
    eventually("it is forgotten", WAIT, || world.runtime.known_commands().is_empty().then_some(())).await;
    assert_eq!(world.runtime.started_commands(), [id(1)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_wakes_an_instance_and_keeps_it_awake() {
    let world = World::new().await;
    world.runtime.answer(Some(Ok(())));
    let health = json!({ "command": ["true"], "interval_s": 5 });
    let ports = json!([{ "name": "main", "container_port": 8080, "protocol": "tcp" }]);
    let sleeps = app(OTHER, json!({ "sleep_after_s": 10, "ports": ports, "health": health }));
    world.cp.set_instances(&world.node, vec![app(APP, json!({})), sleeps]);
    let container = world.container(OTHER).await;
    let asleep = || (!world.runtime.task_running(&container)).then_some(());
    eventually("it sleeps", WAIT, asleep).await;
    let more = json!({ "instance_id": OTHER });
    world.ask(&[shell(1, "echo awake; sleep 12; echo still", more)]);
    assert_eq!(result(&world.end(1).await), ended(0, "awake\nstill\n"));
    eventually("it sleeps again", WAIT, asleep).await;
    assert_eq!(world.runtime.stops(), [container.clone(), container]);
}

/// Ends with 5 when it is told that its client has left.
const LISTENS: &str = "trap 'exit 5' HUP; echo begun; while :; do sleep 0.05; done";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_and_a_command_hear_each_other() {
    const TYPED: &str = "leaktest-typed-into-a-stream";
    const VALUE: &str = "leaktest-stream-env-value";
    let world = World::new().await;
    let script = "read -r line; echo \"got $line\"; echo \"$WORD\" >&2; cat; exit 3";
    let mut client = world.client(&streamed(1, script, json!({ "env": { "WORD": VALUE } }))).await;
    client.types(&format!("{TYPED}\n")).await;
    client.sees("got ").await;
    assert_eq!(client.told, [json!({ "started": {} })]);
    client.types("one ").await;
    client.sees("one ").await;
    client.types("two").await;
    client.says(json!({ "eof": true })).await;
    assert_eq!(client.end().await, Some(json!({ "exit_code": 3, "problem": null })));
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert_eq!((text(&client.stdout), text(&client.stderr)), (format!("got {TYPED}\none two"), format!("{VALUE}\n")));
    // The report has the code and nothing of what went through the stream.
    let end = world.end(1).await;
    assert_eq!((&end["state"], &end["result"]), (&json!("succeeded"), &json!({ "exit_code": 3 })));
    eventually("it is forgotten", WAIT, || world.runtime.known_commands().is_empty().then_some(())).await;
    world.nowhere(&[VALUE, TYPED]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_hears_why_nothing_runs() {
    let world = World::new().await;
    let ended = |word: &str| Some(json!({ "exit_code": null, "problem": word }));
    // Its agent reaches other processes of the control plane first.
    let stream = world.cp.expect_stream(&id(1), 3);
    world.ask(&[streamed(1, "", json!({ "command": ["no-such-program"] }))]);
    let mut client = Client::joined(stream).await;
    assert_eq!((client.end().await, client.told.len()), (ended("not_found"), 1));
    assert_eq!(world.word(1).await, "not_found");

    world.runtime.without(&["bash", "sh"]);
    let mut client = world.client(&streamed(2, "", json!({ "command": null }))).await;
    assert_eq!((client.end().await, client.told.len()), (ended("no_shell"), 1));
    assert_eq!(world.word(2).await, "no_shell");
    world.runtime.without(&[]);

    // Nobody waits for the third one, and there is no instance for the fourth.
    world.ask(&[streamed(3, "echo ran", json!({})), streamed(4, "echo ran", json!({ "instance_id": OTHER }))]);
    assert_eq!((world.word(3).await.as_str(), world.word(4).await.as_str()), ("not_started", "not_running"));
    assert!(world.runtime.started_commands().is_empty() && world.runtime.known_commands().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_ends_with_its_client() {
    let world = World::new().await;
    let mut client = world.client(&streamed(1, LISTENS, json!({}))).await;
    client.sees("begun\n").await;
    drop(client);
    assert_eq!(world.end(1).await["result"], json!({ "exit_code": 5 }));

    // One that does not listen, and goes on writing.
    let deaf = "trap '' HUP; echo begun; while :; do echo still here; sleep 0.01; done";
    let mut client = world.client(&streamed(2, deaf, json!({}))).await;
    client.sees("begun\n").await;
    drop(client);
    let left = Instant::now();
    assert_eq!(world.end(2).await["result"], json!({ "exit_code": 137 }));
    assert!(left.elapsed() >= Duration::from_secs(5), "it was asked first");

    // One that does not read what is typed: that does not hide that its client has left.
    let mut client = world.client(&streamed(3, "echo begun; exec sleep 60", json!({}))).await;
    client.sees("begun\n").await;
    for _ in 0..9 {
        client.send(0, &[b'x'; 32 * 1024]).await;
    }
    drop(client);
    assert_eq!(world.end(3).await["result"], json!({ "exit_code": 129 }));

    // One that says what is no piece of a stream.
    let mut client = world.client(&streamed(4, LISTENS, json!({}))).await;
    client.sees("begun\n").await;
    client.send(1, b"?").await;
    assert_eq!(client.end().await, None);
    assert_eq!(world.end(4).await["result"], json!({ "exit_code": 5 }));
    eventually("they are forgotten", WAIT, || world.runtime.known_commands().is_empty().then_some(())).await;
    assert_eq!(fs::read_dir(world.config.run_dir.join("commands")).map_or(0, Iterator::count), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_reads_slowly_gets_all() {
    let world = World::new().await;
    let numbers = |to: u32| (1..=to).map(|n| format!("{n}\n")).collect::<String>().into_bytes();
    let mut client = world.client(&streamed(1, "seq 1 3000000; echo end >&2", json!({}))).await;
    // It waits with the first ones: the pipes, and what a connection holds.
    for _ in 0..3 {
        client.sees("1\n").await;
        world.a_while().await;
    }
    world.told_to_run(1).await;
    assert_eq!(world.runtime.known_commands(), [id(1)], "it runs still");
    assert_eq!(client.end().await, Some(json!({ "exit_code": 0, "problem": null })));
    assert!(client.stdout == numbers(3_000_000), "{} bytes", client.stdout.len());
    assert_eq!(client.stderr, b"end\n");

    // The other way, with the end of what is typed behind it.
    let mut client = world.client(&streamed(2, "sleep 1; sha256sum", json!({}))).await;
    let all = numbers(1_000_000);
    for part in all.chunks(32 * 1024) {
        client.send(0, part).await;
    }
    client.says(json!({ "eof": true })).await;
    assert_eq!(client.end().await, Some(json!({ "exit_code": 0, "problem": null })));
    let sum = data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(&all));
    assert_eq!(String::from_utf8_lossy(&client.stdout), format!("{sum}  -\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_with_a_client_ends_with_the_agent_and_with_its_container() {
    let mut world = World::new().await;
    let container = world.container(APP).await;
    let command = streamed(1, LISTENS, json!({}));
    let mut client = world.client(&command).await;
    client.sees("begun\n").await;
    world.noted_to_run(1).await;
    world.kill();
    assert_eq!(client.end().await, None, "nobody has said how it ended");
    world.ask(&[listed_again(&command)]);
    world.start();
    assert_eq!(world.end(1).await["result"], json!({ "exit_code": 5 }));

    let mut client = world.client(&streamed(2, "echo begun; exec sleep 60", json!({}))).await;
    client.sees("begun\n").await;
    world.runtime.crash(&container, 137);
    assert_eq!(client.end().await, Some(json!({ "exit_code": null, "problem": "container_ended" })));
    assert_eq!((world.word(2).await.as_str(), &world.end(2).await["result"]), ("container_ended", &json!({})));
    assert_eq!(world.runtime.started_commands(), [id(1), id(2)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminal_has_the_size_of_its_window() {
    let world = World::new().await;
    let size = |cols: u16, rows: u16| json!({ "cols": cols, "rows": rows });
    let terminal = json!({ "terminal": size(120, 40) });
    let mut client = world.client(&streamed(1, "echo begun; echo the same >&2; cat", terminal)).await;
    client.sees("begun\nthe same\n").await;
    client.says(json!({ "resize": size(100, 30) })).await;
    let sizes = || (world.runtime.sizes(&id(1)) == [(120, 40), (100, 30)]).then_some(());
    eventually("both sizes", WAIT, sizes).await;
    // The end of what is typed is a key there, and more can be typed after it.
    client.says(json!({ "eof": true })).await;
    client.types("more\n").await;
    client.sees("\u{4}more\n").await;
    assert!(client.stderr.is_empty());
    drop(client);
    assert_eq!(world.end(1).await["result"], json!({ "exit_code": 129 }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_wakes_an_instance_and_keeps_it_awake_without_a_word() {
    let world = World::new().await;
    world.runtime.answer(Some(Ok(())));
    let health = json!({ "command": ["true"], "interval_s": 5 });
    let ports = json!([{ "name": "main", "container_port": 8080, "protocol": "tcp" }]);
    let sleeps = app(OTHER, json!({ "sleep_after_s": 10, "ports": ports, "health": health }));
    world.cp.set_instances(&world.node, vec![app(APP, json!({})), sleeps]);
    let container = world.container(OTHER).await;
    let asleep = || (!world.runtime.task_running(&container)).then_some(());
    eventually("it sleeps", WAIT, asleep).await;
    let mut client = world.client(&streamed(1, "echo awake; cat", json!({ "instance_id": OTHER }))).await;
    client.sees("awake\n").await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    client.types("still").await;
    client.sees("still").await;
    client.says(json!({ "eof": true })).await;
    assert_eq!(client.end().await, Some(json!({ "exit_code": 0, "problem": null })));
    eventually("it sleeps again", WAIT, asleep).await;
    assert_eq!(world.runtime.stops(), [container.clone(), container]);
}
