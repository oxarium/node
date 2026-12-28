//! Sandboxes on a real kernel: the whole agent against the fake control plane, with containerd, gVisor and the CNI plugins
//! as the installer pins them, and nftables.
//!
//! - one has what its entry says and no more, goes on when the agent is started anew, and leaves nothing when it ends;
//! - its program stays with it when a release of the agent is removed from the server, and speaks with the next agent;
//! - what it writes ends at its limit, `/tmp` included, and the agent sees from outside that it has;
//! - one that takes more memory than it may have is held back while there is no agent, and ends with one, which says why;
//! - it reaches the internet and nothing that is near it, and only who may reaches it;
//! - what the control plane has for it runs in it, with and without somebody in front of it, and hears how it has ended;
//! - files go into it and come out of it, the largest one as well as many small ones;
//! - five that do the worst they can end nobody else, and nobody waits long because of them.
//!
//! Needs what `containers.rs` needs, and a kernel that forwards to everybody; ignored by default. CI runs it as root
//! (`.github/workflows/ci.yml`, "gVisor on a real kernel"), one test after the other. What has to happen inside of a sandbox
//! the tests ask for themselves, in the place of an agent that has gone.

#[path = "sandboxes_gvisor/beside.rs"]
mod beside;
mod common;
#[allow(dead_code)]
#[path = "common/node.rs"]
mod node;

use std::fs::File;
use std::future::Future;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::Client;
use data_encoding::BASE64;
use nix::sched::{CloneFlags, setns};
use node::{MIB, Node, app, id, ok, program, release, tcp, visit};
use oxarium_node::cgroup::processes;
use oxarium_node::network::NetworkDriver;
use oxarium_node::runtime::RuntimeDriver;
use oxarium_node::sandbox::folder::Folder;
use oxarium_node::sandbox::talk::wire::Broken;
use oxarium_node::sandbox::talk::words::{End, How, Mode, Run};
use oxarium_node::sandbox::talk::{Said, Stream, Talk};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::task::JoinHandle;

const PYTHON: &str =
    "docker.io/library/python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e";
/// What all sandboxes of the server may hold together.
const TOGETHER: u64 = 1024 * MIB;
const STREAM: Mode = Mode::Stream { terminal: None };
/// Says of each place whether it can be reached.
const REACHES: &str = "\
import socket, sys
for place in sys.argv[1:]:
    host, port = place.rsplit(':', 1)
    try:
        socket.create_connection((host, int(port)), 3).close()
        print('yes', end=' ')
    except OSError:
        print('no', end=' ')
";
/// Takes 5 MiB of memory a second and keeps them.
const LEAKS: &str = "\
import time
kept = []
while True:
    kept.append(b'1' * (1 << 20))
    time.sleep(0.2)
";

/// An entry for a sandbox, with `other` in the place of what its spec usually has.
fn sandbox(n: u8, generation: u64, other: &Value) -> Value {
    let mut spec = json!({
        "image": PYTHON,
        "image_max_bytes": 1024 * MIB,
        "env": { "SHARED": "of the entry" },
        "folder": "/work",
        "resources": { "cpu_millis": 1000, "memory_bytes": 256 * MIB, "disk_bytes": 128 * MIB, "pids": 512 },
        "weights": { "cpu": 10, "io": 10 },
        "lifetime_s": 900,
        "network": { "internet": false, "connections": 512, "connections_per_s": 100 }
    });
    for (name, value) in other.as_object().into_iter().flatten() {
        spec[name] = value.clone();
    }
    json!({ "id": id("aaaa", n), "workload_id": null, "generation": generation, "kind": "sandbox",
            "desired_state": "running", "spec": spec })
}

fn stopped(mut entry: Value) -> Value {
    entry["desired_state"] = json!("stopped");
    entry
}

/// Its container.
fn name(n: u8) -> String {
    format!("s-{}", id("aaaa", n))
}

async fn start() -> Node {
    let node = Node::start().await;
    node.cp.set_sandboxes_memory(&node.id, Some(TOGETHER));
    node
}

fn cgroup(node: &Node, n: u8) -> PathBuf {
    node.runtime.cgroup_dir(&name(n)).unwrap_or_else(|| panic!("no cgroup"))
}

/// Waits until it is said that it has ended, and how.
async fn over(node: &Node, n: u8, seconds: u64) -> Value {
    node.until(&format!("sandbox {n} has ended"), seconds, || {
        node.reported("instances", &id("aaaa", n)).filter(|i| i["state"] == "stopped" || i["state"] == "failed")
    })
    .await
}

/// Everybody goes, and nothing is left.
async fn close(node: Node) {
    node.set(vec![]);
    let nobody = || node.cp.node(&node.id)?.last_report?["instances"].as_array()?.is_empty().then_some(());
    node.until("nobody is there any more", 60, nobody).await;
    node.end().await;
}

/// What the agent has written of it.
fn record(node: &Node, n: u8) -> Value {
    let file = node.config.state_dir.join("sandboxes").join(format!("{}.json", id("aaaa", n)));
    ok(serde_json::from_slice(&ok(std::fs::read(file), "its record")), "its record")
}

async fn within<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), what).await.unwrap_or_else(|_| panic!("nothing comes any more"))
}

/// The test in the place of an agent that has gone, for what has to happen inside.
struct Talks {
    talk: Talk,
    goes_on: JoinHandle<Broken>,
}

impl Talks {
    async fn with(node: &Node, n: u8) -> Self {
        let (to, from) = ok(Folder::of(&node.config.run_dir, &id("aaaa", n)).open(), "its pipes");
        let (talk, talks) = within(Talk::open(to, from, Arc::default())).await.unwrap_or_else(|e| panic!("{e:?}"));
        Self { talk, goes_on: tokio::spawn(talks) }
    }

    /// Whoever reads the pipes next has them alone.
    async fn leave(self) {
        self.goes_on.abort();
        let _ = self.goes_on.await;
    }

    async fn begins(&self, words: &[&str], mode: Mode) -> Stream {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = format!("run-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let all = words.iter().map(|word| (*word).to_owned()).collect();
        let run = Run { id, words: Some(all), env: Vec::new(), folder: None, stdin: None, timeout_ms: None, mode };
        match within(self.talk.run(run)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(end)) => panic!("{words:?} does not start: {end:?}"),
            Err(e) => panic!("{words:?} does not start: {e:?}"),
        }
    }

    /// How a command has ended, and all that it has written.
    async fn run(&self, words: &[&str]) -> (End, String) {
        let mut stream = self.begins(words, STREAM).await;
        let mut said = Vec::new();
        loop {
            match within(stream.next()).await.unwrap_or_else(|e| panic!("{words:?}: {e:?}")) {
                Said::Stdout(bytes) | Said::Stderr(bytes) => said.extend(bytes),
                Said::Ended(end) => return (end, String::from_utf8_lossy(&said).into_owned()),
            }
        }
    }

    /// What a command has written that has done its work.
    async fn says(&self, words: &[&str]) -> String {
        let (end, said) = self.run(words).await;
        assert_eq!(end.how, How::ExitCode(0), "{words:?}: {said}");
        said
    }
}

/// A command in sandbox 1 as the control plane lists it at first.
fn command(n: u8, words: &[&str], more: &Value) -> Value {
    let mut params = json!({ "instance_id": id("aaaa", 1), "command": words, "env": {}, "stdin": null, "terminal": null,
                             "timeout_s": 120, "stream": false });
    for (name, value) in more.as_object().into_iter().flatten() {
        params[name] = value.clone();
    }
    let deadline = ok((OffsetDateTime::now_utc() + Duration::from_secs(600)).format(&Rfc3339), "a time");
    json!({ "id": id("dddd", n), "kind": "instance.exec", "params": params, "deadline": deadline })
}

/// Something with a file in sandbox 1.
fn file(n: u8, what: &str, path: &str) -> Value {
    let mut order = command(n, &[], &json!({}));
    order["kind"] = json!("sandbox.file");
    order["params"] = json!({ "instance_id": id("aaaa", 1), "do": what, "path": path });
    order
}

/// The last word to the client of a command that has ended by itself, or of what was done with a file.
fn ended(exit_code: Option<u32>) -> Value {
    json!({ "exit_code": exit_code, "problem": null, "truncated": false, "disk_full": false,
            "files_truncated": false })
}

/// Asks for a command, and is its client.
async fn client(node: &Node, command: &Value) -> Client {
    let stream = node.cp.expect_stream(command["id"].as_str().unwrap_or_default(), 0);
    node.cp.set_operations(&node.id, vec![command.clone()]);
    Client::joined(stream).await
}

/// What the control plane was told of a command.
async fn told(node: &Node, n: u8) -> Value {
    let end = || node.cp.node(&node.id)?.operation_results.get(&id("dddd", n)).cloned();
    node.until(&format!("the end of command {n}"), 180, end).await
}

/// What a command has written that has done its work.
async fn written(node: &Node, n: u8) -> String {
    let end = told(node, n).await;
    assert_eq!((&end["state"], &end["result"]["exit_code"]), (&json!("succeeded"), &json!(0)), "{end}");
    let bytes = ok(BASE64.decode(end["result"]["stdout"].as_str().unwrap_or_default().as_bytes()), "its output");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The processes of the server that have this in their command line.
fn processes_with(text: &str) -> Vec<String> {
    let all = ok(std::fs::read_dir("/proc"), "/proc").flatten();
    let lines = all.filter_map(|entry| std::fs::read(entry.path().join("cmdline")).ok());
    lines.map(|line| String::from_utf8_lossy(&line).replace('\0', " ")).filter(|line| line.contains(text)).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_sandbox_has_what_its_entry_says_and_leaves_nothing() {
    let mut node = start().await;
    node.set(vec![sandbox(1, 1, &json!({}))]);
    let first = node.running(1, 1, 180).await;
    let dir = cgroup(&node, 1);
    let read = |file: &Path| ok(std::fs::read_to_string(file), &file.display().to_string()).trim().to_owned();
    let of = |file: &str| read(&dir.join(file));
    assert!(dir.ends_with(format!("oxarium/sandboxes/{}", name(1))), "{}", dir.display());
    let kept = ["cpu.max", "pids.max", "memory.oom.group", "memory.swap.max"].map(of);
    assert_eq!(kept, ["100000 100000", "2048", "1", "0"]);
    let has_room = || (of("memory.max") == (320 * MIB).to_string()).then_some(());
    node.until("it has room for its files above its limit, as an app", 10, has_room).await;
    let together = Path::new("/sys/fs/cgroup/oxarium/sandboxes");
    let kept = ["memory.high", "cpu.weight"].map(|file| read(&together.join(file)));
    assert_eq!(kept, [(TOGETHER + 32 * MIB).to_string(), "10".to_owned()]);
    // When a server has no memory left it goes before an app.
    let score = |pid: u32| std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).unwrap_or_default();
    let goes_first = || {
        let scores: Vec<_> = processes(&dir).into_iter().map(score).collect();
        (scores.len() >= 2 && scores.iter().all(|score| score.trim() == "700")).then_some(())
    };
    node.until("all of it goes before an app", 10, goes_first).await;

    let pid = node.pid(1).await;
    node.restart().await;
    let is_seen = |i: &Value| i["state"] == "running" && i["sandbox"]["memory_bytes"].as_u64() > Some(MIB);
    let seen = || node.reported("instances", &id("aaaa", 1)).filter(is_seen);
    let after = node.until("the next agent looks after it", 30, seen).await;
    assert_eq!((node.pid(1).await, &after["started_at"]), (pid, &first["started_at"]), "it was started again");
    assert!(pid.is_some());

    let written = PathBuf::from(record(&node, 1)["written"].as_str().unwrap_or_default());
    let netns = node.network.netns_path(&name(1));
    let folder = node.config.run_dir.join("sandboxes").join(id("aaaa", 1));
    let left = || [&dir, &written, &netns, &folder].into_iter().filter(|path| path.exists()).count();
    assert_eq!((left(), processes_with(&name(1)).is_empty()), (4, false));
    node.set(vec![stopped(sandbox(1, 2, &json!({})))]);
    let end = over(&node, 1, 30).await;
    assert_eq!((&end["state"], &end["sandbox"]["end"]), (&json!("stopped"), &json!("ended")), "{end}");
    let there = ok(node.runtime.list().await, "list");
    assert!(there.is_empty() && left() == 0, "{there:?}, and {} places", left());
    let no_process = || processes_with(&name(1)).is_empty().then_some(());
    node.until("no process of it is left", 5, no_process).await;

    // Its time ends it as well, whoever counts it.
    node.set(vec![sandbox(2, 1, &json!({ "lifetime_s": 3 }))]);
    let end = over(&node, 2, 60).await;
    assert_eq!((&end["state"], &end["sandbox"]["end"]), (&json!("stopped"), &json!("time_over")), "{end}");
    close(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_sandbox_keeps_its_program_when_a_release_is_removed() {
    let mut node = start().await;
    let its_release = release(&node.config);
    ok(std::fs::copy(program(), &its_release), "a release");
    node.restart().await;
    node.set(vec![sandbox(1, 1, &json!({}))]);
    node.running(1, 1, 180).await;
    node.stop().await;
    let talks = Talks::with(&node, 1).await;
    let who = talks.says(&["sh", "-c", "echo $SHARED; pwd; id -u; ls -A /tmp"]).await;
    assert_eq!(who, "of the entry\n/work\n0\n");

    // Nobody has it any more but the sandbox. The kernel has none of it in memory that it does not need.
    ok(std::fs::remove_file(&its_release), "a release");
    ok(std::fs::write("/proc/sys/vm/drop_caches", "1"), "drop_caches");
    assert_eq!(talks.says(&["echo", "still here"]).await, "still here\n");
    talks.leave().await;
    let next = Talks::with(&node, 1).await;
    assert_eq!(next.says(&["cat", "/proc/1/comm"]).await, "inside\n");
    next.leave().await;
    node.restart().await;
    node.running(1, 1, 30).await;
    close(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn what_a_sandbox_writes_ends_at_its_limit_and_is_seen() {
    let mut node = start().await;
    let with = |memory: u64, disk: u64| {
        let resources =
            json!({ "cpu_millis": 1000, "memory_bytes": memory * MIB, "disk_bytes": disk * MIB, "pids": 512 });
        json!({ "resources": resources })
    };
    // One that has the memory for all that it can write, and one that has not.
    let disks = [(1, 128), (2, 512)];
    node.set(vec![sandbox(1, 1, &with(256, 128)), sandbox(2, 1, &with(128, 512))]);
    for (n, _) in disks {
        node.running(n, 1, 180).await;
    }
    node.stop().await;
    for (n, mib) in disks {
        let talks = Talks::with(&node, n).await;
        talks.says(&["dd", "if=/dev/zero", "of=/tmp/first", "bs=1M", "count=40"]).await;
        let (end, said) = talks.run(&["dd", "if=/dev/zero", "of=/work/second", "bs=1M", "count=600"]).await;
        assert!(said.contains("No space left on device"), "{said}");
        assert_eq!((end.how, end.disk_full), (How::ExitCode(1), true), "{said}");
        let sizes = talks.says(&["sh", "-c", "du -k /tmp/first /work/second; df -k /work; ls -A /work"]).await;
        println!("a disk of {mib} MiB:\n{sizes}");
        talks.leave().await;
    }
    node.restart().await;
    for (n, mib) in disks {
        let is_full = |i: &Value| i["sandbox"]["disk_full"] == true;
        let full = node.until("its disk is full", 60, || node.reported("instances", &id("aaaa", n)).filter(is_full));
        let bytes = full.await["sandbox"]["disk_bytes"].as_u64().unwrap_or_default();
        println!("a disk of {mib} MiB holds {} KiB on the server", bytes >> 10);
        assert!(bytes <= (mib + 1) * MIB, "it holds {bytes} bytes");
    }
    close(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_sandbox_that_takes_more_memory_than_it_may_have_ends_and_says_so() {
    let mut node = start().await;
    let small = json!({ "resources": { "cpu_millis": 1000, "memory_bytes": 128 * MIB, "disk_bytes": 128 * MIB,
                                       "pids": 512 } });
    node.set(vec![sandbox(1, 1, &small), sandbox(2, 1, &small)]);
    for n in [1, 2] {
        node.running(n, 1, 180).await;
    }
    node.stop().await;
    // At once, while there is no agent: the kernel holds it back until the next one comes.
    let (first, second) = (Talks::with(&node, 1).await, Talks::with(&node, 2).await);
    drop(first.begins(&["python3", "-c", "kept = b'1' * (600 << 20)"], Mode::Detach).await);
    let current = cgroup(&node, 1).join("memory.current");
    let holds = || ok(std::fs::read_to_string(&current), "what it holds").trim().parse::<u64>().unwrap_or_default();
    node.until("it has taken all that it may have", 60, || (holds() > 128 * MIB).then_some(())).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (holds, most) = (holds(), (128 + 64) * MIB);
    println!("without an agent it holds {} MiB after 5 s more", holds >> 20);
    assert!((128 * MIB..=most).contains(&holds), "{holds}");
    // And little by little, with one.
    drop(second.begins(&["python3", "-c", LEAKS], Mode::Detach).await);
    first.leave().await;
    second.leave().await;
    node.restart().await;
    for n in [1, 2] {
        let end = over(&node, n, 90).await;
        assert_eq!((&end["state"], &end["sandbox"]["end"]), (&json!("stopped"), &json!("out_of_memory")), "{end}");
    }
    let log = common::captured_logs();
    assert!(log.contains("a sandbox is out of memory"), "nobody but the kernel has seen it");
    close(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn what_the_control_plane_has_for_a_sandbox_runs_in_it() {
    let mut node = start().await;
    let ask = |node: &Node, commands: &[Value]| {
        node.cp.set_operations(&node.id, commands.to_vec());
    };
    // The first one is there before its sandbox, and waits for that.
    let more = json!({ "env": { "WORD": "of the command" }, "stdin": BASE64.encode(b"what it reads"),
                       "folder": "below/it" });
    node.set(vec![sandbox(1, 1, &json!({}))]);
    ask(&node, &[command(1, &["sh", "-c", "id -u; pwd; echo \"$SHARED $WORD\"; cat"], &more)]);
    assert_eq!(written(&node, 1).await, "0\n/work/below/it\nof the entry of the command\nwhat it reads");

    // One that goes on without anybody, and others that find it there.
    let serves = ["python3", "-m", "http.server", "8000", "--bind", "127.0.0.1"];
    ask(&node, &[command(2, &serves, &json!({ "detach": true, "timeout_s": null }))]);
    assert_eq!(told(&node, 2).await["result"], json!({ "started": true }));
    let asks = "for i in $(seq 200); do wget -qO- http://127.0.0.1:8000/ && break; sleep 0.1; done";
    ask(&node, &[command(3, &["sh", "-c", asks], &json!({}))]);
    assert!(written(&node, 3).await.contains("Directory listing for /"));

    // Somebody sits in front of a terminal, and somebody takes a lot.
    let stream = |terminal: Value| json!({ "stream": true, "timeout_s": null, "terminal": terminal });
    let script = "stty size; for i in $(seq 600); do [ \"$(stty size)\" = '30 100' ] || break; sleep 0.1; done
        stty size; read -r line; echo \"[$line]\"; exit 6";
    let terminal = stream(json!({ "cols": 100, "rows": 30 }));
    let since = Instant::now();
    let mut one = client(&node, &command(4, &["sh", "-c", script], &terminal)).await;
    one.sees("30 100\r\n").await;
    println!("the first word of a command in a terminal: after {} ms", since.elapsed().as_millis());
    one.says(json!({ "resize": { "cols": 90, "rows": 20 } })).await;
    one.sees("20 90\r\n").await;
    one.types("typed\n").await;
    one.sees("[typed]").await;
    assert_eq!(one.end().await, Some(ended(Some(6))));
    let since = Instant::now();
    let all = ["dd", "if=/dev/zero", "bs=1M", "count=64"];
    let mut one = client(&node, &command(5, &all, &stream(Value::Null))).await;
    assert_eq!((one.end().await, one.stdout.len() as u64), (Some(ended(Some(0))), 64 * MIB));
    println!("64 MiB of a command: in {} ms", since.elapsed().as_millis());

    // The agent goes while one runs, and the next one tells its end.
    let slow = command(6, &["sh", "-c", "sleep 8; echo done"], &json!({}));
    ask(&node, std::slice::from_ref(&slow));
    let runs = || {
        let report = node.cp.node(&node.id)?.last_report?;
        report["operations"].as_array()?.iter().any(|one| one["id"] == slow["id"]).then_some(())
    };
    node.until("the control plane hears that it runs", 30, runs).await;
    let mut again = slow.clone();
    again["params"]["command"] = json!([]);
    again["deadline"] = json!("1970-01-01T00:00:00Z");
    ask(&node, &[again]);
    node.restart().await;
    assert_eq!(written(&node, 6).await, "done\n");

    // What it does with a full disk and without memory is said with its end.
    ask(&node, &[command(7, &["dd", "if=/dev/zero", "of=/work/all", "bs=1M", "count=600"], &json!({}))]);
    let end = told(&node, 7).await;
    assert_eq!((&end["result"]["exit_code"], &end["result"]["disk_full"]), (&json!(1), &json!(true)), "{end}");
    let takes = ["python3", "-c", "kept = b'1' * (900 << 20)"];
    let mut one = client(&node, &command(8, &takes, &stream(Value::Null))).await;
    let end = one.end().await.unwrap_or_default();
    assert_eq!((&end["exit_code"], &end["problem"]), (&Value::Null, &json!("out_of_memory")), "{end}");
    assert_eq!(told(&node, 8).await["message"], "out_of_memory");
    let end = over(&node, 1, 30).await;
    assert_eq!(
        (&end["sandbox"]["end"], &end["sandbox"]["disk_full"]),
        (&json!("out_of_memory"), &json!(true)),
        "{end}"
    );
    close(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn files_go_into_a_sandbox_and_come_out_of_it() {
    let node = start().await;
    node.set(vec![sandbox(1, 1, &json!({}))]);
    node.running(1, 1, 180).await;
    // As large as one may be, and then there is no room for half of it any more.
    let block: Vec<u8> = (0..MIB).map(|n| ((n * 2_654_435_761) >> 16) as u8).collect();
    let all = block.repeat(100);
    let since = Instant::now();
    let mut one = client(&node, &file(1, "put", "in/all.bin")).await;
    one.brings("in/all.bin", &all).await;
    assert_eq!(one.end().await, Some(ended(None)));
    println!("100 MiB into a sandbox: in {} ms", since.elapsed().as_millis());
    let since = Instant::now();
    let mut one = client(&node, &file(2, "get", "in/all.bin")).await;
    assert_eq!(one.end().await, Some(ended(None)));
    println!("100 MiB out of a sandbox: in {} ms", since.elapsed().as_millis());
    assert!(one.files.len() == 1 && one.files[0].bytes == all, "it is another one");
    let mut one = client(&node, &file(3, "put", "in/more.bin")).await;
    one.brings("in/more.bin", &all[..40 << 20]).await;
    let mut full = ended(None);
    (full["problem"], full["disk_full"]) = (json!("disk_full"), json!(true));
    assert_eq!(one.end().await, Some(full));

    // Of that one nothing is left. A command finds its files, and gives those that it has made.
    let main = "import os, shutil
os.makedirs('out/deep')
shutil.copy('in.csv', 'out/deep/copy.csv')
os.mkfifo('out/pipe')
os.symlink('/etc/passwd', 'out/link')
print(os.listdir('in'), oct(os.stat('main.py').st_mode))";
    let stream = |more: Value| {
        let mut all = json!({ "stream": true, "timeout_s": null });
        for (name, value) in more.as_object().into_iter().flatten() {
            all[name] = value.clone();
        }
        all
    };
    let more = stream(json!({ "takes_files": true, "collect": ["out/**", "/dev/*"] }));
    let since = Instant::now();
    let mut one = client(&node, &command(4, &["python3", "main.py"], &more)).await;
    one.brings("main.py", main.as_bytes()).await;
    one.brings("in.csv", b"a,b\n1,2\n").await;
    one.says(json!({ "go": true })).await;
    assert_eq!(one.end().await, Some(ended(Some(0))), "{}", String::from_utf8_lossy(&one.stderr));
    println!("two files in, a command and one file out: in {} ms", since.elapsed().as_millis());
    assert_eq!(String::from_utf8_lossy(&one.stdout), "['all.bin'] 0o100644\n");
    let said: Vec<_> = one.files.iter().map(|file| (&file.said["file"]["path"], file.bytes.as_slice())).collect();
    assert_eq!(said, [(&json!("out/deep/copy.csv"), &b"a,b\n1,2\n"[..])]);

    // More of them than anybody wants.
    let makes = "import os
os.mkdir('many')
for n in range(20000):
    open(f'many/{n:05}', 'w').close()";
    let mut one = client(&node, &command(5, &["python3", "-c", makes], &stream(json!({})))).await;
    assert_eq!(one.end().await, Some(ended(Some(0))));
    let since = Instant::now();
    let mut one = client(&node, &command(6, &["true"], &stream(json!({ "collect": ["**"] })))).await;
    let end = one.end().await.unwrap_or_default();
    println!("100 of 20,000 files out of a sandbox: in {} ms", since.elapsed().as_millis());
    assert_eq!((one.files.len(), &end["files_truncated"], &end["exit_code"]), (100, &json!(true), &json!(0)));
    let mut one = client(&node, &file(7, "get", "many")).await;
    assert_eq!(one.end().await, Some(ended(None)));
    let list: Value = ok(serde_json::from_slice(&one.files[0].bytes), "a list");
    assert_eq!((list["entries"].as_array().map(Vec::len), &list["truncated"]), (Some(1000), &json!(true)));
    let since = Instant::now();
    let mut one = client(&node, &file(8, "delete", "many")).await;
    assert_eq!(one.end().await, Some(ended(None)));
    println!("20,000 files deleted: in {} ms", since.elapsed().as_millis());
    close(node).await;
}

/// A place in the internet, as far as this server can tell.
struct Away {
    _listens: TcpListener,
}

impl Away {
    const NAME: &str = "oxa-away";

    fn new() -> Self {
        // Of a test that broke off.
        Self::remove();
        for line in [
            "netns add oxa-away",
            "link add oxa-away type veth peer name eth0 netns oxa-away",
            "address add 198.51.100.1/24 dev oxa-away",
            "link set oxa-away up",
            "-n oxa-away address add 198.51.100.7/24 dev eth0",
            "-n oxa-away address add 198.51.100.8/24 dev eth0",
            "-n oxa-away link set eth0 up",
            "-n oxa-away link set lo up",
            "-n oxa-away route add default via 198.51.100.1",
        ] {
            assert!(ok(Command::new("ip").args(line.split(' ')).status(), "ip").success(), "ip {line}");
        }
        let there = || {
            let namespace = ok(File::open(format!("/run/netns/{}", Self::NAME)), "the namespace");
            ok(setns(namespace, CloneFlags::CLONE_NEWNET), "setns");
            ok(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 443)), "a listener")
        };
        Self { _listens: std::thread::spawn(there).join().unwrap_or_else(|_| panic!("no listener")) }
    }

    fn remove() {
        for line in ["link delete oxa-away", "netns delete oxa-away"] {
            let _ = Command::new("ip").args(line.split(' ')).stderr(Stdio::null()).status();
        }
    }
}

impl Drop for Away {
    fn drop(&mut self) {
        Self::remove();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn a_sandbox_reaches_the_internet_and_only_its_router_reaches_it() {
    let _away = Away::new();
    let mut node = start().await;
    let this = node.cp.node(&node.id).unwrap_or_else(|| panic!("no node"));
    let network = |internet: bool, from: &[String]| {
        json!({ "network": { "internet": internet, "closed": ["198.51.100.8/32"], "ingress_from": from,
                             "connections": 512, "connections_per_s": 100 } })
    };
    // The router of this server is on it.
    let router = [format!("{}/32", this.overlay_address)];
    let web = json!({ "command": ["python3", "-m", "http.server", "80"], "ports": tcp(80) });
    node.set(vec![
        sandbox(1, 1, &network(true, &router)),
        sandbox(2, 1, &network(false, &[])),
        app(3, 1, PYTHON, &web),
    ]);
    let address = async |n: u8| {
        let runs = node.running(n, 1, 180).await;
        runs["address"].as_str().unwrap_or_else(|| panic!("no address: {runs}")).to_owned()
    };
    let (open, closed, beside) = (address(1).await, address(2).await, address(3).await);
    let here = ok(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)), "a listener");
    let port = ok(here.local_addr(), "a listener").port();
    let gateway = format!("{}.1", this.instance_subnet.trim_end_matches(".0/24"));
    let places = [
        "198.51.100.7:443".to_owned(),
        // The entry closes it, as every server of the fleet.
        "198.51.100.8:443".to_owned(),
        // This one, by the addresses that it has.
        format!("198.51.100.1:{port}"),
        format!("{gateway}:{port}"),
        format!("{beside}:80"),
        "169.254.169.254:80".to_owned(),
    ];
    // All but the last are there: this server reaches them.
    for place in &places[..5] {
        node.until(place, 30, || TcpStream::connect(place).ok()).await;
    }
    node.stop().await;
    let mut words = vec!["python3", "-c", REACHES];
    words.extend(places.iter().map(String::as_str));
    for (n, reaches, names) in [(1, "yes no no no no no ", 2), (2, "no no no no no no ", 0)] {
        let talks = Talks::with(&node, n).await;
        assert_eq!(talks.says(&words).await, reaches, "{places:?} from sandbox {n}");
        let servers = talks.says(&["cat", "/etc/resolv.conf"]).await;
        assert_eq!(servers.matches("nameserver ").count(), names, "{servers}");
        assert_eq!(talks.says(&["hostname"]).await, "sandbox\n");
        drop(talks.begins(&["python3", "-m", "http.server", "8080"], Mode::Detach).await);
        talks.says(&["sh", "-c", "until wget -qO /dev/null http://127.0.0.1:8080/; do sleep 0.1; done"]).await;
        talks.leave().await;
    }
    assert_eq!(visit(&format!("{open}:8080")).await, "HTTP/1.0 200 OK");
    let knock = tokio::net::TcpStream::connect(format!("{closed}:8080"));
    let knock = tokio::time::timeout(Duration::from_secs(3), knock).await;
    assert!(!matches!(knock, Ok(Ok(_))), "everybody on this server can reach it");
    node.restart().await;
    close(node).await;
}
