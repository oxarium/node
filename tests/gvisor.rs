//! gVisor on a real kernel: what the agent asks of a sandbox holds, read from
//! the kernel, and the agent ends a sandbox without asking it.
//!
//! - a started sandbox ends as a whole at an OOM (`memory.oom.group`) and
//!   every process of it has the spec's `oom_score_adj`;
//! - a build, an app, a database and a router go in this order when memory runs
//!   out, also those that ran before the agent;
//! - a sandbox whose sentry does not answer (SIGSTOP) still stops within its
//!   grace time and 2 s;
//! - a sandbox that crawls at its memory limit is seen by the crawl rule
//!   (or killed by the kernel as a whole) and ended at once;
//! - one that the kernel ended is deleted as soon as it is seen gone;
//! - the first one of a server ends as every other;
//! - what ends at once says its own exit code, and a command that is not there
//!   is told at once;
//! - a health command that runsc starts for the agent sees and says the same as
//!   one that containerd starts, and nothing stays of it;
//! - what an app puts into `/tmp` lies on the disk, ends where the agent says,
//!   and is gone at the next start.
//!
//! And what the agent asks of this containerd: all containers are listed,
//! however long their specs are together.
//!
//! Needs root, cgroup v2 and a containerd at `$OXA_TEST_CONTAINERD_SOCKET`
//! whose PATH has runsc and its shim; ignored by default. CI runs it as root
//! (`.github/workflows/ci.yml`, "gVisor on a real kernel"), with the versions
//! the installer pins.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use oxarium_node::app::crawl::Crawl;
use oxarium_node::cgroup::{memory_stall, oom_group, processes};
use oxarium_node::runtime::containerd::{Containerd, ContainerdConfig, Tmp};
use oxarium_node::runtime::{
    BindMount, BuilderProfile, CreateRequest, RuntimeDriver, TaskStatus, WorkloadKey, WorkloadKind, WorkloadNetwork,
};
use oxarium_node::validate::{self, ImageRef, NetworkMode, ServiceIdentity, parse_container_spec};
use serde_json::json;

const IMAGE: &str =
    "docker.io/library/python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e";
const MIB: u64 = 1 << 20;
const SLEEP: &str = "import time\ntime.sleep(3600)\n";
/// Takes memory a mebibyte at a time, 64 KiB at a time after SIGUSR2, until
/// SIGUSR1, then reads its own files for ever. What it holds leaves too little
/// for the code and the files that the sandbox and it read all the time: that
/// is the crawl.
const CRAWL: &str = r#"
import os, signal, sys, time
stop, step = False, 1 << 20
def enough(*_):
    global stop
    stop = True
def slower(*_):
    global step
    step = 64 << 10
signal.signal(signal.SIGUSR1, enough)
signal.signal(signal.SIGUSR2, slower)
held = []
while not stop:
    b = bytearray(step)
    for i in range(0, len(b), 4096):
        b[i] = 1
    held.append(b)
    time.sleep(0.05)
print("holding", sum(map(len, held)) >> 20, "MiB", flush=True)
files = [os.path.join(r, f) for p in sys.path if os.path.isdir(p) for r, _, fs in os.walk(p) for f in fs]
while True:
    for f in files:
        try:
            with open(f, "rb") as h:
                h.read()
        except OSError:
            pass
"#;

fn ok<T, E: std::fmt::Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// A network namespace of the test's own: runsc takes the interfaces of the
/// one it starts in, never the runner's.
struct Netns(String);

impl Netns {
    fn new(name: &str) -> Self {
        let _ = Command::new("ip").args(["netns", "del", name]).status();
        assert!(ok(Command::new("ip").args(["netns", "add", name]).status(), "ip netns add").success());
        Self(name.to_owned())
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/run/netns/{}", self.0))
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", &self.0]).status();
    }
}

struct Sandbox {
    runtime: Containerd,
    id: String,
    request: CreateRequest,
    _netns: Netns,
    dir: tempfile::TempDir,
}

/// Where runc, runsc and their shims are.
fn shims() -> PathBuf {
    std::env::var("OXA_TEST_SHIM_DIR").unwrap_or_else(|_| "/usr/local/bin".into()).into()
}

/// The runtime as an agent has it. It finds runsc and the shims in `programs`.
fn runtime(dir: &Path, programs: Vec<PathBuf>) -> Containerd {
    ok(Containerd::new(config(dir, programs)), "containerd")
}

fn config(dir: &Path, programs: Vec<PathBuf>) -> ContainerdConfig {
    let socket =
        std::env::var("OXA_TEST_CONTAINERD_SOCKET").unwrap_or_else(|_| "/run/containerd/containerd.sock".into());
    ContainerdConfig {
        socket: socket.into(),
        namespace: "oxarium-gvisor-test".into(),
        snapshotter: "overlayfs".into(),
        log_dir: dir.join("logs"),
        run_dir: dir.join("run"),
        shim_search_path: programs,
        cgroup_root: "/sys/fs/cgroup".into(),
        insecure_registries: Vec::new(),
        registry_hosts_dir: None,
        direct_runc: None,
        program: "/nowhere".into(),
        tmp: Some(Tmp { dir: dir.join("tmp"), bytes: 1024 * MIB }),
    }
}

impl Sandbox {
    /// A gVisor app container running `script` under `memory` bytes, started.
    async fn start(name: &str, script: &str, memory: u64) -> Self {
        let sandbox = Self::created(name, &["python3", "-c", script], memory, Vec::new()).await;
        let began = Instant::now();
        ok(sandbox.runtime.start(&sandbox.id).await, "start");
        println!("{name}: start took {} ms", began.elapsed().as_millis());
        sandbox
    }

    /// One that will run `command`.
    async fn created(name: &str, command: &[&str], memory: u64, mounts: Vec<BindMount>) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = ok(tempfile::tempdir(), "tempdir");
        for sub in ["logs", "run", "etc"] {
            ok(std::fs::create_dir_all(dir.path().join(sub)), sub);
        }
        let etc = dir.path().join("etc");
        ok(std::fs::write(etc.join("resolv.conf"), "nameserver 127.0.0.1\n"), "resolv.conf");
        ok(std::fs::write(etc.join("hosts"), "127.0.0.1 localhost\n"), "hosts");
        ok(std::fs::write(etc.join("hostname"), format!("{name}\n")), "hostname");
        let runtime = runtime(dir.path(), vec![shims()]);
        assert!(runtime.sandbox_available(oxarium_node::validate::Sandbox::Gvisor), "no runsc shim");
        let image: ImageRef = ok(IMAGE.parse(), "image reference");
        if !ok(runtime.image_ready(&image).await, "image") {
            ok(runtime.pull(&image, None).await, "pull");
        }
        let spec = ok(
            parse_container_spec(&json!({
                "image": IMAGE,
                "command": command,
                "args": null,
                "env": {},
                "resources": { "cpu_millis": 1000, "memory_bytes": memory },
                "ports": [],
                "sandbox": "gvisor",
                "health": null,
                "restart": "always"
            })),
            "spec",
        );
        let netns = Netns::new(&format!("oxa-gvisor-{name}"));
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let key =
            WorkloadKey::new(format!("0193dddd-0000-7000-{:04x}-{:012x}", 0x8000 | number, std::process::id()), 1);
        let id = key.container_id();
        let request = CreateRequest {
            key,
            spec,
            spec_hash: "test".into(),
            network: WorkloadNetwork::Bridge { address: Ipv4Addr::new(10, 251, 0, 2), netns_path: netns.path() },
            hostname: name.into(),
            etc_dir: etc,
            pids_limit: 256,
            kind: WorkloadKind::App,
            mounts,
            volumes: Vec::new(),
            user: Some((65534, 65534)),
            locked_down: false,
            volume: None,
            builder: None,
            repeatable: false,
        };
        // A container of an earlier run that did not end.
        let _ = runtime.remove(&id, Duration::from_secs(1)).await;
        ok(runtime.create(&request).await, "create");
        Self { runtime, id, request, _netns: netns, dir }
    }

    fn cgroup(&self) -> PathBuf {
        self.runtime.cgroup_dir(&self.id).unwrap_or_else(|| panic!("no cgroup"))
    }

    /// Starts it, and says how it has ended.
    async fn run(&self) -> Option<TaskStatus> {
        ok(self.runtime.start(&self.id).await, "start");
        assert!(ok(self.runtime.wait_stopped(&self.id, Duration::from_secs(30)).await, "wait"), "it has not ended");
        let status = ok(self.runtime.inspect(&self.id).await, "inspect").and_then(|w| w.task).map(|t| t.status);
        ok(self.runtime.delete_task(&self.id).await, "delete");
        status
    }

    async fn running(&self) -> bool {
        ok(self.runtime.inspect(&self.id).await, "inspect").is_some_and(|w| w.is_running())
    }

    /// What it has written to its output, in all its runs.
    fn said(&self) -> String {
        let log = self.dir.path().join(format!("logs/{}.stdout.log", self.id));
        ok(std::fs::read_to_string(log), "its log")
    }

    /// Waits until it has said this and nothing else.
    async fn says(&self, expected: &str) {
        let began = Instant::now();
        while self.said() != expected {
            let waits = began.elapsed() < Duration::from_secs(60) && self.running().await;
            assert!(waits || self.said() == expected, "it has said {:?} instead of {expected:?}", self.said());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The files that the sandbox keeps on the disk for its `/tmp`.
    fn tmp_files(&self) -> std::io::Result<usize> {
        Ok(std::fs::read_dir(self.dir.path().join("tmp").join(&self.id))?.count())
    }

    async fn remove(self) {
        ok(self.runtime.remove(&self.id, Duration::from_secs(1)).await, "remove");
    }
}

fn score(pid: u32) -> Option<i32> {
    std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).ok()?.trim().parse().ok()
}

fn cmdline(pid: u32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
        .unwrap_or_default()
}

/// The command lines of all processes of the server.
fn cmdlines() -> String {
    let pids = ok(std::fs::read_dir("/proc"), "/proc").flatten();
    let pids = pids.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    pids.map(cmdline).collect::<Vec<_>>().join("\n")
}

/// Where each runsc is that waits for a health command.
const WAITING: &str = "/sys/fs/cgroup/oxarium/health";
/// More than any health command here needs.
const LIMIT: Duration = Duration::from_secs(20);

async fn check(runtime: &Containerd, id: &str, command: &[&str], limit: Duration) -> Result<(), String> {
    let command: Vec<String> = command.iter().map(|&word| word.into()).collect();
    runtime.health_check(id, &command, limit).await.map_err(|e| e.to_string())
}

fn field(dir: &Path, file: &str, name: &str) -> u64 {
    std::fs::read_to_string(dir.join(file))
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(' ')).and_then(|v| v.trim().parse().ok()))
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_sandbox_holds_to_its_spec_at_an_oom() {
    let sandbox = Sandbox::start("rules", SLEEP, 128 * MIB).await;
    // The rounds over the processes end within about two seconds.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let dir = sandbox.cgroup();
    assert_eq!(oom_group(&dir), Some(true), "memory.oom.group of {}", dir.display());
    let pids = processes(&dir);
    assert!(pids.len() >= 2, "a sandbox and its gofer at least: {pids:?}");
    for pid in &pids {
        assert_eq!(score(*pid), Some(500), "oom_score_adj of {pid} ({})", cmdline(*pid));
    }
    println!("rules: {} processes, all at oom_score_adj 500, memory.oom.group 1", pids.len());
    let began = Instant::now();
    ok(sandbox.runtime.stop(&sandbox.id, Duration::from_secs(5)).await, "stop");
    println!("rules: a plain stop took {} ms", began.elapsed().as_millis());
    sandbox.remove().await;
}

/// It needs runc beside the shims.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd, runc and runsc: CI runs it as root"]
async fn each_kind_of_container_has_its_place_when_memory_runs_out() {
    let app = Sandbox::start("places", SLEEP, 128 * MIB).await;
    let mut all = vec![(500, app.id.clone())];
    for n in 0..4u8 {
        let mut request = app.request.clone();
        request.key = WorkloadKey::new(format!("0193dddd-0000-7000-8002-{n:012x}"), 1);
        request.spec.sandbox = validate::Sandbox::Runc;
        let score = match n {
            0 => {
                (request.builder, request.repeatable) = (Some(BuilderProfile { cpu_weight: 10 }), true);
                700
            }
            // A database, and a copy of one to look at its backup.
            1 | 2 => {
                (request.kind, request.locked_down) = (WorkloadKind::Postgres, true);
                request.repeatable = n == 2;
                if request.repeatable { 700 } else { 200 }
            }
            _ => {
                request.kind = WorkloadKind::Container;
                request.spec.identity = Some(ServiceIdentity::HttpRouter);
                (request.spec.network, request.network) = (NetworkMode::Host, WorkloadNetwork::Host);
                request.mounts.push(BindMount {
                    source: app.dir.path().join("etc"),
                    destination: "/run/oxarium/identity".into(),
                    read_only: true,
                });
                0
            }
        };
        let id = request.key.container_id();
        // One of an earlier run that did not end.
        let _ = app.runtime.remove(&id, Duration::from_secs(1)).await;
        ok(app.runtime.create(&request).await, "create");
        ok(app.runtime.start(&id).await, "start");
        all.push((score, id));
    }
    // The rounds over the processes end within about two seconds.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let scores = |id: &str| -> Vec<Option<i32>> {
        let pids = processes(&app.runtime.cgroup_dir(id).unwrap_or_else(|| panic!("no cgroup")));
        pids.into_iter().map(score).collect()
    };
    let holds = || {
        for (expected, id) in &all {
            let found = scores(id);
            println!("places: {id} is to have {expected}: {found:?}");
            assert!(!found.is_empty() && found.iter().all(|score| *score == Some(*expected)), "{id}: {found:?}");
        }
    };
    holds();
    // As if an older agent had started them, by other rules: runc sets a score with a right that the agent does not
    // have, and without it nobody can put the process further back again.
    let pids = all.iter().filter_map(|(_, id)| app.runtime.cgroup_dir(id)).flat_map(|dir| processes(&dir));
    let mut older = Command::new("systemd-run");
    older.args([
        "--quiet",
        "--wait",
        "--collect",
        "--",
        "/bin/sh",
        "-c",
        "for pid; do echo 900 > /proc/$pid/oom_score_adj; done",
    ]);
    older.arg("sh").args(pids.map(|pid| pid.to_string()));
    assert!(ok(older.status(), "systemd-run").success());
    assert!(all.iter().flat_map(|(_, id)| scores(id)).all(|score| score == Some(900)));
    let next = runtime(app.dir.path(), vec![shims()]);
    let began = Instant::now();
    let listed = ok(next.list().await, "list");
    println!("places: the next agent's first list took {} ms", began.elapsed().as_millis());
    assert!(all.iter().all(|(_, id)| listed.iter().any(|one| one.container_id == *id)));
    holds();
    for (_, id) in &all[1..] {
        ok(app.runtime.remove(id, Duration::from_secs(1)).await, "remove");
    }
    app.remove().await;
}

/// containerd sends no answer of more than 16 MiB.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn every_container_is_listed_however_long_the_specs_are() {
    let sandbox = Sandbox::start("list", SLEEP, 128 * MIB).await;
    let mut request = sandbox.request.clone();
    request.spec.env.insert("LONG".into(), "x".repeat(1 << 20));
    let mut ids = vec![sandbox.id.clone()];
    for i in 0..17 {
        request.key = WorkloadKey::new(format!("0193dddd-0000-7000-8001-{i:012x}"), 1);
        let id = request.key.container_id();
        // One of an earlier run that did not end.
        let _ = sandbox.runtime.remove(&id, Duration::from_secs(1)).await;
        ok(sandbox.runtime.create(&request).await, "create");
        ids.push(id);
    }
    let began = Instant::now();
    let listed = sandbox.runtime.list().await;
    println!("list: {} containers took {} ms", ids.len(), began.elapsed().as_millis());
    for id in &ids[1..] {
        ok(sandbox.runtime.remove(id, Duration::from_secs(1)).await, "remove");
    }
    let listed = ok(listed, "list");
    let running: Vec<&str> = listed.iter().filter(|w| w.is_running()).map(|w| w.container_id.as_str()).collect();
    assert_eq!(running, [sandbox.id.as_str()]);
    let mut found: Vec<String> = listed.into_iter().map(|w| w.container_id).collect();
    found.sort();
    ids.sort();
    assert_eq!(found, ids);
    sandbox.remove().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn fifty_jobs_with_nothing_to_do_all_end_with_0() {
    let mut jobs = Vec::new();
    for n in 0..5 {
        jobs.push(Sandbox::created(&format!("job-{n}"), &["true"], 128 * MIB, Vec::new()).await);
    }
    let began = Instant::now();
    let ends = futures_util::future::join_all(jobs.iter().map(|job| async move {
        let mut ends = Vec::new();
        for _ in 0..10 {
            ends.push(job.run().await);
        }
        ends
    }));
    let ends: Vec<_> = ends.await.into_iter().flatten().collect();
    println!("jobs: 50 in {} ms", began.elapsed().as_millis());
    for job in jobs {
        job.remove().await;
    }
    let other: Vec<_> = ends.iter().filter(|end| **end != Some(TaskStatus::Stopped { exit_code: 0 })).collect();
    assert!(other.is_empty(), "{} of {}: {other:?}", other.len(), ends.len());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_job_that_has_failed_never_looks_as_if_it_had_succeeded() {
    let mut jobs = Vec::new();
    for n in 0..5 {
        let fails = ["sh", "-c", "sleep 0.2; exit 3"];
        jobs.push(Sandbox::created(&format!("fails-{n}"), &fails, 128 * MIB, Vec::new()).await);
    }
    let ends = futures_util::future::join_all(jobs.iter().map(|job| async move {
        let mut ends = Vec::new();
        for _ in 0..10 {
            ok(job.runtime.start(&job.id).await, "start");
            // Somebody looks all the time, also at the moment in which it ends.
            ends.push(loop {
                let looked = ok(job.runtime.inspect(&job.id).await, "inspect").and_then(|w| w.task);
                match looked.map(|task| task.status) {
                    Some(TaskStatus::Running | TaskStatus::Unknown) => {}
                    other => break other,
                }
            });
            ok(job.runtime.delete_task(&job.id).await, "delete");
        }
        ends
    }));
    let ends: Vec<_> = ok(tokio::time::timeout(Duration::from_secs(120), ends).await, "their ends").concat();
    for job in jobs {
        job.remove().await;
    }
    let other: Vec<_> = ends.iter().filter(|end| **end != Some(TaskStatus::Stopped { exit_code: 3 })).collect();
    assert!(other.is_empty(), "{} of {}: {other:?}", other.len(), ends.len());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn the_first_one_of_a_server_ends_as_every_other() {
    // As after a start of the server.
    let all = Path::new("/sys/fs/cgroup/oxarium");
    let _ = std::fs::remove_dir(WAITING);
    let _ = std::fs::remove_dir(all);
    assert!(!all.exists(), "a container of another test is there");
    let first = Sandbox::start("first", SLEEP, 128 * MIB).await;
    let second = Sandbox::start("second", SLEEP, 128 * MIB).await;
    let began = Instant::now();
    first.remove().await;
    let took = began.elapsed();
    println!("first: its end took {} ms", took.as_millis());
    let runs = second.running().await;
    second.remove().await;
    assert!(runs && took < Duration::from_secs(4), "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn what_ends_at_once_says_its_own_exit_code() {
    let told = ok(tempfile::tempdir(), "tempdir");
    ok(std::fs::set_permissions(told.path(), std::fs::Permissions::from_mode(0o755)), "mode");
    let mount = BindMount { source: told.path().into(), destination: "/told".into(), read_only: true };
    let command = ["sh", "-c", "read -r code < /told/code || exit 99; exit $code"];
    let sandbox = Sandbox::created("code", &command, 128 * MIB, vec![mount]).await;
    // Never that of the start before.
    for exit_code in [3, 0, 128, 255, 0, 1] {
        let code = told.path().join("code");
        ok(std::fs::write(&code, format!("{exit_code}\n")), "code");
        // The agent's umask is not for the app.
        ok(std::fs::set_permissions(&code, std::fs::Permissions::from_mode(0o644)), "mode");
        assert_eq!(sandbox.run().await, Some(TaskStatus::Stopped { exit_code }));
    }
    sandbox.remove().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_command_that_is_not_there_is_told_at_once() {
    let sandbox = Sandbox::created("missing", &["/no/such/program"], 128 * MIB, Vec::new()).await;
    let began = Instant::now();
    let why = sandbox.runtime.start(&sandbox.id).await.map_or_else(|e| e.to_string(), |_| "it has started".into());
    let took = began.elapsed();
    println!("missing: told after {} ms: {why}", took.as_millis());
    let left = ok(sandbox.runtime.inspect(&sandbox.id).await, "inspect").and_then(|w| w.task);
    sandbox.remove().await;
    assert!(why.contains("no such file or directory"), "{why}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(left.is_none(), "{left:?}");
}

const DOES: &str = r##"
import os, time
mib, at, how = int(os.environ["MIB"]), os.environ["AT"], os.environ["HOW"]
part = os.urandom(1 << 20)
began = time.time()
if how == "leak":
    kept = []
    while True:
        kept.append(bytearray(part))
if how == "reads":
    for n in range(3):
        with open(at + "/large", "rb", buffering=0) as f:
            while f.read(1 << 20):
                pass
else:
    with open(at + "/large", "wb", buffering=0) as f:
        for n in range(mib):
            f.write(part)
with open("/said/said", "w") as f:
    f.write(f"{mib * (3 if how == 'reads' else 1) / (time.time() - began):.0f}")
"##;

/// What it does and where, its limit, how much it writes (MiB), what lies between `memory.high` and `memory.max` (a
/// part of the limit; below zero: above the limit), and whether somebody reads the statistics of its memory meanwhile.
const CASES: [(&str, u64, u64, i64, bool); 20] = [
    ("tmp", 192, 500, 0, false),
    ("volume", 192, 500, 0, false),
    ("tmp", 192, 500, -16, false),
    ("runc-volume", 192, 500, 0, false),
    ("tmp", 192, 500, 0, true),
    ("root", 192, 500, 0, false),
    ("volume", 192, 500, -16, false),
    ("leak", 192, 500, 0, false),
    ("tmp", 192, 500, -32, false),
    ("runc-root", 192, 500, 0, false),
    ("tmp", 192, 500, 16, false),
    ("root", 192, 500, -16, false),
    ("reads", 192, 500, 0, false),
    ("runc-volume", 192, 500, -16, false),
    ("tmp", 64, 300, 0, false),
    ("tmp", 64, 300, -16, false),
    ("tmp", 768, 1500, 0, false),
    ("leak", 192, 500, -16, false),
    ("reads", 192, 500, -16, false),
    ("tmp", 768, 1500, -16, false),
];

fn values(cgroup: &Path, file: &str) -> BTreeMap<String, u64> {
    let text = std::fs::read_to_string(cgroup.join(file)).unwrap_or_default();
    let line = |line: &str| {
        let (name, value) = line.split_once(' ').unwrap_or((file, line));
        (name.to_owned(), value.trim().parse().unwrap_or_default())
    };
    text.lines().map(line).collect()
}

/// What the kernel does when somebody writes faster than the disk takes it.
fn trace(on: bool) -> String {
    let at = Path::new("/sys/kernel/tracing");
    let said = if on { String::new() } else { std::fs::read_to_string(at.join("trace")).unwrap_or_default() };
    if on {
        let _ = std::fs::write(at.join("trace"), "");
    }
    for event in ["balance_dirty_pages", "global_dirty_state", "writeback_written"] {
        let file = at.join("events/writeback").join(event).join("enable");
        if let Err(e) = std::fs::write(&file, if on { "1" } else { "0" }) {
            println!("trace: {}: {e}", file.display());
        }
    }
    said
}

fn show_trace(said: &str) {
    for event in ["balance_dirty_pages:", "global_dirty_state:", "writeback_written:"] {
        let lines: Vec<&str> = said.lines().filter(|line| line.contains(event)).collect();
        println!("trace: {} of {event}", lines.len());
        let step = (lines.len() / 40).max(1);
        for line in lines.iter().step_by(step) {
            println!("trace: {line}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_when_the_kernel_ends_an_app_that_writes() {
    let mut plain = Sandbox::created("fills", &["python3", "-c", DOES], 192 * MIB, Vec::new()).await;
    ok(plain.runtime.remove(&plain.id, Duration::from_secs(1)).await, "remove");
    let dir = plain.dir.path().to_path_buf();
    let mut own = config(&dir, vec![shims()]);
    own.tmp = Some(Tmp { dir: dir.join("tmp"), bytes: 4096 * MIB });
    plain.runtime = ok(Containerd::new(own), "containerd");
    plain.request.user = Some((0, 0));
    for name in ["said", "volume", "reads", "kept"] {
        ok(std::fs::create_dir(dir.join(name)), "a folder");
        let mount = BindMount { source: dir.join(name), destination: format!("/{name}").into(), read_only: false };
        plain.request.mounts.push(mount);
    }
    let read = dir.join("reads/large");
    let made = Command::new("sh").args(["-c", "head -c 500M /dev/urandom > $0 && sync $0"]).arg(&read).status();
    assert!(ok(made, "a file to read").success());
    println!(
        "does: what | limit | MiB | part | read | ended | MiB/s | s | peak | high, max, oom, oom_kill | waited ms | dirty"
    );
    let first: usize = std::env::var("FIRST").ok().and_then(|n| n.parse().ok()).unwrap_or(0);
    for n in 0..CASES.len() * 5 {
        let (what, limit, mib, part, reader) = CASES[(first + n) % CASES.len()];
        let _ = std::fs::remove_file(dir.join("said/said"));
        let mut request = plain.request.clone();
        let place = what.strip_prefix("runc-").unwrap_or(what);
        if what != place {
            request.spec.sandbox = validate::Sandbox::Runc;
        }
        let at = match place {
            "volume" => "/volume",
            "reads" => "/reads",
            "root" => "/var/tmp",
            _ => "/tmp",
        };
        for (name, value) in [("AT", at.to_owned()), ("HOW", place.to_owned()), ("MIB", mib.to_string())] {
            request.spec.env.insert(name.into(), value);
        }
        request.spec.resources.memory_bytes = limit * MIB;
        if place == "reads" {
            let _ =
                Command::new("dd").arg(format!("if={}", read.display())).args(["iflag=nocache", "count=0"]).output();
        }
        ok(plain.runtime.create(&request).await, "create");
        if n < 2 {
            trace(true);
        }
        let began = Instant::now();
        ok(plain.runtime.start(&plain.id).await, "start");
        let cgroup = plain.cgroup();
        let bytes = limit * MIB;
        let (high, max) = match part {
            0 => (None, bytes),
            above if above < 0 => (Some(bytes), bytes + bytes / above.unsigned_abs()),
            below => (Some(bytes - bytes / below.unsigned_abs()), bytes),
        };
        if let Some(high) = high {
            for (file, value) in [("memory.max", max), ("memory.high", high)] {
                ok(std::fs::write(cgroup.join(file), value.to_string()), file);
            }
        }
        let (mut events, mut peak, mut dirty, mut waited) = (BTreeMap::new(), 0, 0, 0);
        let mut linked = false;
        while plain.running().await && began.elapsed() < Duration::from_secs(120) {
            if place == "tmp" && !linked && mib <= 500 {
                // It keeps its place on the disk, so that the next one gets another.
                let file = dir.join(format!("tmp/{0}/.gvisor.filestore.{0}", plain.id));
                linked = std::fs::hard_link(file, dir.join(format!("kept/{n}"))).is_ok();
            }
            if reader {
                dirty = dirty.max(*values(&cgroup, "memory.stat").get("file_dirty").unwrap_or(&0));
            }
            let now = values(&cgroup, "memory.events");
            if !now.is_empty() {
                events = now;
            }
            peak = peak.max(*values(&cgroup, "memory.peak").get("memory.peak").unwrap_or(&0));
            waited = waited.max(memory_stall(&cgroup).and_then(|m| m.full_stall_us).unwrap_or(0));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let seconds = began.elapsed().as_secs_f32();
        if n < 2 {
            let said = trace(false);
            show_trace(&said);
        }
        let task = ok(plain.runtime.inspect(&plain.id).await, "inspect").and_then(|w| w.task);
        let ended = match task.map(|task| task.status) {
            Some(TaskStatus::Stopped { exit_code: 0 }) => "well".to_owned(),
            Some(TaskStatus::Stopped { exit_code }) => format!("KILLED {exit_code}"),
            other => format!("{other:?}"),
        };
        let said = std::fs::read_to_string(dir.join("said/said")).unwrap_or_else(|_| "-".into());
        let events = ["high", "max", "oom", "oom_kill"].map(|name| *events.get(name).unwrap_or(&0));
        println!(
            "does: {what} | {limit} | {mib} | {part} | {reader} | {ended} | {said} | {seconds:.1} | {} | {events:?} | {} | {}",
            peak / MIB,
            waited / 1000,
            dirty / MIB
        );
        ok(plain.runtime.remove(&plain.id, Duration::from_secs(1)).await, "remove");
        if place == "volume" {
            let _ = std::fs::rename(dir.join("volume/large"), dir.join(format!("kept/{n}")));
        }
    }
}

const FILES: &str = r##"
import os, time
out = []
def took(name, began):
    out.append(f"{name} {(time.perf_counter() - began) * 1000:.0f}")
for size, many in ((1 << 12, 10000), (1 << 26, 1)):
    kind = "small" if many > 1 else "large"
    part = os.urandom(min(size, 1 << 20))
    os.mkdir("/tmp/" + kind)
    began = time.perf_counter()
    for n in range(many):
        with open(f"/tmp/{kind}/{n}", "wb", buffering=0) as f:
            for _ in range(size // len(part)):
                f.write(part)
    took(kind + "-write", began)
    began = time.perf_counter()
    for n in range(many):
        with open(f"/tmp/{kind}/{n}", "rb", buffering=0) as f:
            while f.read(1 << 20):
                pass
    took(kind + "-read", began)
    began = time.perf_counter()
    for n in range(many):
        os.remove(f"/tmp/{kind}/{n}")
    took(kind + "-remove", began)
print(" ".join(out))
"##;

const PAGE: &str = "<?php
session_start();
$_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
$_SESSION['cart'] = str_repeat('x', 2000);
echo $_SESSION['visits'];
";

/// Two hundred visitors, one after the other, each with a session of its own.
const VISITS: &str = r##"<?php
function visit($n) {
    $s = fsockopen('127.0.0.1', 8080);
    fwrite($s, "GET / HTTP/1.0\r\nHost: app\r\nCookie: PHPSESSID=visitor" . ($n % 200) . "\r\n\r\n");
    $said = stream_get_contents($s);
    fclose($s);
    return (int) substr($said, strpos($said, "\r\n\r\n") + 4);
}
for ($i = 0; $i < 100 && !($s = @fsockopen('127.0.0.1', 8080)); $i++) usleep(50000);
fclose($s);
for ($n = 0; $n < 600; $n++) visit($n);
$took = [];
for ($n = 0; $n < 4000; $n++) {
    $began = hrtime(true);
    $count = visit($n);
    $took[] = (hrtime(true) - $began) / 1000;
}
sort($took);
printf("visits-total %d visits-p50-us %d visits-p95-us %d\n", array_sum($took) / 1000, $took[2000], $took[3800]);
if ($count != 23) printf("wrong count %d\n", $count);
"##;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_how_fast_tmp_is() {
    const PHP: &str = "docker.io/library/php:8.4-cli-alpine";
    let mut plain = Sandbox::created("speed", &["python3", "-c", FILES], 512 * MIB, Vec::new()).await;
    ok(plain.runtime.remove(&plain.id, Duration::from_secs(1)).await, "remove");
    let dir = plain.dir.path().to_path_buf();
    let app = dir.join("app");
    ok(std::fs::create_dir(&app), "a folder");
    for (name, content) in [("index.php", PAGE), ("visits.php", VISITS)] {
        ok(std::fs::write(app.join(name), content), name);
    }
    let shared = Command::new("chmod").args(["-R", "a+rX"]).arg(&app).status();
    assert!(ok(shared, "chmod").success());
    plain.request.mounts.push(BindMount { source: app, destination: "/app".into(), read_only: true });
    let mut php = plain.request.clone();
    php.spec.image = ok(PHP.parse(), "image reference");
    ok(plain.runtime.pull(&php.spec.image, None).await, "pull");
    let serves = "php -S 127.0.0.1:8080 -t /app >/dev/null 2>&1 & php /app/visits.php";
    php.spec.command = Some(["sh", "-c", serves].map(str::to_owned).to_vec());
    let mut memory = config(&dir, vec![shims()]);
    memory.tmp = None;
    let mut disk = memory.clone();
    disk.tmp = Some(Tmp { dir: dir.join("tmp"), bytes: 4096 * MIB });
    let runtimes = [("memory", memory), ("disk", disk)].map(|(name, c)| (name, ok(Containerd::new(c), "containerd")));
    let log = dir.join(format!("logs/{}.stdout.log", plain.id));
    for round in 0..12 {
        for turn in 0..2 {
            let (name, runtime) = &runtimes[(round + turn) % 2];
            for request in [&plain.request, &php] {
                let _ = std::fs::remove_file(&log);
                ok(runtime.create(request).await, "create");
                ok(runtime.start(&plain.id).await, "start");
                let over = ok(runtime.wait_stopped(&plain.id, Duration::from_secs(300)).await, "wait");
                assert!(over, "it has not ended");
                println!("speed: {round} {name} {}", std::fs::read_to_string(&log).unwrap_or_default().trim());
                ok(runtime.remove(&plain.id, Duration::from_secs(1)).await, "remove");
            }
        }
    }
}

const PLACES: &str = r##"
import os
mounts = {line.split()[1]: line.split()[:4] for line in open("/proc/mounts")}
print("mounts:", {at: mounts.get(at) for at in ("/", "/tmp", "/dev/shm", "/run", "/var/run", "/var/tmp")})
for at in ("/run", "/var/run", "/var/tmp", "/tmp", "/dev/shm"):
    room = os.statvfs(at)
    size, link = room.f_blocks * room.f_frsize >> 20, os.path.realpath(at)
    try:
        with open(at + "/large", "wb", buffering=0) as f:
            for n in range(400):
                f.write(b"x" * (1 << 20))
        said = "400 MiB"
    except OSError as e:
        said = f"{n} MiB and then {e}"
    print(at, "is", link, "of", size, "MiB and took", said, flush=True)
    os.remove(at + "/large")
"##;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn look_at_the_places_that_other_systems_keep_in_memory() {
    let mut plain = Sandbox::created("places", &["python3", "-c", PLACES], 192 * MIB, Vec::new()).await;
    plain.request.user = Some((0, 0));
    let mut said = String::new();
    for sandbox in [validate::Sandbox::Gvisor, validate::Sandbox::Runc] {
        ok(plain.runtime.remove(&plain.id, Duration::from_secs(1)).await, "remove");
        plain.request.spec.sandbox = sandbox;
        ok(plain.runtime.create(&plain.request).await, "create");
        let _ = writeln!(said, "{sandbox:?}: {:?}\n{}", plain.run().await, plain.said());
    }
    println!("places: {said}");
    plain.remove().await;
}

/// What a command sees: its user and directory, its variables, limits and rights, and an input that is at its end.
const SEES: &str = "{ id; pwd; env | sort; ulimit -a; grep -E '^(Groups|Cap|NoNewPrivs|Seccomp)' /proc/self/status; \
                    cat; echo over; } > /told/$0";

/// What is in `/tmp` at the start, then a file there that is larger than what the app may use.
const LARGE: &str = r#"
import os, time
at, room = os.stat("/tmp"), os.statvfs("/tmp")
size = room.f_blocks * room.f_frsize >> 20
print(f"{at.st_mode & 0o7777:o} of {at.st_uid}:{at.st_gid} with {size} MiB for {os.getuid()}:", os.listdir("/tmp"), flush=True)
part = os.urandom(1 << 20)
with open("/tmp/large", "wb") as file:
    for _ in range(500):
        file.write(part)
with open("/tmp/large", "rb") as file:
    while read := file.read(1 << 20):
        assert read == part
print(os.path.getsize("/tmp/large") >> 20, "MiB", flush=True)
time.sleep(3600)
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn what_an_app_puts_into_tmp_is_no_memory_of_it() {
    let sandbox = Sandbox::created("tmp", &["python3", "-c", LARGE], 192 * MIB, Vec::new()).await;
    let mut expected = String::new();
    for round in 1..=3 {
        ok(sandbox.runtime.start(&sandbox.id).await, "start");
        let began = Instant::now();
        expected.push_str("1777 of 0:0 with 1024 MiB for 65534: []\n500 MiB\n");
        sandbox.says(&expected).await;
        println!("tmp: 500 MiB written and read in {} ms", began.elapsed().as_millis());
        assert_eq!(ok(sandbox.tmp_files(), "its folder"), 1);
        if round == 2 {
            // It has no time to put anything away.
            ok(std::fs::write(sandbox.cgroup().join("cgroup.kill"), "1"), "cgroup.kill");
            while sandbox.running().await {}
            ok(sandbox.runtime.delete_task(&sandbox.id).await, "delete");
        } else {
            ok(sandbox.runtime.stop(&sandbox.id, Duration::from_secs(5)).await, "stop");
        }
        assert_eq!(ok(sandbox.tmp_files(), "its folder"), 0, "round {round}");
    }
    ok(sandbox.runtime.remove(&sandbox.id, Duration::from_secs(1)).await, "remove");
    assert!(sandbox.tmp_files().is_err(), "the folder went with it");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn tmp_is_full_where_the_agent_says_so() {
    let script = "dd if=/dev/zero of=/tmp/large bs=1M count=65 2>&1 | grep -o 'No space.*'; stat -c %s /tmp/large";
    let sandbox = Sandbox::created("full", &["true"], 128 * MIB, Vec::new()).await;
    let mut little = config(sandbox.dir.path(), vec![shims()]);
    little.tmp = Some(Tmp { dir: sandbox.dir.path().join("tmp"), bytes: 64 * MIB });
    let mut request = sandbox.request.clone();
    request.spec.command = Some(["sh", "-c", script].map(str::to_owned).to_vec());
    ok(sandbox.runtime.remove(&sandbox.id, Duration::from_secs(1)).await, "remove");
    ok(ok(Containerd::new(little), "containerd").create(&request).await, "create");
    assert_eq!(sandbox.run().await, Some(TaskStatus::Stopped { exit_code: 0 }));
    assert_eq!(sandbox.said(), format!("No space left on device\n{}\n", 64 * MIB));
    sandbox.remove().await;
}

/// The agent before this one left `/tmp` to gVisor.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn an_app_of_an_older_agent_has_its_tmp_on_the_disk_from_its_next_start_on() {
    let script = "df -m /tmp | tail -1 | awk '{ print ($2 == 1024) ? \"disk\" : \"memory\" }'; sleep 3600";
    let sandbox = Sandbox::created("older", &["sh", "-c", script], 128 * MIB, Vec::new()).await;
    ok(sandbox.runtime.remove(&sandbox.id, Duration::from_secs(1)).await, "remove");
    let mut older = config(sandbox.dir.path(), vec![shims()]);
    older.tmp = None;
    let older = ok(Containerd::new(older), "containerd");
    ok(older.create(&sandbox.request).await, "create");
    let pid = ok(older.start(&sandbox.id).await, "start");
    sandbox.says("memory\n").await;

    let next = runtime(sandbox.dir.path(), vec![shims()]);
    let began = Instant::now();
    let listed = ok(next.list().await, "list");
    println!("older: the next agent's first list took {} ms", began.elapsed().as_millis());
    let task = listed.into_iter().find(|w| w.container_id == sandbox.id).and_then(|w| w.task);
    assert_eq!(task.map(|task| task.pid), Some(pid), "it goes on");
    ok(next.stop(&sandbox.id, Duration::from_secs(1)).await, "stop");
    ok(next.start(&sandbox.id).await, "start");
    sandbox.says("memory\ndisk\n").await;
    // It stays so, also with an agent that knows nothing of it: that one may come back.
    ok(next.stop(&sandbox.id, Duration::from_secs(1)).await, "stop");
    ok(older.start(&sandbox.id).await, "start");
    sandbox.says("memory\ndisk\ndisk\n").await;
    sandbox.remove().await;
}

/// Needs Docker, to make the image.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd, runsc and Docker: CI runs it as root"]
async fn an_image_with_files_in_tmp_keeps_them() {
    let sandbox = Sandbox::created("image", &["true"], 128 * MIB, Vec::new()).await;
    ok(sandbox.runtime.remove(&sandbox.id, Duration::from_secs(1)).await, "remove");
    let recipe = sandbox.dir.path().join("Dockerfile");
    ok(std::fs::write(&recipe, format!("FROM {IMAGE}\nRUN echo of the image > /tmp/file\n")), "Dockerfile");
    let archive = sandbox.dir.path().join("image.tar");
    let made =
        "docker build -q -t oxa-tmp-test:1 - < $0 && docker save -o $1 oxa-tmp-test:1 && docker rmi -f oxa-tmp-test:1";
    let made = Command::new("sh").args(["-c", made]).arg(&recipe).arg(&archive).status();
    assert!(ok(made, "docker").success());
    let ctr = |args: &[&str]| {
        let mut ctr = Command::new(shims().join("ctr"));
        ctr.args(["--address", &config(Path::new("/"), Vec::new()).socket.to_string_lossy()]);
        assert!(ok(ctr.args(["--namespace", "oxarium-gvisor-test"]).args(args).status(), "ctr").success());
    };
    ctr(&["images", "import", &archive.to_string_lossy()]);
    let mut request = sandbox.request.clone();
    request.key = WorkloadKey::new("0193dddd-0000-7000-8003-000000000001", 1);
    request.spec.image = ok("docker.io/library/oxa-tmp-test:1".parse(), "image reference");
    let script = "cat /tmp/file; dd if=/dev/zero of=/tmp/large bs=1M count=300 2>/dev/null; stat -c %s /tmp/large";
    request.spec.command = Some(["sh", "-c", script].map(str::to_owned).to_vec());
    let own = Sandbox { id: request.key.container_id(), request, ..sandbox };
    let _ = own.runtime.remove(&own.id, Duration::from_secs(1)).await;
    ok(own.runtime.create(&own.request).await, "create");
    let ended = own.run().await;
    let said = own.said();
    ok(own.runtime.remove(&own.id, Duration::from_secs(1)).await, "remove");
    ctr(&["images", "rm", own.request.spec.image.as_str()]);
    assert_eq!((ended, said), (Some(TaskStatus::Stopped { exit_code: 0 }), format!("of the image\n{}\n", 300 * MIB)));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_health_command_is_the_same_with_and_without_containerd() {
    let told = ok(tempfile::tempdir(), "tempdir");
    ok(std::fs::set_permissions(told.path(), std::fs::Permissions::from_mode(0o777)), "mode");
    let mount = BindMount { source: told.path().into(), destination: "/told".into(), read_only: false };
    let sandbox = Sandbox::created("health", &["python3", "-c", SLEEP], 128 * MIB, vec![mount]).await;
    ok(sandbox.runtime.start(&sandbox.id).await, "start");
    let (id, by_runsc) = (sandbox.id.as_str(), &sandbox.runtime);
    let by_containerd = &runtime(sandbox.dir.path(), Vec::new());
    let ways = [("containerd", by_containerd), ("runsc", by_runsc)];

    let mut seen = Vec::new();
    for (way, runtime) in ways {
        assert_eq!(check(runtime, id, &["sh", "-c", SEES, way], LIMIT).await, Ok(()));
        seen.push(ok(std::fs::read_to_string(told.path().join(way)), way));
    }
    println!("health: a command sees\n{}", seen[0]);
    assert!(seen[0].starts_with("uid=65534") && seen[0].ends_with("\nover\n"));
    assert_eq!(seen[0], seen[1]);
    assert!(by_runsc.checks_alone(id) && !by_containerd.checks_alone(id));

    let commands: [&[&str]; 8] = [
        &["true"],
        &["sh", "-c", "exit 3"],
        &["sh", "-c", "kill -9 $$"],
        &["sh", "-c", "echo up; echo up >&2"],
        &["yes"],
        &["sleep", "100"],
        &["/no/such/program"],
        &["no-such-program"],
    ];
    for command in commands {
        let mut said = Vec::new();
        for (way, runtime) in ways {
            let began = Instant::now();
            said.push(check(runtime, id, command, Duration::from_secs(1)).await);
            println!("health: {command:?} by {way}, {} ms: {:?}", began.elapsed().as_millis(), said.last());
        }
        assert_eq!(said[0], said[1], "{command:?}");
    }
    for (way, runtime) in ways {
        let began = Instant::now();
        for _ in 0..10 {
            assert_eq!(check(runtime, id, &["true"], LIMIT).await, Ok(()));
        }
        println!("health: ten checks by {way} took {} ms", began.elapsed().as_millis());
    }

    // One that does not end is over with what it has started.
    let hangs = check(by_runsc, id, &["sh", "-c", "sleep 100 & wait"], Duration::from_secs(1)).await;
    assert_eq!(hangs, Err("its command did not end within 1 s".into()));
    assert_eq!(check(by_runsc, id, &["sh", "-c", "! ps -o args | grep '[s]leep 100'"], LIMIT).await, Ok(()));
    // A command can have a password in it, which nobody finds in the list of processes.
    let runs = check(by_runsc, id, &["sh", "-c", "sleep 1", "its-password"], LIMIT);
    let lines = async {
        while processes(Path::new(WAITING)).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cmdlines()
    };
    let (ended, lines) = tokio::join!(runs, tokio::time::timeout(LIMIT, lines));
    assert_eq!(ended, Ok(()));
    let lines = ok(lines, "it was not seen");
    assert!(lines.contains("exec --process") && !lines.contains("its-password"), "{lines}");
    let files = ok(std::fs::read_dir(sandbox.dir.path().join("run/health")), "its files").count();
    assert_eq!((files, processes(Path::new(WAITING)).len()), (0, 0));
    sandbox.remove().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_sandbox_that_does_not_answer_still_stops() {
    let sandbox = Sandbox::start("stopped", SLEEP, 128 * MIB).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let dir = sandbox.cgroup();
    // The sentry: `runsc-sandbox boot …`. Stopped, it answers nothing.
    let sentry: Vec<u32> = processes(&dir).into_iter().filter(|p| cmdline(*p).contains(" boot ")).collect();
    assert!(!sentry.is_empty(), "no sentry among {:?}", processes(&dir));
    for pid in &sentry {
        assert!(ok(Command::new("kill").args(["-STOP", &pid.to_string()]).status(), "kill -STOP").success());
    }
    let grace = Duration::from_secs(3);
    let began = Instant::now();
    let stop = async {
        ok(sandbox.runtime.stop(&sandbox.id, grace).await, "stop");
        began.elapsed()
    };
    // A health check that hangs in it ends with it.
    let (took, checked) = tokio::join!(stop, check(&sandbox.runtime, &sandbox.id, &["true"], LIMIT));
    println!("stopped: its health check: {checked:?}");
    assert!(checked.is_err() && processes(Path::new(WAITING)).is_empty());
    println!(
        "stopped: a stop of a sandbox that does not answer took {} ms (grace {} s)",
        took.as_millis(),
        grace.as_secs()
    );
    assert!(took < grace + Duration::from_secs(2), "{took:?}");
    assert!(processes(&dir).is_empty(), "every process is gone");
    sandbox.remove().await;
}

/// runsc tells that a sandbox is gone some milliseconds before its shim has noted it, and the shim
/// deletes only what it has noted: a deletion right after the look falls into that gap.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_sandbox_the_kernel_ended_is_deleted_at_once() {
    let sandbox = Sandbox::start("gone", SLEEP, 128 * MIB).await;
    let mut took = Duration::ZERO;
    for round in 1..=10 {
        ok(std::fs::write(sandbox.cgroup().join("cgroup.kill"), "1"), "cgroup.kill");
        let killed = Instant::now();
        while sandbox.running().await {
            assert!(killed.elapsed() < Duration::from_secs(10), "round {round}: still running");
        }
        let began = Instant::now();
        ok(sandbox.runtime.delete_task(&sandbox.id).await, &format!("round {round}: delete"));
        took = took.max(began.elapsed());
        ok(sandbox.runtime.start(&sandbox.id).await, "start again");
    }
    println!("gone: ten deletions right after the end, the longest {} ms", took.as_millis());
    sandbox.remove().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_sandbox_that_crawls_at_its_limit_is_ended_at_once() {
    let sandbox = Sandbox::start("crawl", CRAWL, 128 * MIB).await;
    let dir = sandbox.cgroup();
    let mut crawl = Crawl::default();
    let (mut slowed, mut told, mut at_limit, mut stalled) = (false, false, None::<Instant>, None::<u64>);
    let deadline = Instant::now() + Duration::from_secs(180);
    // Looked at every 100 ms (it takes 20 MiB/s), the rule fed once a second as the agent does.
    let mut tick = 0u32;
    let outcome = loop {
        assert!(Instant::now() < deadline, "neither the crawl rule nor the kernel ended it: {:?}", memory_stall(&dir));
        let look = memory_stall(&dir);
        if let Some(m) = look
            && let Some(max) = m.max
        {
            // Near the limit: slower, and enough once the kernel makes it wait for memory.
            if !slowed && m.current * 100 >= max * 85 {
                ok(sandbox.runtime.signal(&sandbox.id, 12).await, "SIGUSR2");
                slowed = true;
            }
            let waits = m.full_stall_us.zip(stalled).is_some_and(|(now, before)| now > before);
            stalled = m.full_stall_us;
            if slowed && !told && waits {
                ok(sandbox.runtime.signal(&sandbox.id, 10).await, "SIGUSR1");
                println!("crawl: waits for memory at {} KiB of {}: told to stop taking", m.current >> 10, max >> 10);
                told = true;
            }
            if m.current * 100 >= max * 95 {
                at_limit.get_or_insert_with(Instant::now);
            }
        }
        if tick.is_multiple_of(10) && crawl.observe(tokio::time::Instant::now(), look) {
            break "the crawl rule";
        }
        if !sandbox.running().await {
            break "the kernel";
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let since = at_limit.map(|t| t.elapsed()).unwrap_or_default();
    let began = Instant::now();
    ok(sandbox.runtime.end_now(&sandbox.id).await, "end_now");
    let ended = began.elapsed();
    println!(
        "crawl: {outcome} after {} ms at the limit; ended in {} ms; oom_kill {}, oom_group_kill {}",
        since.as_millis(),
        ended.as_millis(),
        field(&dir, "memory.events", "oom_kill"),
        field(&dir, "memory.events", "oom_group_kill"),
    );
    assert!(ended < Duration::from_secs(2), "{ended:?}");
    assert!(processes(&dir).is_empty(), "every process is gone");
    if outcome == "the kernel" {
        assert!(field(&dir, "memory.events", "oom_group_kill") > 0, "the kernel ended the sandbox as a whole");
    }
    // Back at once.
    ok(sandbox.runtime.delete_task(&sandbox.id).await, "delete");
    let began = Instant::now();
    ok(sandbox.runtime.start(&sandbox.id).await, "start again");
    let task = ok(sandbox.runtime.inspect(&sandbox.id).await, "inspect").and_then(|w| w.task);
    assert!(task.as_ref().is_some_and(|t| t.status == TaskStatus::Running), "{task:?}");
    println!(
        "crawl: started again in {} ms; away {} ms from the limit",
        began.elapsed().as_millis(),
        (since + ended + began.elapsed()).as_millis()
    );
    sandbox.remove().await;
}
