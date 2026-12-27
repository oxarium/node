//! gVisor on a real kernel: what the agent asks of a sandbox holds, read from
//! the kernel, and the agent ends a sandbox without asking it.
//!
//! - a started sandbox ends as a whole at an OOM (`memory.oom.group`) and
//!   every process of it has the spec's `oom_score_adj`;
//! - a build, an app, a database and a router go in this order when memory runs
//!   out, also those that ran before the agent;
//! - a sandbox whose sentry does not answer (SIGSTOP) still stops within its
//!   grace time and 2 s;
//! - an app that nearly fills its limit itself has room for its program and for a large file, and one that keeps more than
//!   its limit is seen, and ended at once;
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
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use oxarium_node::app::crawl::{self, Crawl, Finds, more_room};
use oxarium_node::cgroup::{MemoryLook, ROOM_FOR_FILES, hold_at, memory_look, oom_group, processes, room, set_room};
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
/// Takes memory, 50 MiB a second, until it is told that it is enough (SIGUSR1). Then a file of `MIB` mebibytes goes
/// through `/tmp`, and for each two of them it uses `PAGES` pages here and there in `/program`, as a program is used:
/// mapped, and never whole.
const PROGRAM: &str = r#"
import mmap, os, random, signal, time
pages, mib, over = int(os.environ["PAGES"]), int(os.environ["MIB"]), []
signal.signal(signal.SIGUSR1, lambda *_: over.append(1))
program = mmap.mmap(os.open("/program", os.O_RDONLY), 0, mmap.MAP_PRIVATE, mmap.PROT_READ)
rng = random.Random(1)
used = [rng.randrange(len(program) >> 12) << 12 for _ in range(pages)]
def use(n):
    for page in used[n % 64::64]:
        program[page]
kept, part = [], os.urandom(32 << 10)
while not over:
    kept.append(bytearray(os.urandom(4096) * 64))
    time.sleep(0.005)
print("enough", flush=True)
with open("/tmp/large", "wb", buffering=0) as f:
    for n in range(mib << 5):
        f.write(part)
        use(n)
with open("/tmp/large", "rb", buffering=0) as f:
    n = 0
    while f.read(32 << 10):
        use(n)
        n += 1
print("well", flush=True)
while True:
    time.sleep(1)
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
        sandbox.start_held().await;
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

    /// Starts it as the agent does: it waits at its memory limit.
    async fn start_held(&self) {
        ok(self.runtime.start(&self.id).await, "start");
        hold_at(self.runtime.cgroup_dir(&self.id).as_deref(), self.request.spec.resources.memory_limit());
    }

    /// Starts it, and says how it has ended.
    async fn run(&self) -> Option<TaskStatus> {
        self.start_held().await;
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
/// The memory limit of an app that nearly fills it.
const LIMIT_MIB: u64 = 256;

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
        sandbox.start_held().await;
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

/// An app that will run [`PROGRAM`], and its program of 100 MiB.
async fn created_with(name: &str, pages: u32, mib: u32) -> (Sandbox, tempfile::TempDir) {
    let program = ok(tempfile::tempdir(), "tempdir");
    let file = program.path().join("program");
    let make = "head -c 100M /dev/urandom > $0 && chmod 644 $0 && sync $0";
    assert!(ok(Command::new("sh").args(["-c", make]).arg(&file).status(), "a program").success());
    let mount = BindMount { source: file.clone(), destination: "/program".into(), read_only: true };
    let mut sandbox = Sandbox::created(name, &["python3", "-c", PROGRAM], LIMIT_MIB * MIB, vec![mount]).await;
    ok(sandbox.runtime.remove(&sandbox.id, Duration::from_secs(1)).await, "remove");
    let more = [("PAGES", pages), ("MIB", mib)].map(|(name, value)| (name.to_owned(), value.to_string()));
    sandbox.request.spec.env.extend(more);
    ok(sandbox.runtime.create(&sandbox.request).await, "create");
    // Nobody has read the program yet: what the app reads of it is its own.
    let forgot = Command::new("dd").arg(format!("if={}", file.display())).args(["iflag=nocache", "count=0"]).status();
    assert!(ok(forgot, "dd").success());
    (sandbox, program)
}

/// One that keeps this many percent of its limit itself.
async fn nearly_full(name: &str, pages: u32, mib: u32, percent: u64) -> (Sandbox, tempfile::TempDir) {
    let (sandbox, program) = created_with(name, pages, mib).await;
    sandbox.start_held().await;
    let (dir, deadline) = (sandbox.cgroup(), Instant::now() + Duration::from_secs(60));
    while memory_look(&dir).is_none_or(|look| look.own * 100 < LIMIT_MIB * MIB * percent) {
        assert!(Instant::now() < deadline && sandbox.running().await, "it takes too little: {:?}", memory_look(&dir));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ok(sandbox.runtime.signal(&sandbox.id, 10).await, "SIGUSR1");
    (sandbox, program)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn an_app_that_nearly_fills_its_limit_has_room_for_its_program_and_a_large_file() {
    let (sandbox, _program) = nearly_full("room", 2000, 300, 95).await;
    let (dir, began) = (sandbox.cgroup(), Instant::now());
    let mut crawl = Crawl::default();
    let mut most = 0;
    // The agent looks once a second.
    while !sandbox.said().ends_with("well\n") {
        let look = memory_look(&dir);
        most = most.max(look.map_or(0, |look| look.own));
        match crawl.observe(tokio::time::Instant::now(), look, LIMIT_MIB * MIB) {
            Some(Finds::NeedsRoom) => {
                let has = room(&dir, LIMIT_MIB * MIB);
                if let Some(more) = more_room(has, None) {
                    println!("room: {} MiB after {} ms: {look:?}", more / MIB, began.elapsed().as_millis());
                    set_room(&dir, LIMIT_MIB * MIB, more);
                    crawl.has_more_room(more - has);
                }
            }
            None => {}
            found => panic!("it is not out of memory: {found:?}, {look:?}"),
        }
        assert!(began.elapsed() < Duration::from_secs(60) && sandbox.running().await, "it gets nowhere: {look:?}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!("room: through after {} s; it kept {} of {LIMIT_MIB} MiB", began.elapsed().as_secs(), most / MIB);
    assert_eq!(field(&dir, "memory.events", "oom_kill"), 0);
    assert!(most * 100 >= LIMIT_MIB * MIB * 95, "the test proves nothing");
    sandbox.remove().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_sandbox_that_keeps_more_than_its_limit_is_ended_at_once() {
    // It takes fifty mebibytes a second, and nobody tells it that this is enough.
    let (sandbox, _program) = created_with("leak", 0, 0).await;
    sandbox.start_held().await;
    let (dir, deadline) = (sandbox.cgroup(), Instant::now() + Duration::from_secs(60));
    let mut crawl = Crawl::default();
    let mut near = None::<Instant>;
    let look = loop {
        let look = memory_look(&dir);
        assert!(Instant::now() < deadline && sandbox.running().await, "the agent has not seen it: {look:?}");
        if look.is_some_and(|look| look.own * 100 >= LIMIT_MIB * MIB * 95) {
            near.get_or_insert_with(Instant::now);
        }
        match crawl.observe(tokio::time::Instant::now(), look, LIMIT_MIB * MIB) {
            Some(Finds::Above) => break look.unwrap_or_default(),
            Some(Finds::Crawls) => panic!("it does not crawl: {look:?}"),
            None | Some(Finds::NeedsRoom) => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let since = near.map(|t| t.elapsed()).unwrap_or_default();
    let began = Instant::now();
    ok(sandbox.runtime.end_now(&sandbox.id).await, "end_now");
    let ended = began.elapsed();
    println!(
        "leak: {} KiB above its limit, {} ms after 95 % of it; ended in {} ms; oom_kill {}",
        look.own.saturating_sub(LIMIT_MIB * MIB) >> 10,
        since.as_millis(),
        ended.as_millis(),
        field(&dir, "memory.events", "oom_kill"),
    );
    assert!(since < Duration::from_secs(5), "{since:?}");
    assert!(ended < Duration::from_secs(2), "{ended:?}");
    assert!(processes(&dir).is_empty(), "every process is gone");
    // Back at once.
    ok(sandbox.runtime.delete_task(&sandbox.id).await, "delete");
    let began = Instant::now();
    sandbox.start_held().await;
    let task = ok(sandbox.runtime.inspect(&sandbox.id).await, "inspect").and_then(|w| w.task);
    assert!(task.as_ref().is_some_and(|t| t.status == TaskStatus::Running), "{task:?}");
    println!("leak: started again in {} ms", began.elapsed().as_millis());
    sandbox.remove().await;
}

/// An app under load with `HOARD` MiB of its own, as fast as it can or `RATE` times a second: every request takes half a
/// mebibyte for a moment, looks into what the app keeps, reads a piece of a file (nine of ten times one of the same 8 MiB)
/// and says something in its log.
const LIVES: &str = r##"
import os, random, time
how, hoard, seconds, many = os.environ["HOW"], int(os.environ["HOARD"]), float(os.environ["SECONDS"]), int(os.environ["MANY"])
rate = float(os.environ["RATE"]) / many
kept = [bytearray(b"k" * (1 << 20)) for _ in range(hoard)]
for n in range(1, many):
    if os.fork() == 0:
        break
else:
    n = 0
big = os.open("/reads/large", os.O_RDONLY)
places = os.fstat(big).st_size >> 17
log = os.open(f"/volume/log-{n}", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
rng = random.Random(n)
def request(number):
    if how == "reads":
        os.pread(big, 128 << 10, (number + n * places // many) % places << 17)
        return
    body = bytearray(b"b" * (512 << 10))
    for _ in range(64):
        kept[rng.randrange(hoard)][rng.randrange(256) << 12]
    os.pread(big, 128 << 10, rng.randrange(64 if rng.random() < 0.9 else places) << 17)
    if number % 8 == 0:
        os.write(log, body[:16 << 10])
def requests(seconds):
    """One after the other, or each at its time: then who is late has waited since that time."""
    global number
    took, first, count = [], time.monotonic(), 0
    while True:
        began = time.monotonic()
        if rate:
            due = first + count / rate
            if due >= first + seconds or began > first + 2 * seconds:
                return took
            if due > began:
                time.sleep(due - began)
            began = due
        elif began >= first + seconds:
            return took
        request(number)
        number, count = number + 1, count + 1
        took.append(time.monotonic() - began)
number = 0
requests(3)
took = requests(seconds)
with open(f"/said/{n}", "w") as f:
    f.write("\n".join(str(int(t * 1e6)) for t in took))
if n:
    os._exit(0)
while True:
    try:
        os.wait()
    except ChildProcessError:
        break
"##;

/// Takes more and more memory, `RATE` MiB a second with every process of it or as fast as it can (0).
const LEAKS: &str = r##"
import os, time
many, rate = int(os.environ["MANY"]), float(os.environ["RATE"])
part = os.urandom(1 << 20)
for n in range(1, many):
    if os.fork() == 0:
        break
kept, began = [], time.monotonic()
while True:
    kept.append(bytearray(part))
    if rate:
        time.sleep(max(0, began + len(kept) / rate - time.monotonic()))
"##;

/// `MANY` processes write `MIB` mebibytes together, each into a file of its own.
const WRITES: &str = r##"
import os, sys, time
at, mib, many = os.environ["AT"], int(os.environ["MIB"]), int(os.environ["MANY"])
part = os.urandom(1 << 20)
began, children = time.monotonic(), []
for n in range(1, many):
    child = os.fork()
    if child == 0:
        break
    children.append(child)
else:
    n = 0
with open(f"{at}/large-{n}", "wb", buffering=0) as f:
    for _ in range(mib // many):
        f.write(part)
if n:
    os._exit(0)
bad = [child for child in children if os.waitpid(child, 0)[1]]
with open("/said/0", "w") as f:
    f.write(str(int((time.monotonic() - began) * 1e6)))
sys.exit(1 if bad else 0)
"##;

fn values(cgroup: &Path, file: &str) -> BTreeMap<String, u64> {
    let text = std::fs::read_to_string(cgroup.join(file)).unwrap_or_default();
    let line = |line: &str| {
        let (name, value) = line.split_once(' ').unwrap_or((file, line));
        (name.to_owned(), value.trim().parse().unwrap_or_default())
    };
    text.lines().map(line).collect()
}

fn value(cgroup: &Path, file: &str) -> u64 {
    values(cgroup, file).get(file).copied().unwrap_or_default()
}

/// How the kernel holds an app, and who ends it.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// It ends at its limit, or when it has waited for memory half of ten seconds there: the agent before.
    Today,
    /// As the agent does it now.
    Next,
}

impl Way {
    fn set(self, cgroup: &Path, limit: u64) {
        if self == Self::Next {
            hold_at(Some(cgroup), limit * MIB);
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Today => "today",
            Self::Next => "next",
        }
    }
}

const WAYS: [Way; 2] = [Way::Today, Way::Next];

/// Looks at one as the agent does, and ends it when it is out of memory.
struct Looks {
    way: Way,
    limit: u64,
    crawl: Crawl,
    next: Instant,
    held: u64,
    /// Beside each look: pages taken from it, faults that read from the disk, and ms that it waited for the disk.
    seen: Vec<(Instant, MemoryLook, [u64; 3])>,
    /// The most room that it had above its limit, MiB.
    room: u64,
    took: Vec<Duration>,
    ended: &'static str,
}

impl Looks {
    fn new(way: Way, limit: u64) -> Self {
        // An agent looks at any part of a second.
        let part = u64::from(std::process::id()).wrapping_add(began_ms()) % 1000;
        let next = Instant::now() + Duration::from_millis(part);
        Self {
            way,
            limit: limit * MIB,
            crawl: Crawl::default(),
            next,
            held: 0,
            seen: Vec::new(),
            room: 0,
            took: Vec::new(),
            ended: "-",
        }
    }

    fn look(&mut self, cgroup: &Path) {
        // The kernel tells the agent when it holds an app back that was not near its limit.
        let held = field(cgroup, "memory.events", "high");
        let far = self.seen.last().is_none_or(|(_, look, _)| !crawl::near(look.current, self.limit));
        if held > self.held && far {
            self.next = Instant::now();
        }
        self.held = held;
        if Instant::now() < self.next || self.ended != "-" {
            return;
        }
        self.next = Instant::now() + Duration::from_secs(1);
        let began = Instant::now();
        let Some(look) = memory_look(cgroup) else { return };
        self.took.push(began.elapsed());
        let of = |name: &str| field(cgroup, "memory.stat", name);
        self.seen.push((began, look, [of("pgsteal"), of("pgmajfault"), waited_for_the_disk(cgroup)]));
        if self.way == Way::Next {
            self.room = self.room.max(room(cgroup, self.limit) / MIB);
            if !crawl::near(look.current, self.limit) {
                set_room(cgroup, self.limit, ROOM_FOR_FILES);
            }
        }
        let finds = self.crawl.observe(began.into(), Some(look), self.limit);
        let waited = || {
            let (_, base, _) = self.seen.iter().rev().find(|(at, ..)| at.elapsed() >= Duration::from_secs(10))?;
            Some(look.memory_us? - base.memory_us? >= 5_000_000)
        };
        let ended = match (self.way, finds) {
            (Way::Today, _) if look.current * 100 >= self.limit * 95 && waited() == Some(true) => "crawl",
            (Way::Next, Some(Finds::Above)) => "own",
            (Way::Next, Some(Finds::Crawls)) => "crawl",
            (Way::Next, Some(Finds::NeedsRoom)) => {
                let has = room(cgroup, self.limit);
                if let Some(more) = more_room(has, oxarium_node::metrics::mem_available()) {
                    set_room(cgroup, self.limit, more);
                    self.crawl.has_more_room(more - has);
                }
                "-"
            }
            _ => "-",
        };
        if ended != "-" {
            self.ended = ended;
            let _ = std::fs::write(cgroup.join("cgroup.kill"), "1");
        }
    }

    /// The most that it kept itself and had of files and of room, in MiB, and ms that it waited for memory and for the
    /// disk.
    fn most(&self) -> [u64; 5] {
        let of = |f: fn(&MemoryLook) -> u64| self.seen.iter().map(|(_, look, _)| f(look)).max().unwrap_or_default();
        [
            of(|look| look.own) / MIB,
            of(|look| look.files) / MIB,
            self.room,
            of(|look| look.memory_us.unwrap_or_default()) / 1000,
            self.seen.last().map_or(0, |(.., [_, _, disk])| *disk),
        ]
    }

    /// Second by second: what it keeps itself + files, pages taken / read again, faults that read from the disk, ms that
    /// it waited (memory + disk).
    fn seconds(&self) -> String {
        let mut said = String::new();
        let us = |us: Option<u64>| us.unwrap_or(0);
        for pair in self.seen.windows(2) {
            let [(_, a, before), (_, b, after)] = pair else { continue };
            let _ = write!(
                said,
                "{}+{} {}/{} {} {}+{} | ",
                b.own / MIB,
                b.files / MIB,
                after[0].saturating_sub(before[0]),
                b.back.saturating_sub(a.back),
                after[1].saturating_sub(before[1]),
                us(b.memory_us).saturating_sub(us(a.memory_us)) / 1000,
                after[2].saturating_sub(before[2])
            );
        }
        said
    }

    /// Microseconds of a look: half of them were this fast, and the slowest.
    fn cost(&self) -> (u128, u128) {
        let mut took: Vec<_> = self.took.iter().map(Duration::as_micros).collect();
        took.sort_unstable();
        (took.get(took.len() / 2).copied().unwrap_or_default(), took.last().copied().unwrap_or_default())
    }
}

/// Milliseconds in which every process of it waited for the disk.
fn waited_for_the_disk(cgroup: &Path) -> u64 {
    let text = std::fs::read_to_string(cgroup.join("io.pressure")).unwrap_or_default();
    let full = text.lines().find(|line| line.starts_with("full ")).unwrap_or_default();
    full.rsplit_once("total=").and_then(|(_, us)| us.trim().parse::<u64>().ok()).unwrap_or_default() / 1000
}

fn began_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::from(d.subsec_millis()))
}

/// What a test starts again and again, with these folders of its own: `/said`, `/volume`, and `/reads` with a large file.
struct Lab {
    plain: Sandbox,
    dir: PathBuf,
}

/// How one of them has ended.
struct Ended {
    how: String,
    /// What it has written into `/said`, each file's numbers.
    said: Vec<u64>,
    seconds: f64,
}

impl Lab {
    async fn new(name: &str) -> Self {
        let mut plain = Sandbox::created(name, &["true"], 192 * MIB, Vec::new()).await;
        ok(plain.runtime.remove(&plain.id, Duration::from_secs(1)).await, "remove");
        let dir = plain.dir.path().to_path_buf();
        let mut own = config(&dir, vec![shims()]);
        own.tmp = Some(Tmp { dir: dir.join("tmp"), bytes: 4096 * MIB });
        plain.runtime = ok(Containerd::new(own), "containerd");
        plain.request.user = Some((0, 0));
        for name in ["said", "volume", "reads"] {
            ok(std::fs::create_dir(dir.join(name)), "a folder");
            let mount = BindMount { source: dir.join(name), destination: format!("/{name}").into(), read_only: false };
            plain.request.mounts.push(mount);
        }
        let made = Command::new("sh")
            .args(["-c", "head -c 500M /dev/urandom > $0 && sync $0"])
            .arg(dir.join("reads/large"))
            .status();
        assert!(ok(made, "a file to read").success());
        Self { plain, dir }
    }

    /// Nobody has read the large file yet: what an app reads of it counts as memory of that app.
    fn forget(&self) {
        let large = format!("if={}", self.dir.join("reads/large").display());
        let forgot = Command::new("dd").args([&large, "iflag=nocache", "count=0", "status=none"]).status();
        assert!(ok(forgot, "dd").success());
    }

    /// Makes and starts one, and gives it its limit: in this way.
    async fn start(&self, sandbox: &str, script: &str, limit: u64, way: Way, env: &[(&str, String)]) -> PathBuf {
        for name in ["said", "volume"] {
            for file in std::fs::read_dir(self.dir.join(name)).into_iter().flatten().flatten() {
                let _ = std::fs::remove_file(file.path());
            }
        }
        let mut request = self.plain.request.clone();
        if sandbox == "runc" {
            request.spec.sandbox = validate::Sandbox::Runc;
        }
        request.spec.command = Some(["python3", "-c", script].map(str::to_owned).to_vec());
        request.spec.env.extend(env.iter().map(|(name, value)| ((*name).to_owned(), value.clone())));
        request.spec.resources.memory_bytes = limit * MIB;
        request.spec.resources.cpu_millis = 4000;
        ok(self.plain.runtime.create(&request).await, "create");
        ok(self.plain.runtime.start(&self.plain.id).await, "start");
        let cgroup = self.plain.cgroup();
        way.set(&cgroup, limit);
        cgroup
    }

    async fn over(&self, began: Instant) -> Ended {
        let seconds = began.elapsed().as_secs_f64();
        let task = ok(self.plain.runtime.inspect(&self.plain.id).await, "inspect").and_then(|w| w.task);
        let how = match task.map(|task| task.status) {
            Some(TaskStatus::Stopped { exit_code: 0 }) => "well".to_owned(),
            Some(TaskStatus::Stopped { exit_code }) => format!("KILLED {exit_code}"),
            other => format!("{other:?}"),
        };
        let mut said = Vec::new();
        for file in std::fs::read_dir(self.dir.join("said")).into_iter().flatten().flatten() {
            let text = std::fs::read_to_string(file.path()).unwrap_or_default();
            said.extend(text.lines().filter_map(|line| line.parse::<u64>().ok()));
        }
        said.sort_unstable();
        ok(self.plain.runtime.remove(&self.plain.id, Duration::from_secs(1)).await, "remove");
        Ended { how, said, seconds }
    }
}

fn env(name: &str) -> usize {
    std::env::var(name).ok().and_then(|n| n.parse().ok()).unwrap_or_default()
}

/// Lets a cgroup write this many MiB a second to the disk that `path` lies on.
fn slow_disk(cgroup: &Path, path: &Path, mib: u64) {
    let dev = ok(std::fs::metadata(path), "its folder").dev();
    let (major, minor) = ((dev >> 8 & 0xfff) | (dev >> 32 & !0xfff), (dev & 0xff) | (dev >> 12 & 0xffff_ff00));
    let block = ok(std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")), "its disk");
    let disk = if block.join("partition").exists() { block.join("..") } else { block };
    let number = ok(std::fs::read_to_string(disk.join("dev")), "the disk's number");
    ok(std::fs::write(cgroup.join("io.max"), format!("{} wbps={}", number.trim(), mib * MIB)), "io.max");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_an_app_that_lives_at_its_limit() {
    const LIMIT_MIB: u64 = 256;
    let lab = Lab::new("lives").await;
    let set = |how: &str, hoard: u64, seconds: u64, rate: u64| {
        let numbers = [("HOARD", hoard), ("SECONDS", seconds), ("MANY", 4), ("RATE", rate)];
        let mut set = numbers.map(|(name, n)| (name, n.to_string())).to_vec();
        set.push(("HOW", how.to_owned()));
        set
    };
    // What it needs without anything that it keeps.
    let mut needs = BTreeMap::new();
    for sandbox in ["gvisor", "runc"] {
        let began = Instant::now();
        let cgroup = lab.start(sandbox, LIVES, 1024, Way::Today, &set("lives", 1, 4, 0)).await;
        let mut own = 0;
        while lab.plain.running().await {
            own = own.max(memory_look(&cgroup).map_or(0, |look| look.own / MIB));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let ended = lab.over(began).await;
        println!("needs: {sandbox} {own} MiB, {} requests, {}", ended.said.len(), ended.how);
        needs.insert(sandbox, own);
    }
    println!(
        "lives: what | sandbox | percent | pace | way | ended | by | requests/s | p50 us | p99 us | max us | own, files, room MiB, ms for memory, for the disk | us of a look: p50, max"
    );
    let mut today: BTreeMap<(&str, u64, &str), Vec<u64>> = BTreeMap::new();
    for round in 0..env("ROUNDS") {
        for (what, percent) in [("reads", 20), ("lives", 80), ("lives", 95), ("lives", 98), ("lives", 99)] {
            for sandbox in ["gvisor", "runc"] {
                for half in [false, true] {
                    for turn in 0..WAYS.len() {
                        let way = WAYS[(round + turn) % WAYS.len()];
                        let hoard = (LIMIT_MIB * percent / 100).saturating_sub(needs[sandbox]).max(1);
                        let fast = today.entry((what, percent, sandbox)).or_default();
                        fast.sort_unstable();
                        let rate = if half { fast.get(fast.len() / 2).map_or(200, |n| (n / 2).max(200)) } else { 0 };
                        lab.forget();
                        let began = Instant::now();
                        let cgroup = lab.start(sandbox, LIVES, LIMIT_MIB, way, &set(what, hoard, 8, rate)).await;
                        let mut looks = Looks::new(way, LIMIT_MIB);
                        while lab.plain.running().await && began.elapsed() < Duration::from_secs(120) {
                            looks.look(&cgroup);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        let Ended { how, said, .. } = lab.over(began).await;
                        if way == Way::Today && !half && how == "well" {
                            fast.push(said.len() as u64 / 8);
                        }
                        let at = |part: usize| said.get(said.len() * part / 1000).copied().unwrap_or_default();
                        println!(
                            "lives: {what} | {sandbox} | {percent} | {} | {} | {how} | {} | {} | {} | {} | {} | {:?} | {:?}",
                            if half { rate.to_string() } else { "as it can".into() },
                            way.name(),
                            looks.ended,
                            said.len() / 8,
                            at(500),
                            at(990),
                            said.last().unwrap_or(&0),
                            looks.most(),
                            looks.cost()
                        );
                        if round == 0 {
                            println!("seconds: {what} {sandbox} {percent} {}: {}", way.name(), looks.seconds());
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_who_writes_and_who_leaks() {
    /// Those that write at the same time: where, its limit, MiB, how many, and MiB/s of the disk (0: as it is).
    const WRITERS: [(&str, &str, u64, u64, u32, u64); 7] = [
        ("runc", "/volume", 192, 512, 16, 0),
        ("gvisor", "/volume", 512, 1200, 16, 0),
        ("gvisor", "/tmp", 192, 512, 16, 0),
        ("gvisor", "/volume", 64, 600, 4, 30),
        ("runc", "/volume", 64, 600, 4, 30),
        ("gvisor", "/tmp", 64, 304, 1, 0),
        ("runc", "/volume", 64, 512, 16, 0),
    ];
    /// Those that take more and more: its limit, how many, and MiB/s of each (0: as fast as it can).
    const LEAKERS: [(&str, u64, u32, u32); 8] = [
        ("gvisor", 64, 1, 0),
        ("gvisor", 192, 1, 0),
        ("gvisor", 192, 1, 20),
        ("gvisor", 192, 4, 0),
        ("gvisor", 1024, 1, 0),
        ("gvisor", 8192, 1, 0),
        ("runc", 192, 1, 0),
        ("runc", 192, 1, 20),
    ];
    let lab = Lab::new("room").await;
    println!("writes: sandbox | at | limit | MiB | many | MiB/s of the disk | way | ended | by | s | peak above MiB");
    println!("leaks: sandbox | limit | many | MiB/s | way | ended | by | s from its limit to its end | peak above MiB");
    for round in 0..env("ROUNDS") {
        for (sandbox, at, limit, mib, many, disk) in WRITERS {
            for turn in 0..WAYS.len() {
                let way = WAYS[(round + turn) % WAYS.len()];
                let set = [("AT", at.to_owned()), ("MIB", mib.to_string()), ("MANY", many.to_string())];
                let began = Instant::now();
                let cgroup = lab.start(sandbox, WRITES, limit, way, &set).await;
                if disk > 0 {
                    slow_disk(&cgroup, &lab.dir, disk);
                }
                let (mut looks, mut peak) = (Looks::new(way, limit), 0);
                while lab.plain.running().await && began.elapsed() < Duration::from_secs(120) {
                    peak = peak.max(value(&cgroup, "memory.peak"));
                    looks.look(&cgroup);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let ended = lab.over(began).await;
                println!(
                    "writes: {sandbox} | {at} | {limit} | {mib} | {many} | {disk} | {} | {} | {} | {:.1} | {}",
                    way.name(),
                    ended.how,
                    looks.ended,
                    ended.seconds,
                    (peak / MIB).saturating_sub(limit)
                );
                if round == 0 {
                    println!("seconds: {sandbox} {at} {limit} {many} {}: {}", way.name(), looks.seconds());
                }
            }
        }
        for (sandbox, limit, many, rate) in LEAKERS {
            for turn in 0..WAYS.len() {
                let way = WAYS[(round + turn) % WAYS.len()];
                let set = [("MANY", many.to_string()), ("RATE", rate.to_string())];
                let began = Instant::now();
                let cgroup = lab.start(sandbox, LEAKS, limit, way, &set).await;
                let (mut looks, mut peak, mut full, mut end) = (Looks::new(way, limit), 0, None, None);
                while end.is_none() && began.elapsed() < Duration::from_secs(120) {
                    if full.is_none() && memory_look(&cgroup).is_some_and(|look| look.own * 100 >= limit * MIB * 98) {
                        full = Some(Instant::now());
                    }
                    peak = peak.max(value(&cgroup, "memory.peak"));
                    looks.look(&cgroup);
                    if field(&cgroup, "memory.events", "oom_kill") > 0 || processes(&cgroup).is_empty() {
                        end = Some(Instant::now());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                while lab.plain.running().await && began.elapsed() < Duration::from_secs(130) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let ended = lab.over(began).await;
                let end = end.unwrap_or_else(Instant::now);
                println!(
                    "leaks: {sandbox} | {limit} | {many} | {rate} | {} | {} | {} | {:.2} | {}",
                    way.name(),
                    ended.how,
                    looks.ended,
                    full.map_or(0.0, |full| end.duration_since(full).as_secs_f64()),
                    (peak / MIB).saturating_sub(limit)
                );
            }
        }
    }
}

/// Four read a file of 500 MiB in its order, again and again, so many pieces of 128 KiB a second together. `held` is the
/// next way without its room for files: the kernel holds it back at the limit instead of ending it, and nothing else.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_a_steady_reader() {
    const LIMIT_MIB: u64 = 256;
    let lab = Lab::new("steady").await;
    println!(
        "steady: sandbox | pieces/s | way | ended | p10, p25, p50, p75, p90, p99 us | middle us | own, files, room MiB, ms for memory, for the disk"
    );
    let ways = [("today", Way::Today), ("held", Way::Today), ("next", Way::Next)];
    for round in 0..env("ROUNDS") {
        for (sandbox, rate) in [("gvisor", 1500), ("gvisor", 750), ("runc", 1500)] {
            for turn in 0..ways.len() {
                let (name, way) = ways[(round + turn) % ways.len()];
                let set = [("HOARD", 14), ("SECONDS", 8), ("MANY", 4), ("RATE", rate)];
                let mut set = set.map(|(name, n): (_, u64)| (name, n.to_string())).to_vec();
                set.push(("HOW", "reads".to_owned()));
                lab.forget();
                let began = Instant::now();
                let cgroup = lab.start(sandbox, LIVES, LIMIT_MIB, way, &set).await;
                if name == "held" {
                    for (file, mib) in [("memory.high", LIMIT_MIB), ("memory.max", LIMIT_MIB + 32)] {
                        ok(std::fs::write(cgroup.join(file), (mib * MIB).to_string()), file);
                    }
                }
                let mut looks = Looks::new(way, LIMIT_MIB);
                while lab.plain.running().await && began.elapsed() < Duration::from_secs(60) {
                    looks.look(&cgroup);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let Ended { how, said, .. } = lab.over(began).await;
                let at = |part: usize| said.get(said.len() * part / 100).copied().unwrap_or_default();
                println!(
                    "steady: {sandbox} | {rate} | {name} | {how} | {:?} | {} | {:?}",
                    [10, 25, 50, 75, 90, 99].map(at),
                    said.iter().sum::<u64>() / (said.len() as u64).max(1),
                    looks.most()
                );
            }
        }
    }
}

/// It keeps `HOARD` MiB, and does one thing for `SECONDS`: `streams` reads a file of 500 MiB again and again, `once` reads
/// it with a pause of two seconds after each time, `crawls` uses all of a program of `CODE` MiB here and there, and `works`
/// uses the same part of it again and again and reads the file beside it. It writes how often it has done so in each second.
const DOES: &str = r##"
import mmap, os, random, time
does, hoard, code, seconds = os.environ["DOES"], int(os.environ["HOARD"]), int(os.environ["CODE"]), float(os.environ["SECONDS"])
kept = [bytearray(b"k" * (1 << 20)) for _ in range(hoard)]
large = os.open("/reads/large", os.O_RDONLY)
places = os.fstat(large).st_size >> 17
program = mmap.mmap(os.open("/reads/program", os.O_RDONLY), code << 20, mmap.MAP_PRIVATE, mmap.PROT_READ)
rng = random.Random(1)
used = [rng.randrange(code << 8) << 12 for _ in range(4096)]
def step(n):
    if does in ("streams", "once"):
        os.pread(large, 128 << 10, n % places << 17)
        if does == "once" and n % places == places - 1:
            time.sleep(2)
    elif does == "crawls":
        for _ in range(64):
            program[rng.randrange(code << 8) << 12]
    else:
        for _ in range(64):
            program[used[rng.randrange(len(used))]]
        os.pread(large, 128 << 10, n % places << 17)
n, last, done, began = 0, 0, [], time.monotonic()
while time.monotonic() < began + seconds:
    step(n)
    n += 1
    if time.monotonic() >= began + len(done) + 1:
        done.append(n - last)
        last = n
with open("/said/0", "w") as f:
    f.write("\n".join(map(str, done)))
"##;

/// What the kernel says of those that crawl, and of those that only look so.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_the_signs_of_a_crawl() {
    const LIMIT_MIB: u64 = 256;
    let lab = Lab::new("signs").await;
    let made = Command::new("sh")
        .args(["-c", "head -c 200M /dev/urandom > $0 && sync $0"])
        .arg(lab.dir.join("reads/program"))
        .status();
    assert!(ok(made, "a program").success());
    println!(
        "signs: does | sandbox | keeps MiB | program MiB | way | ended | by | done in a second: p50, least | own, files, room MiB, ms for memory, for the disk"
    );
    for round in 0..env("ROUNDS") {
        for (does, keeps, code) in [
            ("streams", 200, 1),
            ("streams", 212, 1),
            ("once", 212, 1),
            ("crawls", 205, 100),
            ("crawls", 215, 200),
            ("works", 212, 100),
        ] {
            for sandbox in ["gvisor", "runc"] {
                // A sandbox needs about so much itself.
                let hoard = if sandbox == "runc" { keeps + 28 } else { keeps };
                for turn in 0..WAYS.len() {
                    let way = WAYS[(round + turn) % WAYS.len()];
                    let set =
                        [("HOARD", hoard), ("CODE", code), ("SECONDS", 25)].map(|(name, n)| (name, n.to_string()));
                    let mut set = set.to_vec();
                    set.push(("DOES", does.to_owned()));
                    lab.forget();
                    let program = format!("if={}", lab.dir.join("reads/program").display());
                    let _ = Command::new("dd").args([&program, "iflag=nocache", "count=0", "status=none"]).status();
                    let began = Instant::now();
                    let cgroup = lab.start(sandbox, DOES, LIMIT_MIB, way, &set).await;
                    let mut looks = Looks::new(way, LIMIT_MIB);
                    while lab.plain.running().await && began.elapsed() < Duration::from_secs(90) {
                        looks.look(&cgroup);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    let Ended { how, said, .. } = lab.over(began).await;
                    println!(
                        "signs: {does} | {sandbox} | {hoard} | {code} | {} | {how} | {} | {}, {} | {:?}",
                        way.name(),
                        looks.ended,
                        said.get(said.len() / 2).unwrap_or(&0),
                        said.first().unwrap_or(&0),
                        looks.most()
                    );
                    println!("seconds: {does} {sandbox} {hoard} {code} {}: {}", way.name(), looks.seconds());
                }
            }
        }
    }
}
