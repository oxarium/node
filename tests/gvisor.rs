//! gVisor on a real kernel: what the agent asks of a sandbox holds, read from
//! the kernel, and the agent ends a sandbox without asking it.
//!
//! - a started sandbox ends as a whole at an OOM (`memory.oom.group`) and
//!   every process of it has the spec's `oom_score_adj`;
//! - a build, an app, a database and a router go in this order when memory runs
//!   out, also those that ran before the agent;
//! - a sandbox whose sentry does not answer (SIGSTOP) still stops within its
//!   grace time and 2 s;
//! - a start that was cut off at any moment, and a shim that does not answer
//!   (SIGSTOP), are not in the way of an end or of the next start;
//! - an app that nearly fills its limit itself has room for its program and for a large file, and one that keeps more than
//!   its limit is seen, and ended at once;
//! - one that the kernel ended is deleted as soon as it is seen gone;
//! - the first one of a server ends as every other;
//! - what ends at once says its own exit code, and a command that is not there
//!   is told at once;
//! - a health command that runsc starts for the agent sees and says the same as
//!   one that containerd starts, and nothing stays of it;
//! - a build has a workspace of its own, on the disk and with a limit, that keeps
//!   what the layers of an image need;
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
use std::fs::File;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use oxarium_node::app::crawl::{Crawl, Finds, more_room};
use oxarium_node::cgroup::{hold_at, memory_look, oom_group, processes, room, set_room};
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

    /// Whether it has not ended, for all that is known: one that the kernel holds back may not answer in time.
    async fn running(&self) -> bool {
        ok(self.runtime.inspect(&self.id).await, "inspect").is_some_and(|w| w.may_run())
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

    /// What the kernel holds it to, the most that it had, and how often the kernel did something about it.
    fn memory(&self) -> String {
        let dir = self.cgroup();
        let said = ["memory.high", "memory.max", "memory.peak", "memory.events"].map(|file| {
            let text = std::fs::read_to_string(dir.join(file)).unwrap_or_else(|e| e.to_string());
            format!("{file} {}", text.split_whitespace().collect::<Vec<_>>().join(" "))
        });
        said.join(", ")
    }

    /// Whether it runs, and else who has ended it: for a test that waits for it in vain. No agent minds it here, so one
    /// that the kernel has not ended for memory has ended by itself.
    async fn how_it_is(&self) -> String {
        let status = ok(self.runtime.inspect(&self.id).await, "inspect").and_then(|w| w.task).map(|t| t.status);
        let how = match status {
            Some(TaskStatus::Stopped { exit_code }) if field(&self.cgroup(), "memory.events", "oom_kill") > 0 => {
                format!("the kernel has ended it for memory (exit code {exit_code})")
            }
            Some(TaskStatus::Stopped { exit_code }) => format!("it has ended by itself (exit code {exit_code})"),
            other => format!("{other:?}"),
        };
        let errors = self.dir.path().join(format!("logs/{}.stderr.log", self.id));
        format!("{how}; {}; its errors: {:?}", self.memory(), std::fs::read_to_string(errors).unwrap_or_default())
    }

    /// The files that the sandbox keeps on the disk for its `/tmp`.
    fn tmp_files(&self) -> std::io::Result<usize> {
        Ok(std::fs::read_dir(self.dir.path().join("tmp").join(&self.id))?.count())
    }

    async fn remove(self) {
        ok(self.runtime.remove(&self.id, Duration::from_secs(1)).await, "remove");
    }
}

/// Gives it the profile of a build that has its workspace in `dir`. Returns where that is.
fn as_a_build(request: &mut CreateRequest, dir: &Path, workspace_bytes: u64) -> PathBuf {
    let workspace = dir.join("workspace");
    ok(std::fs::create_dir_all(&workspace), "workspace");
    request.builder = Some(BuilderProfile { cpu_weight: 10, workspace: workspace.clone(), workspace_bytes });
    (request.user, request.repeatable) = (Some((0, 0)), true);
    workspace
}

fn score(pid: u32) -> Option<i32> {
    std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).ok()?.trim().parse().ok()
}

fn cmdline(pid: u32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
        .unwrap_or_default()
}

/// All processes of the server.
fn all_processes() -> impl Iterator<Item = u32> {
    ok(std::fs::read_dir("/proc"), "/proc").flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok())
}

/// And their command lines.
fn cmdlines() -> String {
    all_processes().map(cmdline).collect::<Vec<_>>().join("\n")
}

/// The shims of a container: containerd has one for each task.
fn shims_of(id: &str) -> Vec<u32> {
    let is_shim = |line: String| line.contains("/containerd-shim-") && line.contains(id);
    all_processes().filter(|pid| is_shim(cmdline(*pid))).collect()
}

/// It answers nothing from now on.
fn hold(pid: u32) {
    assert!(ok(Command::new("kill").args(["-STOP", &pid.to_string()]).status(), "kill -STOP").success());
}

/// Where each runsc is that waits for a health command.
const WAITING: &str = "/sys/fs/cgroup/oxarium/health";
/// More than any health command here needs.
const LIMIT: Duration = Duration::from_secs(20);
/// So many starts are cut off, each one a little later.
const CUTS: u32 = 24;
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
    let of_the_build = Netns::new("oxa-gvisor-places-build");
    let mut all = vec![(500, app.id.clone())];
    for n in 0..4u8 {
        let mut request = app.request.clone();
        request.key = WorkloadKey::new(format!("0193dddd-0000-7000-8002-{n:012x}"), 1);
        request.spec.sandbox = validate::Sandbox::Runc;
        let score = match n {
            0 => {
                request.spec.sandbox = validate::Sandbox::Gvisor;
                let netns_path = of_the_build.path();
                request.network = WorkloadNetwork::Bridge { address: Ipv4Addr::new(10, 251, 0, 3), netns_path };
                as_a_build(&mut request, app.dir.path(), 64 * MIB);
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

/// What BuildKit does with a workspace. It says at the end what has worked.
const LAYERS: &str = r##"
import json, os, stat, struct, subprocess, time
os.chdir("/workspace")
said = {"before": os.listdir("."), "owner": [os.stat(".").st_uid, oct(os.stat(".").st_mode & 0o7777)]}
def attempt(name, what):
    try:
        said[name] = what() or "ok"
    except OSError as e:
        said[name] = os.strerror(e.errno)
def program():
    with open("program", "wb") as f:
        f.write(b"#!/bin/sh\necho ran\n")
    os.chmod("program", 0o4755)
    # cap_net_bind_service=ep, as `setcap` writes it.
    os.setxattr("program", "security.capability", struct.pack("<IIIII", 0x02000001, 1 << 10, 0, 0, 0))
    assert os.getxattr("program", "security.capability")[4:8] == struct.pack("<I", 1 << 10)
    assert os.stat("program").st_mode & stat.S_ISUID
    return subprocess.run(["./program"], capture_output=True, text=True).stdout.strip()
def opaque():
    os.mkdir("layer")
    os.setxattr("layer", "trusted.overlay.opaque", b"y")
    return os.getxattr("layer", "trusted.overlay.opaque").decode()
def layers():
    for d in ["lower", "upper", "work", "merged"]:
        os.mkdir(d)
    open("lower/gone", "w").close()
    subprocess.run(["mount", "-t", "overlay", "overlay", "-o", "lowerdir=lower,upperdir=upper,workdir=work", "merged"], check=True)
    os.unlink("merged/gone")
    subprocess.run(["umount", "merged"], check=True)
    # What a layer has in place of a file that is gone.
    gone = os.stat("upper/gone")
    return "whiteout" if stat.S_ISCHR(gone.st_mode) and gone.st_rdev == 0 else "something else"
def full():
    with open("large", "wb") as f:
        for n in range(400):
            f.write(b"x" * (1 << 20))
attempt("program", program)
attempt("opaque", opaque)
attempt("layers", layers)
attempt("full", full)
# More than the container's memory: it is on the disk, not in there.
said["written"] = os.stat("large").st_size >> 20
with open("/run/oxarium/build/said.json", "w") as f:
    json.dump(said, f)
while not os.path.exists("/run/oxarium/build/go"):
    time.sleep(0.1)
"##;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_build_has_a_workspace_of_its_own_that_keeps_what_layers_need() {
    let mut build = Sandbox::created("layers", &["python3", "-c", LAYERS], 192 * MIB, Vec::new()).await;
    ok(build.runtime.remove(&build.id, Duration::from_secs(1)).await, "remove");
    let workspace = as_a_build(&mut build.request, build.dir.path(), 300 * MIB);
    let spec_dir = build.dir.path().join("spec");
    ok(std::fs::create_dir(&spec_dir), "spec");
    // Of the server, and nothing for the build.
    ok(std::fs::write(workspace.join("of-the-server"), "x"), "a file");
    build.request.mounts.push(BindMount {
        source: spec_dir.clone(),
        destination: "/run/oxarium/build".into(),
        read_only: false,
    });
    ok(build.runtime.create(&build.request).await, "create");
    // It writes more than its memory holds, and waits for the disk at its limit.
    build.start_held().await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let said = loop {
        let said = std::fs::read(spec_dir.join("said.json")).ok();
        if let Some(said) = said.and_then(|said| serde_json::from_slice::<serde_json::Value>(&said).ok()) {
            break said;
        }
        let goes_on = Instant::now() < deadline && build.running().await;
        assert!(goes_on, "it has said nothing: {}", build.how_it_is().await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    println!("layers: {said}; {}", build.memory());
    let names = || -> Vec<String> {
        let entries = ok(std::fs::read_dir(&workspace), "the workspace").flatten();
        entries
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name != "of-the-server")
            .collect()
    };
    let store = names();
    let used = store.iter().map(|name| std::fs::metadata(workspace.join(name)).map_or(0, |m| m.blocks() * 512));
    let used = used.sum::<u64>() / MIB;
    println!("layers: on the server {store:?} with {used} MiB");
    ok(std::fs::write(spec_dir.join("go"), ""), "go");
    assert!(ok(build.runtime.wait_stopped(&build.id, Duration::from_secs(30)).await, "wait"), "it has not ended");
    let status = ok(build.runtime.inspect(&build.id).await, "inspect").and_then(|w| w.task).map(|t| t.status);
    ok(build.runtime.remove(&build.id, Duration::from_secs(1)).await, "remove");
    let left = names();

    assert_eq!(status, Some(TaskStatus::Stopped { exit_code: 0 }));
    assert_eq!((&said["before"], &said["owner"]), (&json!([]), &json!([0, "0o700"])));
    let worked = ["program", "opaque", "layers"].map(|name| said[name].as_str().unwrap_or_default().to_owned());
    assert_eq!(worked, ["ran", "y", "whiteout"]);
    assert_eq!(said["full"], "No space left on device");
    let written = said["written"].as_u64().unwrap_or_default();
    assert!((280..=300).contains(&written), "{written} MiB of 300");
    assert!(store.len() == 1 && store[0].starts_with(".gvisor.filestore.") && used >= 280, "{store:?}: {used} MiB");
    assert!(left.is_empty(), "left behind: {left:?}");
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
    sentry.into_iter().for_each(hold);
    let asked = Instant::now();
    let seen = ok(sandbox.runtime.inspect(&sandbox.id).await, "inspect");
    println!("stopped: after {} ms nobody knows whether it runs", asked.elapsed().as_millis());
    assert_eq!(seen.map(|w| (w.runs(), w.may_run())), Some((None, true)));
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

/// A start that was cut off can leave the cgroup of the sandbox, without its limits or with a part of it. runsc leaves a
/// cgroup as it is that it finds there, and the kernel ends at once whatever is started in one after `cgroup.kill`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn a_start_makes_a_cgroup_of_its_own_whatever_another_one_has_left() {
    let sandbox = Sandbox::created("left", &["python3", "-c", SLEEP], 128 * MIB, Vec::new()).await;
    let dir = sandbox.cgroup();
    let limits = || {
        let read = |file: &str| ok(std::fs::read_to_string(dir.join(file)), file);
        ["memory.max", "memory.high", "memory.swap.max", "pids.max"].map(read)
    };
    sandbox.start_held().await;
    let expected = limits();
    ok(sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await, "stop");
    for left in ["an empty one", "one after a kill", "one with a process"] {
        assert!(!dir.exists(), "before {left}");
        ok(std::fs::create_dir(&dir), left);
        let mut process = (left == "one with a process").then(|| ok(Command::new("sleep").arg("600").spawn(), "sleep"));
        match &process {
            Some(process) => ok(std::fs::write(dir.join("cgroup.procs"), process.id().to_string()), "cgroup.procs"),
            None if left == "one after a kill" => ok(std::fs::write(dir.join("cgroup.kill"), "1"), "cgroup.kill"),
            None => {}
        }
        sandbox.start_held().await;
        assert!(sandbox.running().await, "{left}");
        assert_eq!(limits(), expected, "{left}");
        if let Some(process) = &mut process {
            assert_eq!(ok(process.wait(), "its end").signal(), Some(9));
        }
        ok(sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await, "stop");
    }
    // Who stops it takes it away as well.
    ok(std::fs::create_dir(&dir), "a cgroup");
    ok(sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await, "stop");
    assert!(!dir.exists(), "it is still there");
    sandbox.remove().await;
}

/// An agent that ends while it starts an app leaves what is there at that moment. That may be a sandbox that has been
/// created and not started, of whose end nobody is told, or a part of one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd and runsc: CI runs it as root"]
async fn what_a_start_leaves_that_was_cut_off_is_not_in_the_way() {
    let sandbox = Sandbox::created("cut", &["python3", "-c", SLEEP], 128 * MIB, Vec::new()).await;
    let began = Instant::now();
    sandbox.start_held().await;
    let whole = began.elapsed();
    ok(sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await, "stop");
    let (mut found, mut in_the_way) = (BTreeMap::<String, u32>::new(), Vec::new());
    for part in 0..CUTS {
        let cut = whole * part / CUTS;
        let _ = tokio::time::timeout(cut, sandbox.runtime.start(&sandbox.id)).await;
        let task = ok(sandbox.runtime.inspect(&sandbox.id).await, "inspect").and_then(|w| w.task);
        let left = format!("{:?}", task.map(|task| task.status));
        let began = Instant::now();
        let ended = sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await;
        if ended.is_err() || began.elapsed() > Duration::from_secs(5) {
            in_the_way.push(format!("{left} after {cut:?}: {ended:?} in {:?}", began.elapsed()));
        }
        // containerd may still clean up, and the agent too starts an app again that has not started.
        let mut refused = Vec::new();
        while refused.len() < 5
            && let Err(e) = sandbox.runtime.start(&sandbox.id).await
        {
            refused.push(e.to_string());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if !sandbox.running().await {
            in_the_way.push(format!("{left} after {cut:?}: it does not start again: {refused:#?}"));
        }
        *found.entry(format!("{left}, {} starts more", refused.len() + 1)).or_default() += 1;
        ok(sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await, "stop");
    }
    println!("cut: {CUTS} starts were cut off within {whole:?}; there was {found:?}");
    assert!(in_the_way.is_empty(), "{in_the_way:#?}");
    sandbox.remove().await;
}

/// Starts a shim for a container as containerd does, and goes away as it does when nobody waits for the task any more: the
/// folder that the shim works in is gone, and so is who read its log. With `silent` that was before the shim had opened the
/// log. Then it waits for ever for somebody who reads it.
async fn leave_a_shim(program: &str, id: &str, silent: bool) {
    let ContainerdConfig { socket, namespace, .. } = config(Path::new("/nowhere"), Vec::new());
    let dir = ok(tempfile::tempdir(), "tempdir");
    let log = dir.path().join("log");
    assert!(ok(Command::new("mkfifo").arg(&log).status(), "mkfifo").success());
    ok(std::fs::write(dir.path().join("config.json"), "{}"), "config.json");
    let reader = (!silent).then(|| ok(File::options().read(true).write(true).open(&log), "its log"));
    let mut start = Command::new(shims().join(program));
    start.args(["-namespace", &namespace, "-address"]).arg(&socket).args([
        "-publish-binary",
        "true",
        "-id",
        id,
        "start",
    ]);
    start.env("TTRPC_ADDRESS", format!("{}.ttrpc", socket.display())).env("GRPC_ADDRESS", &socket);
    start.env("PATH", format!("{}:{}", shims().display(), std::env::var("PATH").unwrap_or_default()));
    let started = ok(start.current_dir(dir.path()).stdin(Stdio::null()).output(), program);
    assert!(started.status.success(), "{program}: {}", String::from_utf8_lossy(&started.stderr));
    let opens_its_log = |pid: &u32| {
        let files = std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
        files.into_iter().any(|file| std::fs::read_link(file.path()).is_ok_and(|to| to == log))
    };
    let began = Instant::now();
    while !shims_of(id).iter().any(opens_its_log) {
        assert!(began.elapsed() < Duration::from_secs(20), "{program} does not open its log: {:?}", shims_of(id));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop((reader, dir));
    assert_eq!(shims_of(id).len(), 1, "{program} is still there");
}

/// What there is of it beside what containerd says.
fn look(what: &str, id: &str, more: &str) {
    let out = ok(Command::new("bash").args(["dev/try/look.sh", id, more]).output(), "look");
    println!("== {what}\n{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

/// Starts it again and again, as the agent does, and says what comes of it.
async fn tries(sandbox: &Sandbox, what: &str, limit: Duration) {
    let (began, mut last, mut refused) = (Instant::now(), String::new(), 0);
    loop {
        let one = Instant::now();
        let Err(e) = sandbox.runtime.start(&sandbox.id).await else {
            println!("RESULT {what}: it starts after {:?}, {refused} refused before", began.elapsed());
            break;
        };
        refused += 1;
        if e.to_string() != last {
            last = e.to_string();
            println!("RESULT {what}: refused in {:?}, {:?} after the first: {last}", one.elapsed(), began.elapsed());
            look(&format!("{what}: refused"), &sandbox.id, "containerd");
        }
        if began.elapsed() > limit {
            println!("RESULT {what}: it does not start within {limit:?}, {refused} refused");
            look(&format!("{what}: given up"), &sandbox.id, "containerd");
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let began = Instant::now();
    println!("the stop: {:?} in {:?}", sandbox.runtime.stop(&sandbox.id, Duration::ZERO).await, began.elapsed());
}

/// Ends every shim of it, and lets containerd clean up.
async fn end_shims(id: &str) {
    let shims = shims_of(id);
    for pid in &shims {
        let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
    }
    if !shims.is_empty() {
        tokio::time::sleep(Duration::from_secs(7)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a look, no test"]
async fn what_is_there_after_a_start_that_was_cut_off() {
    let sandbox = Sandbox::created("lab", &["python3", "-c", SLEEP], 128 * MIB, Vec::new()).await;
    let id = sandbox.id.as_str();
    for silent in [true, false] {
        let what = format!("a shim made by hand, silent {silent}");
        leave_a_shim("containerd-shim-runsc-v1", id, silent).await;
        look(&what, id, "");
        tries(&sandbox, &what, Duration::from_secs(if silent { 240 } else { 90 })).await;
        // As it was, and with that shim ended from outside.
        end_shims(id).await;
        tries(&sandbox, &format!("{what}, then ended"), Duration::from_secs(40)).await;
        end_shims(id).await;
    }
    let (mut known, mut left, mut quick) = (0, 0, Vec::new());
    for n in 0..1200u32 {
        // Half a millisecond to 30 ms, three times.
        let cut = Duration::from_micros(500 + u64::from(n % 400) * 75);
        let _ = tokio::time::timeout(cut, sandbox.runtime.start(id)).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        if ok(sandbox.runtime.inspect(id).await, "inspect").and_then(|w| w.task).is_some() {
            known += 1;
        } else if !shims_of(id).is_empty() {
            left += 1;
            println!("RESULT cut after {cut:?}: containerd knows no task, and there is a shim");
            look("a shim that a cut has left", id, "");
            if left <= 3 {
                tries(&sandbox, "a shim that a cut has left", Duration::from_secs(60)).await;
            } else {
                let began = Instant::now();
                let how = sandbox.runtime.start(id).await.map(drop).map_err(|e| e.to_string());
                quick.push(format!("{how:?} in {:?}", began.elapsed()));
            }
            end_shims(id).await;
        }
        let _ = sandbox.runtime.stop(id, Duration::ZERO).await;
    }
    println!(
        "RESULT of 1200 starts that were cut off {left} left a shim that containerd does not know, {known} a task"
    );
    println!("RESULT the starts after the later ones: {quick:#?}");
    // How long the look at all processes takes that a start does now: with and without a task there is one.
    let mut took = Vec::new();
    for _ in 0..20 {
        let began = Instant::now();
        ok(sandbox.runtime.stop(id, Duration::ZERO).await, "stop");
        took.push(began.elapsed());
    }
    took.sort();
    println!("RESULT a stop without a task takes {:?}, among {} processes", took[10], all_processes().count());
    tries(&sandbox, "in the end", Duration::from_secs(30)).await;
    sandbox.remove().await;
}

/// It needs runc beside the shims.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd, runc and runsc: CI runs it as root"]
async fn the_shim_of_a_start_that_was_cut_off_is_not_in_the_way() {
    let app = Sandbox::created("shims", &["python3", "-c", SLEEP], 128 * MIB, Vec::new()).await;
    // A database has another shim.
    let mut request = app.request.clone();
    request.key = WorkloadKey::new(format!("0193dddd-0000-7000-8004-{:012x}", std::process::id()), 1);
    (request.spec.sandbox, request.kind, request.locked_down) = (validate::Sandbox::Runc, WorkloadKind::Postgres, true);
    let database = request.key.container_id();
    let _ = app.runtime.remove(&database, Duration::from_secs(1)).await;
    ok(app.runtime.create(&request).await, "create");
    for (program, id) in [("containerd-shim-runsc-v1", &app.id), ("containerd-shim-runc-v2", &database)] {
        for silent in [true, false] {
            leave_a_shim(program, id, silent).await;
            let began = Instant::now();
            ok(app.runtime.start(id).await, "start");
            println!("shims: {program}, silent {silent}: the next start took {} ms", began.elapsed().as_millis());
            assert!(began.elapsed() < Duration::from_secs(10), "{program}, silent {silent}: {:?}", began.elapsed());
            assert_eq!(shims_of(id).len(), 1, "{program}, silent {silent}");
            ok(app.runtime.stop(id, Duration::ZERO).await, "stop");
        }
        // Who stops it ends that shim as well.
        leave_a_shim(program, id, true).await;
        ok(app.runtime.stop(id, Duration::ZERO).await, "stop");
        assert!(shims_of(id).is_empty(), "{program} is still there");
    }
    ok(app.runtime.remove(&database, Duration::from_secs(1)).await, "remove");
    app.remove().await;
}

/// containerd waits for a shim for as long as it is there. It needs runc beside the shims.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, cgroup v2, containerd, runc and runsc: CI runs it as root"]
async fn what_has_a_shim_that_does_not_answer_ends_and_starts_again() {
    let app = Sandbox::start("shim", SLEEP, 128 * MIB).await;
    // A database has another shim.
    let mut request = app.request.clone();
    request.key = WorkloadKey::new(format!("0193dddd-0000-7000-8003-{:012x}", std::process::id()), 1);
    (request.spec.sandbox, request.kind, request.locked_down) = (validate::Sandbox::Runc, WorkloadKind::Postgres, true);
    let ids = [app.id.clone(), request.key.container_id()];
    ok(app.runtime.create(&request).await, "create");
    ok(app.runtime.start(&ids[1]).await, "start");
    for id in &ids {
        let shims = shims_of(id);
        assert_eq!(shims.len(), 1, "the shims of {id}: {shims:?}");
        shims.into_iter().for_each(hold);
    }
    let end = async |id: &str| {
        let began = Instant::now();
        ok(app.runtime.stop(id, Duration::from_secs(1)).await, "stop");
        println!("shim: {id} was ended without its shim in {} ms", began.elapsed().as_millis());
        began.elapsed()
    };
    let (first, second) = tokio::join!(end(&ids[0]), end(&ids[1]));
    assert!(first.max(second) < Duration::from_secs(40), "{first:?} {second:?}");
    let mounts = ok(std::fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let programs = cmdlines();
    for id in &ids {
        assert!(!programs.contains(id.as_str()) && !mounts.contains(id.as_str()), "something is left of {id}");
        ok(app.runtime.start(id).await, "the next start");
        assert!(
            ok(app.runtime.inspect(id).await, "inspect").is_some_and(|w| w.runs() == Some(true)),
            "{id} runs again"
        );
    }
    ok(app.runtime.remove(&ids[1], Duration::from_secs(1)).await, "remove");
    app.remove().await;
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
    // The same when containerd sleeps: the kernel ends it first, and the runtime sees it through.
    let began = Instant::now();
    assert!(sandbox.runtime.kill_first(&sandbox.id), "the kernel cannot end it");
    while !processes(&dir).is_empty() {
        assert!(began.elapsed() < Duration::from_secs(1), "it goes on");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let gone = began.elapsed();
    ok(sandbox.runtime.end_now(&sandbox.id).await, "end_now");
    println!("leak: gone after {} ms, and the runtime knew it after {}", gone.as_millis(), began.elapsed().as_millis());
    let status = ok(sandbox.runtime.inspect(&sandbox.id).await, "inspect").and_then(|w| w.task).map(|t| t.status);
    assert!(matches!(status, Some(TaskStatus::Stopped { exit_code }) if exit_code != 0), "{status:?}");
    sandbox.remove().await;
}
