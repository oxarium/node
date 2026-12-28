//! A database's memory is a guarantee, its page cache is not (fleet-protocol.md "A
//! self-hosted database's memory is a guarantee"): on a real cgroup v2, a database whose
//! limit is above its guarantee fills its page cache; another workload that then asks for
//! memory gets it, and nobody is OOM-killed.
//!
//! And all containers have one limit together ("All containers of a server have one limit
//! together"): the kernel ends an app for it, not a database, and it holds for those that run.
//! So have the sandboxes among them, with half of the processors and a speed of the disk for all of them ("Sandboxes").
//!
//! And whoever only looks at files gives their names back, and the agent keeps its own program.
//!
//! Needs root and a writable cgroup v2 hierarchy, so it is ignored by default; CI runs it
//! as root (`.github/workflows/ci.yml`, "Memory on a real cgroup").

use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use oxarium_node::cgroup::{
    CommonLook, forget_all_names, forget_names, keep_files, kill_all, limit_all, memory_look, oom_kills, own_ooms,
    page_cache_bytes, processes, protect_children, set_memory,
};
use oxarium_node::identity::WireguardKey;
use oxarium_node::sandbox::group::{self, Group};
use oxarium_node::sandbox::spec::Weights;
use oxarium_node::state::StateDir;

const MIB: u64 = 1 << 20;

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn read_u64(path: &Path) -> u64 {
    let text = ok(std::fs::read_to_string(path), &path.display().to_string());
    ok(text.trim().parse::<u64>(), &path.display().to_string())
}

/// `oom` and `oom_kill` of a cgroup's `memory.events` (the parent's count its children's).
fn ooms(dir: &Path) -> (u64, u64) {
    let text = ok(std::fs::read_to_string(dir.join("memory.events")), "memory.events");
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(' ')).and_then(|v| v.trim().parse().ok()))
            .unwrap_or(0)
    };
    (field("oom"), field("oom_kill"))
}

/// Runs `args` inside the cgroup `dir`: the shell moves itself there, then becomes the command.
fn run_in(dir: &Path, args: &str) -> bool {
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("echo $$ > \"$1/cgroup.procs\" && exec {args}"))
        .arg("sh")
        .arg(dir)
        .status();
    ok(status, args).success()
}

/// The test's cgroups, removed again whatever happens.
struct Tree {
    root: PathBuf,
    children: Vec<PathBuf>,
}

impl Drop for Tree {
    fn drop(&mut self) {
        for child in &self.children {
            let _ = std::fs::remove_dir(child);
        }
        let _ = std::fs::remove_dir(&self.root);
    }
}

#[test]
#[ignore = "needs root and cgroup v2: CI runs it as root"]
fn a_full_page_cache_gives_way_and_nobody_is_killed() {
    let root = PathBuf::from(format!("/sys/fs/cgroup/oxarium-memory-test-{}", std::process::id()));
    ok(std::fs::create_dir(&root), "the test's cgroup (root and cgroup v2 needed)");
    let (db, other) = (root.join("db"), root.join("other"));
    let mut tree = Tree { root: root.clone(), children: Vec::new() };
    // The test's "server": 1 GiB for everything below it.
    ok(std::fs::write(root.join("cgroup.subtree_control"), "+memory"), "enable the memory controller");
    ok(std::fs::write(root.join("memory.max"), (1024 * MIB).to_string()), "the server's memory");
    for child in [&db, &other] {
        ok(std::fs::create_dir(child), "a workload's cgroup");
        tree.children.push(child.clone());
        // No swap, as the agent's containers.
        let _ = std::fs::write(child.join("memory.swap.max"), "0");
    }
    // The database: guaranteed 256 MiB, allowed the whole server; the other one nothing.
    set_memory(Some(db.as_path()), 256 * MIB, Some(1024 * MIB));
    let _ = std::fs::write(other.join("memory.max"), (1024 * MIB).to_string());
    assert_eq!(read_u64(&db.join("memory.low")), 256 * MIB);
    assert_eq!(read_u64(&db.join("memory.max")), 1024 * MIB);
    assert_eq!(read_u64(&root.join("memory.low")), 256 * MIB, "the parent holds exactly the sum");

    // 800 MiB of data, written past the page cache so that the database's reads charge it.
    let data = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")), "a data directory");
    let file = data.path().join("table");
    let written = Command::new("dd")
        .args(["if=/dev/zero", "bs=1M", "count=800", "oflag=direct", "status=none"])
        .arg(format!("of={}", file.display()))
        .status();
    assert!(ok(written, "dd").success(), "writing the data");
    assert!(run_in(&db, &format!("dd if={} of=/dev/null bs=1M status=none", file.display())), "the database reads");
    let cache = page_cache_bytes(&db).unwrap_or(0);
    assert!(cache >= 600 * MIB, "the database's page cache is full: {} MiB", cache / MIB);

    // Another workload asks for 600 MiB of its own: it gets them from the cache.
    assert!(run_in(&other, "dd if=/dev/zero of=/dev/null bs=600M count=1 status=none"), "the other one got its memory");
    assert_eq!(ooms(&root), (0, 0), "nobody ran out of memory");
    assert_eq!(oom_kills(&db), Some(0));
    assert_eq!(oom_kills(&other), Some(0));
    assert!(read_u64(&db.join("memory.current")) < cache, "the database's cache gave way");

    // The children go: the parent's guarantee goes with them.
    for child in tree.children.drain(..) {
        ok(std::fs::remove_dir(&child), "remove a workload's cgroup");
    }
    protect_children(&root);
    assert_eq!(read_u64(&root.join("memory.low")), 0);
}

/// 40,000 files that a cgroup has made are in memory as its own, and stay there when it has no process any more. They go
/// when it is told so, before the cgroup does: what it still has then its parent gets. A few stay, and with them the
/// pages that they lie in.
#[test]
#[ignore = "needs root and cgroup v2: CI runs it as root"]
fn the_names_of_files_go_back_when_nobody_needs_them() {
    let root = PathBuf::from(format!("/sys/fs/cgroup/oxarium-names-test-{}", std::process::id()));
    ok(std::fs::create_dir(&root), "the test's cgroup (root and cgroup v2 needed)");
    let (first, second) = (root.join("first"), root.join("second"));
    let mut tree = Tree { root: root.clone(), children: Vec::new() };
    ok(std::fs::write(root.join("cgroup.subtree_control"), "+memory"), "enable the memory controller");
    let names = |dir: &Path| {
        let stat = ok(std::fs::read_to_string(dir.join("memory.stat")), "memory.stat");
        let line = stat.lines().find_map(|line| line.strip_prefix("slab_reclaimable "));
        line.and_then(|bytes| bytes.parse::<u64>().ok()).unwrap_or_else(|| panic!("{stat}")) / MIB
    };
    let data = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")), "a data directory");
    for (dir, forgets) in [(&first, true), (&second, false)] {
        ok(std::fs::create_dir(dir), "a cgroup");
        tree.children.push(dir.clone());
        let files = data.path().join(ok(dir.file_name().ok_or("no name"), "its name"));
        ok(std::fs::create_dir(&files), "a directory");
        let make = format!("sh -c 'cd {} && seq 40000 | xargs touch && sync -f .'", files.display());
        assert!(run_in(dir, &make), "making files");
        let had = names(dir);
        if forgets {
            forget_names(dir);
        }
        let (has, above) = (names(dir), names(&root));
        ok(std::fs::remove_dir(dir), "remove a cgroup");
        println!(
            "names of files: {had} MiB, then {has} MiB ({above} with the parent); {} MiB without it",
            names(&root)
        );
        assert!(had >= 24 && (has * 3 < had) == forgets, "{had} MiB, then {has} MiB");
    }
}

/// Where the server itself has no memory left the names of all files go, whoever has looked at them.
#[test]
#[ignore = "needs root, and the names of the whole machine go: CI runs it as root"]
fn the_names_of_all_files_go_at_once() {
    let names = || {
        let text = ok(std::fs::read_to_string("/proc/meminfo"), "/proc/meminfo");
        let line = text.lines().find_map(|line| line.strip_prefix("SReclaimable:")?.trim().strip_suffix(" kB"));
        line.and_then(|kib| kib.parse::<u64>().ok()).unwrap_or_else(|| panic!("{text}")) / 1024
    };
    let data = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")), "a data directory");
    // Whatever else runs here has names in memory too, and takes some again meanwhile.
    for n in 0..100_000 {
        ok(std::fs::write(data.path().join(n.to_string()), ""), "a file");
    }
    ok(Command::new("sync").status(), "sync");
    let had = names();
    forget_all_names();
    println!("names of files: {had} MiB, then {} MiB", names());
    assert!(had >= names() + 24, "{had} MiB, then {} MiB", names());
}

/// An agent that has joined, and waits for containerd.
#[test]
#[ignore = "needs a limit for locked memory as the agent's unit has it: CI runs it so"]
fn the_agents_program_stays_in_memory() {
    struct Agent(Child);
    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = (self.0.kill(), self.0.wait());
        }
    }
    let dir = ok(tempfile::tempdir(), "a directory");
    let at = |name: &str| dir.path().join(name);
    let state = ok(StateDir::open(at("state")), "the state");
    for path in [state.node_path(), state.key_path(), state.cert_path(), state.ca_path()] {
        ok(std::fs::write(path, ""), "the state");
    }
    let key = ok(WireguardKey::generate(), "a key");
    ok(std::fs::write(state.wireguard_key_path(), key.private_base64().as_bytes()), "the state");
    // It looks for the plugins of its network before it waits.
    ok(std::fs::create_dir(at("cni")), "a directory");
    for plugin in ["bridge", "static", "loopback"] {
        ok(std::fs::write(at("cni").join(plugin), ""), "a plugin");
    }
    let mut run = Command::new(env!("CARGO_BIN_EXE_oxarium-node"));
    run.arg("run").env("OXARIUM_NODE_STATE_DIR", at("state")).env("OXARIUM_NODE_RUN_DIR", at("run"));
    run.env("OXARIUM_NODE_LOG_DIR", at("log")).env("OXARIUM_NODE_CONTAINERD_SOCKET", at("nobody.sock"));
    run.env("OXARIUM_NODE_CNI_BIN_DIR", at("cni"));
    let agent = Agent(ok(run.spawn(), "the agent"));
    let mib = |name: &str| {
        let status = std::fs::read_to_string(format!("/proc/{}/status", agent.0.id())).unwrap_or_default();
        let kib = status.lines().find_map(|line| line.strip_prefix(name)?.trim().strip_suffix(" kB"));
        kib.and_then(|kib| kib.parse::<u64>().ok()).unwrap_or(0) / 1024
    };
    until("it keeps its program", || mib("VmLck:") > 0);
    println!("of its {} MiB of addresses {} are kept, {} in memory now", mib("VmSize:"), mib("VmLck:"), mib("VmRSS:"));
}

/// Runs a script inside the cgroup `dir` with this `oom_score_adj`.
fn start_in(dir: &Path, score: i32, script: &str) -> Child {
    let begin = format!("echo $$ > \"$1/cgroup.procs\" && echo {score} > /proc/$$/oom_score_adj && {script}");
    ok(Command::new("/bin/sh").arg("-c").arg(begin).arg("sh").arg(dir).spawn(), script)
}

/// What a container keeps itself.
fn own(dir: &Path) -> Option<u64> {
    memory_look(dir).map(|look| look.own)
}

/// What is left to all of them below their limit.
fn left(all: &Path) -> Option<u64> {
    CommonLook::at(all).and_then(|look| look.left())
}

/// A program that takes this much memory and keeps it: `tail` waits for the last line of what has none.
fn holds(mib: u32) -> String {
    format!("{{ head -c {mib}M /dev/zero; sleep 100; }} | tail > /dev/null")
}

fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "needs root and cgroup v2: CI runs it as root"]
fn an_app_ends_for_the_limit_of_all_containers_together_and_a_database_stays() {
    let root = PathBuf::from(format!("/sys/fs/cgroup/oxarium-ceiling-test-{}", std::process::id()));
    let (db, app) = (root.join("db"), root.join("app"));
    // The first start of the agent on a server: there is nothing yet.
    assert_eq!(limit_all(&root, None).ok(), Some(None));
    let _tree = Tree { root: root.clone(), children: vec![db.clone(), app.clone()] };
    ok(std::fs::write(root.join("cgroup.subtree_control"), "+memory"), "enable the memory controller");
    for child in [&db, &app] {
        ok(std::fs::create_dir(child), "a container's cgroup");
        let _ = std::fs::write(child.join("memory.swap.max"), "0");
        // Its own limit is above that of all together.
        ok(std::fs::write(child.join("memory.max"), (1024 * MIB).to_string()), "its limit");
    }
    let mut running = vec![start_in(&db, 200, &holds(100))];
    until("the database holds its memory", || own(&db) >= Some(100 * MIB));
    assert_eq!(left(&root), None);

    // An agent that knows the limit starts while the database runs: that goes on.
    assert_eq!(limit_all(&root, Some(512 * MIB)).ok(), Some(Some(512 * MIB)));
    let has = left(&root).unwrap_or_default() / MIB;
    assert!((348..=380).contains(&has), "{has} MiB are left of 512, less 32 that the kernel gives out bit by bit");

    // An app that takes all it can get, and nobody who ends it: the kernel does, at the limit itself. Before that it holds
    // the app back for so long that an agent has the time to choose one.
    let mut greedy = start_in(&app, 500, "exec tail /dev/zero");
    until("nothing is left", || left(&root) == Some(0) || oom_kills(&app) != Some(0));
    let began = Instant::now();
    let ended = ok(greedy.wait(), "the app");
    println!("it ends {} ms after the kernel has begun to hold it back", began.elapsed().as_millis());
    assert!(!ended.success(), "{ended}");
    assert!(began.elapsed() >= Duration::from_secs(3), "{:?}", began.elapsed());
    assert_eq!((oom_kills(&app), own_ooms(&app)), (Some(1), Some(0)), "not for its own limit");
    assert_eq!(oom_kills(&db), Some(0));

    // A server that is upgraded, whose containers hold more than the new limit: nobody ends for it.
    assert_eq!(limit_all(&root, None).ok(), Some(None));
    running.push(start_in(&app, 500, &holds(300)));
    until("the app holds its memory", || own(&app) >= Some(300 * MIB) || oom_kills(&app) != Some(1));
    let limit = || ok(limit_all(&root, Some(300 * MIB)), "the limit").unwrap_or_default() / MIB;
    let began = Instant::now();
    let above = limit();
    println!("they hold {:?}, and their limit is {above} MiB after {} ms", own(&root), began.elapsed().as_millis());
    assert!((490..530).contains(&above), "{above} MiB");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!((oom_kills(&app), oom_kills(&db)), (Some(1), Some(0)), "both go on");
    assert!(left(&root) > Some(0), "nobody is held back");
    assert!(own(&app) >= Some(300 * MIB) && own(&db) >= Some(100 * MIB));
    // The app ends, and the limit is where it belongs.
    ok(kill_all(&app), "the end of the app");
    until("the app is gone", || processes(&app).is_empty() && limit() == 300);
    assert_eq!(oom_kills(&db), Some(0));

    for child in [&db, &app] {
        ok(kill_all(child), "the end of the test");
    }
    for mut one in running {
        let _ = one.wait();
    }
    until("they are gone", || [&db, &app].iter().all(|child| processes(child).is_empty()));
}

#[test]
#[ignore = "needs root and cgroup v2: CI runs it as root"]
fn all_sandboxes_have_one_limit_and_one_share_together() {
    let root = PathBuf::from(format!("/sys/fs/cgroup/oxarium-sandboxes-test-{}", std::process::id()));
    let (all, one) = (group::dir(&root), group::dir(&root).join("one"));
    let _tree = Tree { root: root.clone(), children: vec![one.clone(), all.clone()] };
    ok(std::fs::create_dir(&root), "the cgroup of all containers");
    let data = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")), "a data directory");
    let group = Group::new(root.clone(), data.path().to_owned());
    let set = |mib: u64| ok(group.set(mib * MIB, Weights { cpu: 10, io: 10 }), "the cgroup of all sandboxes");
    let limits = || ["memory.high", "memory.max"].map(|file| read_u64(&all.join(file)) / MIB);
    // Nobody has had a limit in it: the kernel hands none down before it is asked to.
    set(300);
    assert_eq!((limits(), read_u64(&all.join("cpu.weight"))), ([332, 364], 10));
    println!("io.weight: {:?}", std::fs::read_to_string(all.join("io.weight")));

    ok(std::fs::create_dir(&one), "a sandbox's cgroup");
    let processors = |dir: &Path| ok(std::fs::read_to_string(dir.join("cpuset.cpus.effective")), "its processors");
    let (everybodys, theirs) = (processors(&root), processors(&all));
    println!("of the processors {} theirs are {}", everybodys.trim(), theirs.trim());
    assert_ne!(everybodys, theirs, "the others have some that no sandbox is on");
    let on_these = format!("grep -qP '^Cpus_allowed_list:\\t{}$' /proc/self/status", theirs.trim());
    assert!(run_in(&one, &on_these), "a sandbox runs on other ones");
    let write = |dir: &Path| {
        let began = Instant::now();
        let file = data.path().join("written");
        assert!(run_in(
            dir,
            &format!("dd if=/dev/zero of={} bs=1M count=300 oflag=direct status=none", file.display())
        ));
        began.elapsed()
    };
    let (before, others) = (write(&one), write(&root.join("..")));
    println!("300 MiB to the disk: {before:?} as a sandbox, {others:?} as somebody else");
    assert!(before > Duration::from_millis(2500), "{before:?}: others can still use the disk");
    let mut runs = start_in(&one, 700, &holds(200));
    until("it holds its memory", || own(&all) >= Some(200 * MIB));
    set(100);
    assert!(limits()[0] >= 232, "{:?}: it is not held back for a limit that came later", limits());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!((ooms(&all), own(&all) >= Some(200 * MIB)), ((0, 0), true), "and it goes on");
    ok(kill_all(&one), "its end");
    let _ = runs.wait();
    until("the limit is where it belongs", || {
        set(100);
        limits() == [132, 164]
    });

    // One that has no limit of its own ends at that of all of them.
    let mut greedy = start_in(&one, 700, "exec tail /dev/zero");
    let ended = ok(greedy.wait(), "the greedy one");
    assert!(!ended.success() && ooms(&all).1 >= 1, "{ended}");
    until("it is gone", || processes(&one).is_empty());
}

#[test]
#[ignore = "needs root and cgroup v2: CI runs it as root"]
fn what_an_app_reads_all_the_time_stays_with_it_while_another_takes_all_there_is() {
    let root = PathBuf::from(format!("/sys/fs/cgroup/oxarium-files-test-{}", std::process::id()));
    let (quiet, greedy) = (root.join("quiet"), root.join("greedy"));
    assert_eq!(limit_all(&root, Some(256 * MIB)).ok(), Some(Some(256 * MIB)));
    let _tree = Tree { root: root.clone(), children: vec![quiet.clone(), greedy.clone()] };
    ok(std::fs::write(root.join("cgroup.subtree_control"), "+memory"), "enable the memory controller");
    for child in [&quiet, &greedy] {
        ok(std::fs::create_dir(child), "a container's cgroup");
        let _ = std::fs::write(child.join("memory.swap.max"), "0");
    }
    // Its program, written past the page cache so that it is the app's when the app reads it.
    let data = ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")), "a data directory");
    let program = data.path().join("program");
    let written = Command::new("dd")
        .args(["if=/dev/zero", "bs=1M", "count=24", "oflag=direct", "status=none"])
        .arg(format!("of={}", program.display()))
        .status();
    assert!(ok(written, "dd").success(), "writing the program");
    let files = || page_cache_bytes(&quiet).unwrap_or(0) / MIB;
    let [taken, kept] = [None, Some(64 * MIB)].map(|keep| {
        assert!(run_in(&quiet, &format!("dd if={} of=/dev/null bs=1M status=none", program.display())), "it reads");
        assert!(files() >= 20, "{} MiB are in memory", files());
        keep_files(&root, keep);
        let mut one = start_in(&greedy, 500, "exec tail /dev/zero");
        until("hardly anything is left", || left(&root).is_some_and(|left| left < 28 * MIB));
        std::thread::sleep(Duration::from_millis(500));
        let still = files();
        assert_eq!(oom_kills(&greedy), Some(0), "it goes on, held back");
        ok(kill_all(&greedy), "the end of the greedy one");
        let _ = one.wait();
        until("it is gone", || processes(&greedy).is_empty() && left(&root) > Some(100 * MIB));
        still
    });
    println!("of the 24 MiB of its program {taken} were left to it, and {kept} when they are kept");
    assert!(taken < 12, "the test proves nothing: {taken}");
    assert!(kept >= 20, "{kept}");
    keep_files(&root, None);
    assert_eq!([&quiet, &greedy].map(|child| read_u64(&child.join("memory.min"))), [0, 0]);
}
