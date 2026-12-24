//! A database's memory is a guarantee, its page cache is not (fleet-protocol.md "A
//! self-hosted database's memory is a guarantee"): on a real cgroup v2, a database whose
//! limit is above its guarantee fills its page cache; another workload that then asks for
//! memory gets it, and nobody is OOM-killed.
//!
//! Needs root and a writable cgroup v2 hierarchy, so it is ignored by default; CI runs it
//! as root (`.github/workflows/ci.yml`, "Memory on a real cgroup").

use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::process::Command;

use oxarium_node::cgroup::{oom_kills, page_cache_bytes, protect_children, set_memory};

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
