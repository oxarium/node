//! Small cgroup v2 helpers shared by the instance supervisors: the CPU
//! weight and the start boost of a starting task (and of a restore's
//! replay), a task's memory guarantee and limit, the OOM-kill counter, the
//! end of every process of a cgroup, what the kernel does at an OOM, and how
//! much a task waits for memory, and whether it is for the disk.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::task::JoinHandle;

/// The CPU limit of a starting task, lifted until `grace` after it is ready
/// ([`StartBoost::settle`]) and for `max` at most. Works on the cgroup v2
/// file directly: the container keeps the limit of its specification, which
/// is written back (at once when the value is dropped).
///
/// A start needs its CPU at once (a database about 80 ms, a Node.js server a
/// few hundred); under a small CFS quota that burst is stretched over many
/// periods and the client that woke the instance pays for it.
pub struct StartBoost {
    restore: Option<(PathBuf, String)>,
    timer: Option<JoinHandle<()>>,
}

impl StartBoost {
    pub fn begin(cgroup_dir: Option<PathBuf>, max: Duration) -> Self {
        Self::lift(cgroup_dir, max, None)
    }

    /// As [`StartBoost::begin`], but up to `ceiling_millis` of CPU instead of
    /// no limit: for long foreground work (a restore's WAL replay) on a node
    /// shared with other workloads. Nothing changes when the limit is already
    /// at or above the ceiling.
    pub fn begin_up_to(cgroup_dir: Option<PathBuf>, max: Duration, ceiling_millis: u64) -> Self {
        Self::lift(cgroup_dir, max, Some(ceiling_millis))
    }

    fn lift(cgroup_dir: Option<PathBuf>, max: Duration, ceiling_millis: Option<u64>) -> Self {
        let none = Self { restore: None, timer: None };
        let Some(file) = cgroup_dir.map(|d| d.join("cpu.max")) else { return none };
        let Ok(limit) = std::fs::read_to_string(&file) else { return none };
        let limit = limit.trim().to_owned();
        // "<quota> <period>": nothing to lift when the quota is already "max".
        let Some((quota, period)) = limit.split_once(' ') else { return none };
        if quota == "max" {
            return none;
        }
        let lifted = match ceiling_millis {
            None => format!("max {period}"),
            Some(millis) => {
                let (Ok(quota), Ok(period_us)) = (quota.parse::<u64>(), period.parse::<u64>()) else { return none };
                let ceiling = millis.saturating_mul(period_us) / 1000;
                if ceiling <= quota {
                    return none;
                }
                format!("{ceiling} {period}")
            }
        };
        if std::fs::write(&file, lifted).is_err() {
            return none;
        }
        let mut boost = Self { restore: Some((file, limit)), timer: None };
        boost.restore_after(max);
        boost
    }

    /// The workload is ready: the limit comes back after `grace`, so that
    /// its first requests (the client that woke it) are not throttled either.
    pub fn settle(&mut self, grace: Duration) {
        self.restore_after(grace);
    }

    fn restore_after(&mut self, delay: Duration) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        let Some((file, limit)) = self.restore.clone() else { return };
        self.timer = Some(tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            // The cgroup is gone when the task died: nothing to restore then.
            let _ = std::fs::write(&file, &limit);
        }));
    }
}

impl Drop for StartBoost {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        if let Some((file, limit)) = self.restore.take() {
            let _ = std::fs::write(&file, &limit);
        }
    }
}

/// `cpu.weight` of the built-in routers: everything waits for them.
pub const ROUTER_CPU_WEIGHT: u64 = 2_000;

/// A task's share of the CPUs while they are busy (fleet-protocol.md "CPU is
/// a share"): `cpu_millis` × 0.4, from 100 (the kernel's default) to 10 000.
pub fn cpu_weight(cpu_millis: u32, router: bool) -> u64 {
    if router { ROUTER_CPU_WEIGHT } else { (u64::from(cpu_millis) * 2 / 5).clamp(100, 10_000) }
}

/// Writes [`cpu_weight`] into a task's cgroup right after its start. runc
/// and runsc convert a spec's shares each their own way, so the agent writes
/// the weight itself. A failure is a warning: the task runs with weight 100.
pub fn set_cpu_weight(cgroup_dir: Option<&Path>, cpu_millis: u32, router: bool) {
    let Some(dir) = cgroup_dir else { return };
    write_cpu_weight(dir, cpu_weight(cpu_millis, router));
}

pub fn write_cpu_weight(cgroup_dir: &Path, weight: u64) {
    if let Err(e) = std::fs::write(cgroup_dir.join("cpu.weight"), weight.to_string()) {
        tracing::warn!(cgroup = %cgroup_dir.display(), weight, error = %e, "cannot set the CPU weight of a task");
    }
}

/// `memory.low` of each built-in router: what every connection of the server
/// depends on is protected before any tenant (fleet-protocol.md).
pub const ROUTER_MEMORY_LOW_BYTES: u64 = 32 << 20;

/// Writes a task's memory guarantee (`memory.low`) and, when given, its limit
/// (`memory.max`) into its cgroup, live: nothing restarts. Then the parent's
/// `memory.low` becomes the sum of its children's ([`protect_children`]). A
/// failure is a warning: the task keeps what it has.
pub fn set_memory(cgroup_dir: Option<&Path>, low: u64, max: Option<u64>) {
    let Some(dir) = cgroup_dir else { return };
    if let Some(max) = max
        && let Err(e) = std::fs::write(dir.join("memory.max"), max.to_string())
    {
        tracing::warn!(cgroup = %dir.display(), max, error = %e, "cannot set the memory limit of a task");
    }
    if let Err(e) = std::fs::write(dir.join("memory.low"), low.to_string()) {
        tracing::warn!(cgroup = %dir.display(), low, error = %e, "cannot set the memory guarantee of a task");
    }
    if let Some(parent) = dir.parent() {
        protect_children(parent);
    }
}

/// What an app may take above its limit before the kernel ends it: a sixteenth, and a 64th of what is above 192 MiB.
/// The further an app is in there, the longer it waits for each piece of memory. More room would hold more programs that
/// write at the same time, but one that takes more and more memory would be there for longer: about four seconds with
/// this much.
pub fn room_above(limit: u64) -> u64 {
    const FIRST: u64 = 192 << 20;
    limit.min(FIRST) / 16 + limit.saturating_sub(FIRST) / 64
}

/// Makes an app wait at its memory limit (`memory.high`) and ends it a little above ([`room_above`], `memory.max`), live.
///
/// With `memory.max` alone the kernel ends an app that writes a large file fast, wherever the file lies: until it is on
/// the disk it is memory of the app that nobody can take back, and the kernel holds a writer back by numbers that it
/// brings up to date about every two seconds. Who fills its limit sooner is over before. At `memory.high` it waits for
/// the disk instead. A failure is a warning: the task keeps what it has.
pub fn hold_at(cgroup_dir: Option<&Path>, limit: u64) {
    let Some(dir) = cgroup_dir else { return };
    for (file, bytes) in [("memory.max", limit.saturating_add(room_above(limit))), ("memory.high", limit)] {
        let (file, bytes) = (dir.join(file), bytes.to_string());
        // The kernel makes whoever writes it wait until the app is below it: not for nothing.
        if std::fs::read_to_string(&file).is_ok_and(|now| now.trim() == bytes) {
            continue;
        }
        if let Err(e) = std::fs::write(&file, &bytes) {
            tracing::warn!(file = %file.display(), bytes, error = %e, "cannot set the memory limit of an app");
        }
    }
}

/// `memory.low` of `parent` (the agent's `/oxarium`) = exactly the sum of its
/// children's. cgroup2 is mounted with `memory_recursiveprot`: protection the
/// parent has beyond that would go to children that were promised nothing, and
/// without it the children's would not hold. Run again when a child goes.
pub fn protect_children(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else { return };
    let sum = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| std::fs::read_to_string(e.path().join("memory.low")).ok())
        .filter_map(|v| v.trim().parse::<u64>().ok())
        .fold(0u64, u64::saturating_add);
    let file = parent.join("memory.low");
    if std::fs::read_to_string(&file).ok().and_then(|v| v.trim().parse::<u64>().ok()) == Some(sum) {
        return;
    }
    if let Err(e) = std::fs::write(&file, sum.to_string()) {
        tracing::warn!(cgroup = %parent.display(), sum, error = %e, "cannot set the memory guarantee of the workloads");
    }
}

/// The page cache of a cgroup: `file` less `shmem` of its `memory.stat`
/// (shared memory is counted in `file` but is no cache the kernel can take
/// back). `None` when the cgroup is gone.
pub fn page_cache_bytes(cgroup_dir: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(cgroup_dir.join("memory.stat")).ok()?;
    Some(parse_page_cache(&text))
}

fn parse_page_cache(stat: &str) -> u64 {
    let field = |name: &str| field(stat, name).unwrap_or(0);
    field("file").saturating_sub(field("shmem"))
}

/// Whether what a task waits for at its memory limit is the disk: at least half of its page cache is not written yet
/// (`file_dirty` and `file_writeback` of its `memory.stat`), and that is no trifle beside its memory.
pub fn waits_for_disk(cgroup_dir: &Path) -> bool {
    let Ok(stat) = std::fs::read_to_string(cgroup_dir.join("memory.stat")) else { return false };
    let field = |name: &str| field(&stat, name).unwrap_or(0);
    let unwritten = field("file_dirty").saturating_add(field("file_writeback"));
    let cache = parse_page_cache(&stat);
    unwritten.saturating_mul(2) >= cache && unwritten.saturating_mul(32) >= cache.saturating_add(field("anon"))
}

/// `oom_kill` of the cgroup's `memory.events`: how many processes of the
/// cgroup the kernel killed for memory. `None` when the cgroup is gone.
pub fn oom_kills(cgroup_dir: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(cgroup_dir.join("memory.events")).ok()?;
    parse_oom_kills(&text)
}

fn parse_oom_kills(events: &str) -> Option<u64> {
    events.lines().find_map(|l| l.strip_prefix("oom_kill ").and_then(|v| v.trim().parse().ok()))
}

/// Ends every process of the cgroup and of the cgroups below it at once
/// (`cgroup.kill`, kernel 5.14): the kernel sends SIGKILL itself, also to
/// stopped and frozen processes, and asks nothing inside the cgroup (a
/// sandbox that crawls or does not answer cannot delay it). `Ok(false)` when
/// the cgroup has no such file: it is gone, or the kernel is older.
pub fn kill_all(cgroup_dir: &Path) -> std::io::Result<bool> {
    match std::fs::write(cgroup_dir.join("cgroup.kill"), "1") {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Lets no process of the cgroup and of the cgroups below it run any more, or lets them go on
/// (`cgroup.freeze`). One that is gone has none.
pub fn freeze(cgroup_dir: &Path, frozen: bool) -> std::io::Result<()> {
    match std::fs::write(cgroup_dir.join("cgroup.freeze"), if frozen { "1" } else { "0" }) {
        Err(e) if is_gone(&e) => Ok(()),
        written => written,
    }
}

/// Whether the cgroup is to be frozen. The processes stop a little later ([`is_frozen`]).
pub fn wants_frozen(cgroup_dir: &Path) -> bool {
    std::fs::read_to_string(cgroup_dir.join("cgroup.freeze")).is_ok_and(|v| v.trim() == "1")
}

/// Whether every process of the cgroup has stopped, or it has none.
pub fn is_frozen(cgroup_dir: &Path) -> bool {
    match std::fs::read_to_string(cgroup_dir.join("cgroup.events")) {
        Ok(events) => field(&events, "frozen") == Some(1) || field(&events, "populated") == Some(0),
        Err(e) => is_gone(&e),
    }
}

fn is_gone(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(nix::errno::Errno::ENODEV as i32)
}

/// The processes of the cgroup and of the cgroups below it.
pub fn processes(cgroup_dir: &Path) -> Vec<u32> {
    let mut pids = Vec::new();
    let mut dirs = vec![cgroup_dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        if let Ok(text) = std::fs::read_to_string(dir.join("cgroup.procs")) {
            pids.extend(text.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            dirs.extend(
                entries.filter_map(Result::ok).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()),
            );
        }
    }
    pids
}

/// `memory.oom.group`: whether the kernel ends the whole cgroup at an OOM
/// rather than one process of it. `None` when the cgroup is gone.
pub fn oom_group(cgroup_dir: &Path) -> Option<bool> {
    std::fs::read_to_string(cgroup_dir.join("memory.oom.group")).ok().map(|v| v.trim() == "1")
}

pub fn set_oom_group(cgroup_dir: &Path) -> std::io::Result<()> {
    std::fs::write(cgroup_dir.join("memory.oom.group"), "1")
}

/// How full a task's memory is and how long it waited for memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStall {
    /// `memory.current`.
    pub current: u64,
    /// Its limit: the lower one of `memory.high` ([`hold_at`]) and `memory.max`; `None` when unlimited.
    pub max: Option<u64>,
    /// `total` of the `full` line of `memory.pressure`: microseconds in which
    /// every process of the cgroup waited for memory. `None` without PSI.
    pub full_stall_us: Option<u64>,
    /// `high` and `max` of `memory.events` (times the limit was hit) and
    /// `workingset_refault_file` of `memory.stat` (file pages read again
    /// right after the kernel took them): only read without PSI.
    pub limit_hits: u64,
    pub refaults: u64,
}

/// `memory.current` of a cgroup. `None` when it is gone.
pub fn memory_current(cgroup_dir: &Path) -> Option<u64> {
    std::fs::read_to_string(cgroup_dir.join("memory.current")).ok()?.trim().parse().ok()
}

/// [`MemoryStall`] of a cgroup: four small files with PSI (`memory.current`,
/// `memory.high`, `memory.max`, `memory.pressure`), two more without. `None`
/// when the cgroup is gone.
pub fn memory_stall(cgroup_dir: &Path) -> Option<MemoryStall> {
    let read = |name: &str| std::fs::read_to_string(cgroup_dir.join(name)).ok();
    let current = read("memory.current")?.trim().parse().ok()?;
    let max = ["memory.high", "memory.max"].into_iter().filter_map(|name| read(name)?.trim().parse().ok()).min();
    let full_stall_us = read("memory.pressure").as_deref().and_then(parse_full_stall);
    let (mut limit_hits, mut refaults) = (0, 0);
    if full_stall_us.is_none() {
        let events = read("memory.events").unwrap_or_default();
        limit_hits = ["high", "max"].into_iter().filter_map(|name| field(&events, name)).sum();
        refaults = read("memory.stat").as_deref().and_then(|t| field(t, "workingset_refault_file")).unwrap_or(0);
    }
    Some(MemoryStall { current, max, full_stall_us, limit_hits, refaults })
}

/// `total=` of the `full` line of a PSI file.
fn parse_full_stall(pressure: &str) -> Option<u64> {
    let line = pressure.lines().find(|l| l.starts_with("full "))?;
    line.split_whitespace().find_map(|w| w.strip_prefix("total=")).and_then(|v| v.parse().ok())
}

/// The value of `name` in a flat keyed cgroup file ("name value" lines).
fn field(text: &str, name: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(' ')).and_then(|v| v.trim().parse().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_weight_follows_cpu_millis() {
        assert_eq!(cpu_weight(10, false), 100, "at least the kernel's default");
        assert_eq!(cpu_weight(250, false), 100);
        assert_eq!(cpu_weight(500, false), 200);
        assert_eq!(cpu_weight(2_000, false), 800);
        assert_eq!(cpu_weight(256_000, false), 10_000, "at most 10 000");
        assert_eq!(cpu_weight(250, true), ROUTER_CPU_WEIGHT);
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        set_cpu_weight(Some(dir.path()), 1_000, false);
        assert_eq!(std::fs::read_to_string(dir.path().join("cpu.weight")).unwrap_or_default(), "400");
        // A cgroup that is gone: a warning, nothing else.
        set_cpu_weight(Some(&dir.path().join("gone")), 1_000, false);
        set_cpu_weight(None, 1_000, false);
    }

    #[test]
    fn a_guarantee_is_written_live_and_the_parent_holds_exactly_the_sum() {
        let root = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let (db, router, app) = (root.path().join("db"), root.path().join("router"), root.path().join("app"));
        for d in [&db, &router, &app] {
            std::fs::create_dir(d).unwrap_or_else(|e| panic!("{e}"));
        }
        let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
        set_memory(Some(&db), 256 << 20, Some(2 << 30));
        assert_eq!(read(&db.join("memory.max")), (2u64 << 30).to_string());
        assert_eq!(read(&db.join("memory.low")), (256u64 << 20).to_string());
        set_memory(Some(&router), ROUTER_MEMORY_LOW_BYTES, None);
        assert!(!router.join("memory.max").exists(), "no limit given: the spec's stays");
        // The app was promised nothing: no file, it adds nothing.
        assert_eq!(read(&root.path().join("memory.low")), ((256u64 << 20) + ROUTER_MEMORY_LOW_BYTES).to_string());
        // A child goes: the parent's shrinks with it.
        std::fs::remove_dir_all(&db).unwrap_or_else(|e| panic!("{e}"));
        protect_children(root.path());
        assert_eq!(read(&root.path().join("memory.low")), ROUTER_MEMORY_LOW_BYTES.to_string());
        set_memory(None, 1, None);
    }

    #[test]
    fn the_page_cache_is_file_without_shared_memory() {
        let stat = "anon 1000\nfile 9000\nkernel 50\nshmem 2000\nfile_mapped 700\nfile_dirty 10\n";
        assert_eq!(parse_page_cache(stat), 7000);
        assert_eq!(parse_page_cache("anon 1\n"), 0);
        assert_eq!(parse_page_cache("file 10\nshmem 20\n"), 0, "never below zero");
    }

    #[test]
    fn start_boost_lifts_the_cpu_limit_and_puts_it_back() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap_or_else(|e| panic!("{e}"));
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
            let file = dir.path().join("cpu.max");
            let read = || std::fs::read_to_string(&file).unwrap_or_default();
            let max = Duration::from_secs(15);
            std::fs::write(&file, "5000 100000\n").unwrap_or_else(|e| panic!("{e}"));
            let mut boost = StartBoost::begin(Some(dir.path().to_path_buf()), max);
            assert_eq!(read(), "max 100000");
            // Ready: still lifted during the grace, restored after it.
            boost.settle(Duration::from_millis(40));
            assert_eq!(read(), "max 100000");
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert_eq!(read(), "5000 100000");
            drop(boost);
            assert_eq!(read(), "5000 100000");
            // Dropped while lifted (failed start, next start): restored at once.
            drop(StartBoost::begin(Some(dir.path().to_path_buf()), max));
            assert_eq!(read(), "5000 100000");
            // Never lifted for longer than `max`, ready or not.
            let boost = StartBoost::begin(Some(dir.path().to_path_buf()), Duration::from_millis(40));
            assert_eq!(read(), "max 100000");
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert_eq!(read(), "5000 100000");
            drop(boost);
            // No limit, no cgroup: nothing happens.
            std::fs::write(&file, "max 100000\n").unwrap_or_else(|e| panic!("{e}"));
            drop(StartBoost::begin(Some(dir.path().to_path_buf()), max));
            assert_eq!(read(), "max 100000\n");
            drop(StartBoost::begin(Some(dir.path().join("missing")), max));
            drop(StartBoost::begin(None, max));
        });
    }

    #[test]
    fn a_capped_boost_lifts_to_its_ceiling_only() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap_or_else(|e| panic!("{e}"));
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
            let file = dir.path().join("cpu.max");
            let read = || std::fs::read_to_string(&file).unwrap_or_default();
            let max = Duration::from_secs(15);
            // 250 millicores, lifted to 2 cores and back.
            std::fs::write(&file, "25000 100000\n").unwrap_or_else(|e| panic!("{e}"));
            let mut boost = StartBoost::begin_up_to(Some(dir.path().to_path_buf()), max, 2000);
            assert_eq!(read(), "200000 100000");
            boost.settle(Duration::from_millis(20));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(read(), "25000 100000");
            drop(boost);
            // Already above the ceiling, or unlimited: left alone.
            std::fs::write(&file, "300000 100000\n").unwrap_or_else(|e| panic!("{e}"));
            drop(StartBoost::begin_up_to(Some(dir.path().to_path_buf()), max, 2000));
            assert_eq!(read(), "300000 100000\n");
            std::fs::write(&file, "max 100000\n").unwrap_or_else(|e| panic!("{e}"));
            drop(StartBoost::begin_up_to(Some(dir.path().to_path_buf()), max, 2000));
            assert_eq!(read(), "max 100000\n");
        });
    }

    #[test]
    fn a_cgroup_is_killed_and_read() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = dir.path();
        let write = |p: &Path, v: &str| std::fs::write(p, v).unwrap_or_else(|e| panic!("{e}"));
        // `cgroup.kill` exists in every cgroup of a new kernel; here it is a plain file.
        write(&root.join("cgroup.kill"), "");
        assert!(kill_all(root).unwrap_or(false));
        assert_eq!(std::fs::read_to_string(root.join("cgroup.kill")).unwrap_or_default(), "1");
        assert!(!kill_all(&root.join("gone")).unwrap_or(true), "a cgroup that is gone: nothing to kill");
        // The processes of the cgroup and of the ones below it.
        write(&root.join("cgroup.procs"), "10\n11\n");
        std::fs::create_dir(root.join("sub")).unwrap_or_else(|e| panic!("{e}"));
        write(&root.join("sub/cgroup.procs"), "12\n");
        let mut pids = processes(root);
        pids.sort_unstable();
        assert_eq!(pids, vec![10, 11, 12]);
        assert!(processes(&root.join("gone")).is_empty());
        assert_eq!(oom_group(root), None);
        set_oom_group(root).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(oom_group(root), Some(true));
        write(&root.join("memory.oom.group"), "0\n");
        assert_eq!(oom_group(root), Some(false));
    }

    #[test]
    fn how_long_a_task_waited_for_memory() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = dir.path();
        let write = |name: &str, v: &str| std::fs::write(root.join(name), v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(memory_stall(root), None, "no cgroup");
        write("memory.current", "134000000\n");
        write("memory.max", "max\n");
        write("memory.high", "max\n");
        write("memory.events", "low 0\nhigh 2\nmax 39\noom 0\noom_kill 0\n");
        write("memory.stat", "anon 1\nworkingset_refault_anon 5\nworkingset_refault_file 900\n");
        // Without PSI: the limit's hits and the refaults instead.
        assert_eq!(
            memory_stall(root),
            Some(MemoryStall { current: 134_000_000, max: None, full_stall_us: None, limit_hits: 41, refaults: 900 })
        );
        write("memory.max", "134217728\n");
        write(
            "memory.pressure",
            "some avg10=80.00 avg60=20.00 avg300=5.00 total=9000000\nfull avg10=61.50 avg60=15.00 avg300=3.00 total=7000000\n",
        );
        assert_eq!(
            memory_stall(root),
            Some(MemoryStall {
                current: 134_000_000,
                max: Some(134_217_728),
                full_stall_us: Some(7_000_000),
                limit_hits: 0,
                refaults: 0
            })
        );
        // Where it waits already is its limit.
        write("memory.high", "126000000\n");
        assert_eq!(memory_stall(root).and_then(|stall| stall.max), Some(126_000_000));
        assert_eq!(parse_full_stall("some avg10=0.00 avg60=0.00 avg300=0.00 total=5\n"), None);
    }

    #[test]
    fn an_app_waits_at_its_limit_and_ends_a_little_above() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for (limit, room) in [(64, 4), (192, 12), (256, 13), (1024, 25), (8192, 137)] {
            hold_at(Some(dir.path()), limit << 20);
            let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
            let expected = ((limit << 20).to_string(), ((limit + room) << 20).to_string());
            assert_eq!((read("memory.high"), read("memory.max")), expected, "{limit} MiB");
        }
        // A cgroup that is gone: a warning, nothing else.
        hold_at(Some(&dir.path().join("gone")), 1 << 20);
        hold_at(None, 1 << 20);
    }

    #[test]
    fn who_waits_for_the_disk_has_written_what_is_not_there_yet() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let waits = |anon: u64, file: u64, dirty: u64, writeback: u64| {
            let mib = |n: u64| n << 20;
            let stat = format!(
                "anon {}\nfile {}\nshmem {}\nfile_mapped 5\nfile_dirty {}\nfile_writeback {}\n",
                mib(anon),
                mib(file + 3),
                mib(3),
                mib(dirty),
                mib(writeback)
            );
            std::fs::write(dir.path().join("memory.stat"), stat).unwrap_or_else(|e| panic!("{e}"));
            waits_for_disk(dir.path())
        };
        assert!(!waits_for_disk(dir.path()), "a cgroup that is gone");
        assert!(waits(20, 170, 60, 90), "a large file on its way");
        assert!(waits(170, 20, 2, 9), "and beside much memory of its own");
        assert!(!waits(20, 170, 5, 60), "most of the cache could go at once");
        assert!(!waits(185, 5, 4, 0), "its own code and a line in a log");
        assert!(!waits(190, 0, 0, 0), "no cache at all");
    }

    #[test]
    fn oom_kill_counter() {
        assert_eq!(parse_oom_kills("low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 0\n"), Some(2));
        assert_eq!(parse_oom_kills("low 0\n"), None);
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(oom_kills(dir.path()), None);
        std::fs::write(dir.path().join("memory.events"), "oom 1\noom_kill 1\n").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(oom_kills(dir.path()), Some(1));
    }
}
