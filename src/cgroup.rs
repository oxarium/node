//! Small cgroup v2 helpers shared by the instance supervisors: the CPU
//! weight and the start boost of a starting task (and of a restore's
//! replay), a task's memory guarantee and limit, and the OOM-kill counter.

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
    let weight = cpu_weight(cpu_millis, router);
    if let Err(e) = std::fs::write(dir.join("cpu.weight"), weight.to_string()) {
        tracing::warn!(cgroup = %dir.display(), weight, error = %e, "cannot set the CPU weight of a task");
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
    let field = |name: &str| {
        stat.lines()
            .find_map(|l| {
                l.strip_prefix(name).and_then(|v| v.strip_prefix(' ')).and_then(|v| v.trim().parse::<u64>().ok())
            })
            .unwrap_or(0)
    };
    field("file").saturating_sub(field("shmem"))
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
    fn oom_kill_counter() {
        assert_eq!(parse_oom_kills("low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 0\n"), Some(2));
        assert_eq!(parse_oom_kills("low 0\n"), None);
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(oom_kills(dir.path()), None);
        std::fs::write(dir.path().join("memory.events"), "oom 1\noom_kill 1\n").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(oom_kills(dir.path()), Some(1));
    }
}
