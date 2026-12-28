//! Usage numbers for the report and capacity for it and the join, read from
//! `/proc`, `statvfs` and cgroup v2 files. No subprocesses, no allocation
//! beyond small strings.

use std::path::Path;
use std::time::Instant;

use nix::sys::statvfs::{Statvfs, statvfs};

use crate::app::pressure::Pressure;
use crate::protocol::types::{Capacity, Usage};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CpuTimes {
    busy: u64,
    total: u64,
}

/// Parses the aggregate `cpu` line of `/proc/stat` (jiffies).
fn parse_cpu_line(stat: &str) -> Option<CpuTimes> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let fields: Vec<u64> = line.split_whitespace().skip(1).filter_map(|f| f.parse().ok()).collect();
    if fields.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest is included in user)
    let idle = fields[3] + fields.get(4).copied().unwrap_or(0);
    let total: u64 = fields.iter().take(8).sum();
    Some(CpuTimes { busy: total.saturating_sub(idle), total })
}

/// `MemTotal`, and `MemAvailable` where the kernel says it. Zero is an answer too: the server has nothing left.
fn parse_meminfo(text: &str) -> (u64, Option<u64>) {
    let mut total = 0;
    let mut available = None;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(key), Some(value)) = (it.next(), it.next()) else { continue };
        let bytes = value.parse::<u64>().ok().map(|kib| kib * 1024);
        match key {
            "MemTotal:" => total = bytes.unwrap_or(0),
            "MemAvailable:" => available = bytes,
            _ => {}
        }
    }
    (total, available)
}

/// `MemAvailable` of the node, in bytes.
pub fn mem_available() -> Option<u64> {
    parse_meminfo(&read_small(Path::new("/proc/meminfo"))?).1
}

/// What the node can give out at once, in bytes: `MemAvailable` without the names of files (`SReclaimable`). The kernel
/// counts these as available too, but gives them up late and in small parts, and gains little by it: a page of them is
/// free only when everything in it has gone.
pub fn mem_left() -> Option<u64> {
    parse_left(&read_small(Path::new("/proc/meminfo"))?)
}

fn parse_left(meminfo: &str) -> Option<u64> {
    let kib = |name: &str| -> Option<u64> {
        let line = meminfo.lines().find_map(|line| line.strip_prefix(name))?;
        line.split_whitespace().next()?.parse().ok()
    };
    Some(kib("MemAvailable:")?.saturating_sub(kib("SReclaimable:")?) * 1024)
}

/// `MemTotal` of the node, in bytes.
pub fn mem_total() -> Option<u64> {
    let (total, _) = parse_meminfo(&read_small(Path::new("/proc/meminfo"))?);
    (total > 0).then_some(total)
}

fn read_small(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.by_ref().take(256 * 1024).read_to_string(&mut text).ok()?;
    Some(text)
}

pub fn cpu_count() -> u64 {
    std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(1)
}

/// The filesystem of `path` (falls back to `/`).
fn filesystem(path: &Path) -> Option<Statvfs> {
    statvfs(path).or_else(|_| statvfs("/")).ok()
}

/// Filesystem (used, available) bytes for `path`.
pub fn disk_usage(path: &Path) -> (u64, u64) {
    filesystem(path).map_or((0, 0), |s| usage_of(&s))
}

fn usage_of(s: &Statvfs) -> (u64, u64) {
    let frsize = s.fragment_size();
    let total = s.blocks().saturating_mul(frsize);
    let free = s.blocks_free().saturating_mul(frsize);
    let avail = s.blocks_available().saturating_mul(frsize);
    (total.saturating_sub(free), avail)
}

/// What a filesystem has left, and how full it is.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Disk {
    pub free_bytes: u64,
    /// So many files can still be made. 0 where nobody has set a number for that.
    pub free_files: u64,
    /// The used share of its bytes or of its files, whichever is more. A disk that has no room for another file is full.
    pub used: f64,
}

/// The filesystem of `path`. Of one that says nothing nothing is used.
pub fn disk(path: &Path) -> Disk {
    let Some(s) = filesystem(path) else { return Disk::default() };
    let ((bytes, free_bytes), free_files) = (usage_of(&s), s.files_available());
    let files = s.files().saturating_sub(s.files_free());
    Disk { free_bytes, free_files, used: share(bytes, free_bytes).max(share(files, free_files)) }
}

fn share(used: u64, left: u64) -> f64 {
    let all = used.saturating_add(left);
    if all == 0 { 0.0 } else { used as f64 / all as f64 }
}

/// `reserve`: what all containers together leave to the server ([`crate::cgroup::all_may_hold`]).
pub fn capacity(disk_path: &Path, reserve: Option<u64>) -> Capacity {
    let memory = mem_total();
    let (used, avail) = disk_usage(disk_path);
    Capacity {
        cpu_millis: cpu_count() * 1000,
        memory_bytes: memory.unwrap_or(0),
        disk_bytes: used + avail,
        // Nobody is held to a part of what could not be read.
        workload_memory_bytes: memory.and_then(|memory| crate::cgroup::all_may_hold(memory, reserve)),
    }
}

/// Samples node usage; CPU is the busy share since the previous sample.
pub struct UsageSampler {
    last: Option<(CpuTimes, Instant)>,
    disk_path: std::path::PathBuf,
    pressure: Pressure,
}

impl UsageSampler {
    pub fn new(disk_path: impl Into<std::path::PathBuf>, pressure: Pressure) -> Self {
        let mut s = Self { last: None, disk_path: disk_path.into(), pressure };
        s.last = s.read_cpu().map(|c| (c, Instant::now()));
        s
    }

    fn read_cpu(&self) -> Option<CpuTimes> {
        read_small(Path::new("/proc/stat")).and_then(|t| parse_cpu_line(&t))
    }

    pub fn sample(&mut self) -> Usage {
        let now = self.read_cpu();
        let cpu_millis_used = match (self.last, now) {
            (Some((prev, _)), Some(cur)) if cur.total > prev.total => {
                let busy = cur.busy.saturating_sub(prev.busy) as f64;
                let total = (cur.total - prev.total) as f64;
                (busy / total * cpu_count() as f64 * 1000.0).round() as u64
            }
            _ => 0,
        };
        if let Some(cur) = now {
            self.last = Some((cur, Instant::now()));
        }
        let (mem_total, mem_available) =
            read_small(Path::new("/proc/meminfo")).map(|t| parse_meminfo(&t)).unwrap_or_default();
        let (disk_used, disk_available) = disk_usage(&self.disk_path);
        let load1 = read_small(Path::new("/proc/loadavg"))
            .and_then(|t| t.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
            .unwrap_or(0.0);
        Usage {
            cpu_millis_used,
            memory_bytes_used: mem_total.saturating_sub(mem_available.unwrap_or(0)),
            memory_bytes_available: self.pressure.available().unwrap_or(0),
            disk_bytes_used: disk_used,
            disk_bytes_available: disk_available,
            load1,
        }
    }
}

/// Per-instance usage from its cgroup v2 directory (shown by `oxarium-node
/// status`; the contract's report has no per-instance usage fields).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CgroupUsage {
    pub memory_bytes: u64,
    pub cpu_usage_usec: u64,
    pub pids: u64,
}

pub fn cgroup_usage(cgroup_dir: &Path) -> Option<CgroupUsage> {
    let memory_bytes = read_small(&cgroup_dir.join("memory.current"))?.trim().parse().ok()?;
    let cpu_usage_usec = read_small(&cgroup_dir.join("cpu.stat"))
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("usage_usec ").and_then(|v| v.trim().parse().ok())))
        .unwrap_or(0);
    let pids = read_small(&cgroup_dir.join("pids.current")).and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    Some(CgroupUsage { memory_bytes, cpu_usage_usec, pids })
}

/// Start time of a process (from `/proc/<pid>/stat` and the boot time).
pub fn process_start_time(pid: u32) -> Option<time::OffsetDateTime> {
    let stat = read_small(Path::new(&format!("/proc/{pid}/stat")))?;
    // The command name may contain spaces and parentheses: fields restart
    // after the last ')'. starttime is field 22 overall, i.e. index 19 here.
    let rest = &stat[stat.rfind(')')? + 1..];
    let start_ticks: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    let btime: i64 = read_small(Path::new("/proc/stat"))?
        .lines()
        .find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse().ok()))?;
    let ticks_per_second = nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK).ok().flatten().unwrap_or(100);
    if ticks_per_second <= 0 {
        return None;
    }
    let ticks_per_second = ticks_per_second as u64;
    let secs = start_ticks / ticks_per_second;
    let nanos = (start_ticks % ticks_per_second) * 1_000_000_000 / ticks_per_second;
    let start = time::OffsetDateTime::from_unix_timestamp(btime).ok()? + time::Duration::new(secs as i64, nanos as i32);
    // Round to whole seconds: the boot time has 1 s resolution anyway, and
    // the report should be stable across samples.
    start.replace_nanosecond(0).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_parsers() {
        let stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\nbtime 1700000000\n";
        assert_eq!(parse_cpu_line(stat), Some(CpuTimes { busy: 150, total: 1000 }));
        let mem = "MemTotal:       8000000 kB\nMemFree:  1 kB\nMemAvailable:   6000000 kB\n";
        assert_eq!(parse_meminfo(mem), (8_192_000_000, Some(6_144_000_000)));
    }

    #[test]
    fn a_disk_is_as_full_as_its_bytes_or_its_files() {
        assert_eq!((share(3, 1), share(0, 4), share(0, 0)), (0.75, 0.0, 0.0));
        let disk = disk(Path::new("/"));
        assert!(disk.free_bytes > 0 && disk.used > 0.0 && disk.used <= 1.0, "{disk:?}");
        let (used, available) = disk_usage(Path::new("/"));
        assert!(disk.used > share(used, available) - 0.01, "{disk:?}");
    }

    #[test]
    fn a_server_with_nothing_left_is_not_one_that_says_nothing() {
        let available = |line: &str| parse_meminfo(&format!("MemTotal: 2000000 kB\n{line}")).1;
        assert_eq!(available("MemAvailable:         0 kB\n"), Some(0));
        assert_eq!(available("MemFree:              0 kB\n"), None);
        assert_eq!(available("MemAvailable:         ? kB\n"), None);
    }

    #[test]
    fn the_names_of_files_are_not_what_is_left() {
        let left = |available: u64, names: u64| {
            parse_left(&format!(
                "MemFree: 66000 kB\nMemAvailable: {available} kB\nSlab: 9 kB\nSReclaimable: {names} kB\n"
            ))
        };
        assert_eq!(left(1_600_000, 100_000), Some(1_500_000 * 1024));
        // A server that stood still.
        assert_eq!(left(247_000, 297_000), Some(0));
        assert_eq!(parse_left("MemAvailable: 9 kB\n"), None);
    }

    #[test]
    fn live_samples_are_sane() {
        let mut s = UsageSampler::new("/", Pressure::default());
        let u = s.sample();
        assert!(u.memory_bytes_available > 0);
        assert!(u.cpu_millis_used <= cpu_count() * 1000 + 1);
        let started = process_start_time(std::process::id());
        let now = time::OffsetDateTime::now_utc();
        assert!(started.is_some_and(|t| t <= now + time::Duration::seconds(1) && t > now - time::Duration::days(1)));
    }

    #[test]
    fn what_is_available_is_what_a_container_can_still_get() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sample = || UsageSampler::new("/", Pressure::new(0).within(Some(dir.path().to_owned()))).sample();
        assert!(sample().memory_bytes_available > 1 << 20, "they have no limit together: what the server has");
        for (file, text) in [("memory.current", "900"), ("memory.stat", "anon 900\n"), ("memory.high", "1000")] {
            std::fs::write(dir.path().join(file), text).unwrap_or_else(|e| panic!("{e}"));
        }
        let usage = sample();
        assert_eq!(usage.memory_bytes_available, 100);
        // What the server itself uses is another matter.
        assert!(mem_total().is_some_and(|total| total - usage.memory_bytes_used > 1 << 20));
    }
}
