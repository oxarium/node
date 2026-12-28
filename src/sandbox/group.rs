//! The cgroup that has all sandboxes of a server: what they may hold together, and what they leave to everybody else.
//!
//! A small share alone does not do that. Whoever wakes up waits for the processor that a sandbox is on: so they have half of
//! the processors, and the other half never sees one. And a disk that has been given all that they can write lets a database
//! wait for its few bytes, whatever the shares are: so all of them together have a speed of their own.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Once;

use nix::sys::stat::{major, minor};

use super::spec::Weights;
use crate::cgroup::{ROOM_FOR_FILES, ROOM_FOR_WRITERS, SANDBOXES, hand_down, memory_held, write};

/// What all of them together read from a disk in a second, and what they write to it.
const DISK_BYTES_PER_S: u64 = 100_000_000;
/// And how often. Many small pieces keep a disk as busy as large ones do.
const DISK_TIMES_PER_S: u64 = 2_000;

/// Among the cgroups of the other containers, in `all`.
pub fn dir(all: &Path) -> PathBuf {
    all.join(SANDBOXES)
}

#[derive(Clone, Debug)]
pub struct Group {
    /// The cgroup of all containers. This one is in it.
    all: PathBuf,
    /// A folder on the disk that sandboxes write to.
    disk: PathBuf,
    sys: PathBuf,
}

impl Group {
    pub fn new(all: PathBuf, disk: PathBuf) -> Self {
        Self { all, disk, sys: PathBuf::from("/sys") }
    }

    /// Makes the cgroup, or brings it to these numbers. Nothing may start in it before: it would have the share of an app,
    /// and no limit but its own.
    ///
    /// When the limit has become smaller than what they hold, nobody ends for it: it comes down with that, with every call.
    /// Files have their room above it, once for all of them ([`crate::cgroup::hold_at`]).
    pub fn set(&self, memory_bytes: u64, weights: Weights) -> io::Result<()> {
        let dir = dir(&self.all);
        fs::create_dir_all(&dir)?;
        hand_down(&self.all, "memory")?;
        hand_down(&self.all, "cpu")?;
        let high = memory_bytes.max(memory_held(&dir).unwrap_or(0)).saturating_add(ROOM_FOR_FILES);
        write(&dir, "memory.high", &high.to_string())?;
        write(&dir, "memory.max", &high.saturating_add(ROOM_FOR_WRITERS).to_string())?;
        write(&dir, "cpu.weight", &weights.cpu.to_string())?;
        self.leave_to_others(&dir, weights.io);
        // Without a file for it the server has no swap.
        match write(&dir, "memory.swap.max", "0") {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Not every kernel and not every disk can do each of these. Without them others are slower beside a sandbox, and no
    /// less safe.
    fn leave_to_others(&self, dir: &Path, io_weight: u32) {
        static SAID: Once = Once::new();
        let share =
            || hand_down(&self.all, "io").and_then(|()| write(dir, "io.weight", &format!("default {io_weight}")));
        let all = [
            ("half of the processors", self.halve(dir)),
            ("a share of the disk", share()),
            ("a speed of the disk", self.slow_down(dir)),
        ];
        let missing = all.into_iter().filter_map(|(what, set)| Some(format!("{what}: {}", set.err()?)));
        let missing = missing.collect::<Vec<_>>().join("; ");
        if !missing.is_empty() {
            SAID.call_once(|| tracing::warn!(error = %missing, "this server cannot hold sandboxes back in every way"));
        }
    }

    /// On a server with one processor there is nothing to halve.
    fn halve(&self, dir: &Path) -> io::Result<()> {
        // Nobody else on a server asks for this one, so the root of all cgroups does not hand it down by itself.
        for of in self.all.parent().into_iter().chain([self.all.as_path()]) {
            hand_down(of, "cpuset")?;
        }
        let half = half(&self.sys, &processors(&fs::read_to_string(self.all.join("cpuset.cpus.effective"))?));
        let file = dir.join("cpuset.cpus");
        if half.is_empty() || processors(&fs::read_to_string(&file)?) == half {
            return Ok(());
        }
        fs::write(file, half.iter().map(u32::to_string).collect::<Vec<_>>().join(","))
    }

    fn slow_down(&self, dir: &Path) -> io::Result<()> {
        hand_down(&self.all, "io")?;
        let (bytes, times) = (DISK_BYTES_PER_S, DISK_TIMES_PER_S);
        // In the kernel's own words.
        let limit = format!("{} rbps={bytes} wbps={bytes} riops={times} wiops={times}", self.its_disk()?);
        let file = dir.join("io.max");
        if fs::read_to_string(&file)?.lines().any(|line| line == limit) {
            return Ok(());
        }
        fs::write(file, limit)
    }

    /// The number of the disk with that folder. A partition has no speed of its own, a device made of several disks has.
    fn its_disk(&self) -> io::Result<String> {
        let on = fs::metadata(&self.disk)?.dev();
        // Some file systems have a number that no disk has: they can be on several.
        let device = fs::canonicalize(self.sys.join(format!("dev/block/{}:{}", major(on), minor(on))));
        let device = device.map_err(|_| io::Error::other("its file system does not say which disk it is on"))?;
        let whole = device.parent().filter(|_| device.join("partition").exists()).unwrap_or(&device);
        Ok(fs::read_to_string(whole.join("dev"))?.trim().to_owned())
    }
}

/// A list of processors as the kernel writes it: `0-3,8`.
fn processors(list: &str) -> Vec<u32> {
    let from_to = |part: &str| {
        let (from, to) = part.split_once('-').unwrap_or((part, part));
        Some(from.parse::<u32>().ok()?..=to.parse().ok()?)
    };
    list.trim().split(',').filter_map(from_to).flatten().collect()
}

/// Half of these, the last ones, and as whole cores: two threads of one core wait for each other. When there is only one
/// core it is half of its threads.
fn half(sys: &Path, all: &[u32]) -> Vec<u32> {
    let mut cores: Vec<Vec<u32>> = Vec::new();
    for one in all {
        let file = sys.join(format!("devices/system/cpu/cpu{one}/topology/thread_siblings_list"));
        let mut core = fs::read_to_string(file).map_or_else(|_| vec![*one], |list| processors(&list));
        core.retain(|thread| all.contains(thread));
        if !cores.contains(&core) {
            cores.push(core);
        }
    }
    let (most, mut half) = (all.len() / 2, Vec::new());
    for core in cores.iter().rev() {
        if half.len() + core.len() <= most {
            half.extend(core);
        }
    }
    if half.is_empty() {
        half.extend(all.iter().rev().take(most));
    }
    half.sort_unstable();
    half
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    /// A file among those of the kernel, with the folders that it needs.
    fn says(file: PathBuf, text: &str) {
        ok(fs::create_dir_all(file.parent().unwrap_or(&file)));
        ok(fs::write(file, text));
    }

    fn has_cores(sys: &Path, cores: &[&str]) {
        for core in cores {
            for thread in processors(core) {
                let topology = sys.join(format!("devices/system/cpu/cpu{thread}/topology"));
                says(topology.join("thread_siblings_list"), &format!("{core}\n"));
            }
        }
    }

    #[test]
    fn a_smaller_limit_comes_down_with_what_the_sandboxes_hold() {
        const MIB: u64 = 1 << 20;
        let server = ok(tempfile::tempdir());
        let all = server.path().join("oxarium");
        let at = |file: &str| all.join(file);
        let read = |file: &str| fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        says(at("cgroup.subtree_control"), "memory pids\n");
        let weights = Weights { cpu: 10, io: 20 };
        let group = Group::new(all.clone(), server.path().to_owned());
        let set = |mib: u64| ok(group.set(mib * MIB, weights));
        let limits = || {
            ["high", "max"].map(|of| read(&format!("sandboxes/memory.{of}")).parse::<u64>().unwrap_or_default() / MIB)
        };
        set(400);
        assert_eq!(limits(), [432, 464]);
        let others = ["cpu.weight", "io.weight", "memory.swap.max"].map(|file| read(&format!("sandboxes/{file}")));
        assert_eq!(others, ["10", "default 20", "0"]);

        let holds = |mib: u64| {
            says(at("sandboxes/memory.current"), "1");
            says(at("sandboxes/memory.stat"), &format!("anon {}\nfile {}\n", mib * MIB, 900 * MIB));
        };
        holds(300);
        set(200);
        assert_eq!(limits(), [332, 364], "nobody ends for it");
        holds(150);
        set(200);
        assert_eq!(limits(), [232, 264]);
    }

    #[test]
    fn half_of_the_processors_are_whole_cores_where_there_is_more_than_one() {
        let cases: [(&[&str], &[u32], &[u32]); 8] = [
            (&["0"], &[0], &[]),
            (&["0-1"], &[0, 1], &[1]),
            (&["0", "1"], &[0, 1], &[1]),
            (&["0-1", "2-3"], &[0, 1, 2, 3], &[2, 3]),
            (&["0,2", "1,3"], &[0, 1, 2, 3], &[1, 3]),
            (&["0", "1", "2"], &[0, 1, 2], &[2]),
            (&["0-1", "2-3", "4-5"], &[0, 1, 2, 3, 4, 5], &[4, 5]),
            // The server itself has only some of them.
            (&["0-1", "2-3", "4-5"], &[0, 2, 3], &[0]),
        ];
        for (cores, all, wanted) in cases {
            let sys = ok(tempfile::tempdir());
            has_cores(sys.path(), cores);
            assert_eq!(half(sys.path(), all), wanted, "{cores:?}, {all:?}");
        }
        let nothing_is_said = ok(tempfile::tempdir());
        assert_eq!(half(nothing_is_said.path(), &[0, 1, 2, 3]), [2, 3]);
        assert_eq!(processors("0-2,5\n"), [0, 1, 2, 5]);
    }

    #[test]
    fn sandboxes_leave_half_of_the_processors_and_most_of_the_disk_to_others() {
        let (server, sys) = (ok(tempfile::tempdir()), ok(tempfile::tempdir()));
        let all = server.path().join("oxarium");
        has_cores(sys.path(), &["0-1", "2-3"]);
        // The folder is on a partition of this disk.
        let disk = sys.path().join("devices/pci0/nvme0n1");
        says(disk.join("dev"), "259:0\n");
        says(disk.join("nvme0n1p2/dev"), "259:2\n");
        says(disk.join("nvme0n1p2/partition"), "2\n");
        let on = ok(fs::metadata(server.path())).dev();
        let number = sys.path().join(format!("dev/block/{}:{}", major(on), minor(on)));
        ok(fs::create_dir_all(number.parent().unwrap_or(&number)));
        ok(symlink(disk.join("nvme0n1p2"), &number));

        let group = Group { all: all.clone(), disk: server.path().to_owned(), sys: sys.path().to_owned() };
        for dir in [server.path(), &all] {
            says(dir.join("cgroup.subtree_control"), "cpuset cpu io memory pids\n");
        }
        says(all.join("cpuset.cpus.effective"), "0-3\n");
        for file in ["cpuset.cpus", "io.max"] {
            says(all.join("sandboxes").join(file), "\n");
        }
        let read = |file: &str| ok(fs::read_to_string(all.join("sandboxes").join(file)));
        let set = || ok(group.set(1 << 30, Weights { cpu: 10, io: 10 }));
        set();
        let limit = "rbps=100000000 wbps=100000000 riops=2000 wiops=2000";
        assert_eq!([read("cpuset.cpus"), read("io.max")], ["2,3".to_owned(), format!("259:0 {limit}")]);
        // The kernel shows it a little differently, and nothing is written again.
        let kernel = ["2-3\n".to_owned(), format!("7:0 rbps=1 wbps=max riops=max wiops=max\n259:0 {limit}\n")];
        says(all.join("sandboxes/cpuset.cpus"), &kernel[0]);
        says(all.join("sandboxes/io.max"), &kernel[1]);
        set();
        assert_eq!([read("cpuset.cpus"), read("io.max")], kernel);

        // One that is made of others has no partition, and a speed of its own.
        let made = sys.path().join("devices/virtual/block/dm-0");
        says(made.join("dev"), "252:0\n");
        ok(fs::remove_file(&number));
        ok(symlink(made, &number));
        set();
        assert_eq!(read("io.max"), format!("252:0 {limit}"));
        // Where nobody knows the disk the rest is held all the same.
        ok(fs::remove_file(&number));
        for file in ["cpuset.cpus", "io.max"] {
            says(all.join("sandboxes").join(file), "\n");
        }
        set();
        assert_eq!([read("cpuset.cpus"), read("io.max")], ["2,3", "\n"]);
    }
}
