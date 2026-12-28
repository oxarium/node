//! Small cgroup v2 helpers shared by the instance supervisors: the CPU
//! weight and the start boost of a starting task (and of a restore's
//! replay), a task's memory guarantee and limit, the limit of all of them
//! together, the OOM-kill counter, the end of every process of a cgroup,
//! what the kernel does at an OOM, how much a task waits for memory, and
//! whether it is for the disk, and what it has looked at and needs no more.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use tokio::task::JoinHandle;

use crate::runtime::Helper;

/// The cgroups of all containers lie in this one, right below the root of all. It has their common limit
/// ([`limit_all`]).
pub const CONTAINERS: &str = "oxarium";
/// Those of the sandboxes lie in one of their own in there ([`crate::sandbox::group`]).
pub const SANDBOXES: &str = "sandboxes";

/// The cgroup of a container or a [`Helper`], as its spec names it. Only this function and the next one say where it
/// lies.
///
/// A helper's lies beside that of all containers: a backup is the server's work, and what it holds comes out of what
/// the server keeps for itself ([`server_reserve`]). It goes through all files of an app while that one stands still
/// for it, and the kernel counts their names as its memory. At the common limit the kernel takes the helper's own
/// program out of memory for them, over and over, and the app stands still for nine seconds instead of one.
pub fn path_of(id: &str) -> String {
    if is_helper(id) {
        format!("/{CONTAINERS}-{id}")
    } else if id.starts_with(crate::sandbox::ID_BEGINS) {
        format!("/{CONTAINERS}/{SANDBOXES}/{id}")
    } else {
        format!("/{CONTAINERS}/{id}")
    }
}

/// The same as a directory, `root` being that of the hierarchy.
pub fn dir_of(root: &Path, id: &str) -> PathBuf {
    let among_containers = root.join(CONTAINERS).join(id);
    // Agents before this one had their helpers there, and one of those may still be at work.
    if is_helper(id) && among_containers.is_dir() {
        return among_containers;
    }
    root.join(path_of(id).trim_start_matches('/'))
}

fn is_helper(id: &str) -> bool {
    id.starts_with(Helper::ID_BEGINS)
}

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

/// What an app may hold of files above its limit, as a rule.
pub const ROOM_FOR_FILES: u64 = 32 << 20;

/// And at the most, when it uses more of them all the time: the pages of its own program above all, which can be a hundred
/// mebibytes. Nobody knows that before; [`crate::app::crawl`] finds out.
pub const MOST_ROOM_FOR_FILES: u64 = 256 << 20;

/// And above that, before the kernel ends it. Who writes takes a mebibyte or two at a time, and many may do so at once.
pub const ROOM_FOR_WRITERS: u64 = 32 << 20;

/// Lets an app keep as much as its memory limit says, and gives it room above that for files, live.
///
/// Its own memory is what the limit is about ([`MemoryLook::own`]). The kernel knows only one number for that and for the
/// files that the app reads and writes, and with the limit as `memory.max` it ends an app that writes a large file fast,
/// wherever the file lies: until it is on the disk nobody can take it back, and the kernel holds a writer back by
/// numbers that it brings up to date about every two seconds. So the app waits at `memory.high`, [`ROOM_FOR_FILES`] above
/// its limit, for the disk, and the agent ends it when it keeps more than its limit itself ([`crate::app::crawl`]). One
/// that takes memory faster than the agent looks ends at `memory.max`. One that has more room than usual keeps it. A
/// failure is a warning: the task keeps what it has.
pub fn hold_at(cgroup_dir: Option<&Path>, limit: u64) {
    if let Some(dir) = cgroup_dir {
        set_room(dir, limit, room(dir, limit));
    }
}

/// The room for files that an app with this limit has: the kernel knows it, also when the agent has started anew.
pub fn room(cgroup_dir: &Path, limit: u64) -> u64 {
    let high = std::fs::read_to_string(cgroup_dir.join("memory.high")).ok().and_then(|v| v.trim().parse::<u64>().ok());
    // "max" in a container that has just been made, and the limit itself in one that was far from it.
    high.map_or(0, |high| high.saturating_sub(limit)).clamp(ROOM_FOR_FILES, MOST_ROOM_FOR_FILES)
}

/// Gives an app this much room for files above its limit, live.
pub fn set_room(dir: &Path, limit: u64, room: u64) {
    let high = limit.saturating_add(room);
    write_limits(dir, high, high.saturating_add(ROOM_FOR_WRITERS));
}

/// For an app that is far from its limit: the kernel holds it back as soon as it has taken all of that, its files counted
/// with it, and thereby tells the agent ([`crate::app::alarm`]), which gives it its room then ([`hold_at`]). So one that
/// leaks is looked at before it can keep more than its limit, however slowly it goes.
pub fn tell_at(dir: &Path, limit: u64) {
    write_limits(dir, limit, limit.saturating_add(ROOM_FOR_FILES).saturating_add(ROOM_FOR_WRITERS));
}

fn write_limits(dir: &Path, high: u64, max: u64) {
    for (file, bytes) in [("memory.max", max), ("memory.high", high)] {
        if let Err(e) = write(dir, file, &bytes.to_string()) {
            tracing::warn!(cgroup = %dir.display(), file, bytes, error = %e, "cannot set the memory limit of an app");
        }
    }
}

/// Writes a file of a cgroup unless it says that already. For a limit of the memory the kernel makes whoever writes it wait
/// until everything in the cgroup is below it: not for nothing.
pub fn write(dir: &Path, file: &str, value: &str) -> std::io::Result<()> {
    let file = dir.join(file);
    if std::fs::read_to_string(&file).is_ok_and(|now| now.trim() == value) {
        return Ok(());
    }
    std::fs::write(file, value)
}

/// Lets the cgroups in `dir` have a limit or a share of this kind (`memory`, `cpu`, `io`).
pub fn hand_down(dir: &Path, controller: &str) -> std::io::Result<()> {
    let file = dir.join("cgroup.subtree_control");
    if std::fs::read_to_string(&file)?.split_whitespace().any(|has| has == controller) {
        return Ok(());
    }
    std::fs::write(file, format!("+{controller}"))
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

/// The memory that all containers together leave to the server itself: the console and its Postgres, the agent,
/// containerd, the system and its kernel (fleet-protocol.md "All containers of a server have one limit together"). At
/// least so much, and one part of so many of what the server has beside that, up to a most.
///
/// This line is the only place that says it: the console and the installer hear from the agent what is left. Measured
/// with two apps that take all there is: the console and SSH still answer within a second with 320 MiB on a server with
/// 1 GB, and with 384 on one with 2 and one with 4. This is that and a little more.
const SERVER_RESERVE: Reserve = Reserve { least: 320 << 20, one_of: 16, most: 1 << 30 };

struct Reserve {
    least: u64,
    one_of: u64,
    most: u64,
}

/// What a server with `total` bytes of memory keeps of it for itself ([`SERVER_RESERVE`]).
pub fn server_reserve(total: u64) -> u64 {
    let Reserve { least, one_of, most } = SERVER_RESERVE;
    (least + total / one_of).min(most)
}

/// What all containers together may hold on a server with `total` bytes of memory: that less `reserve`. `None` is
/// [`server_reserve`]; with 0 they have no limit together.
pub fn all_may_hold(total: u64, reserve: Option<u64>) -> Option<u64> {
    match reserve.unwrap_or_else(|| server_reserve(total)) {
        0 => None,
        // Whatever the settings say, half of the server is for its containers.
        reserve => Some(total.saturating_sub(reserve).max(total / 2)),
    }
}

/// The last part of the limit of all containers together, a thirty-second and at least this: the kernel gives it out only
/// bit by bit. At the limit itself it ends one of them, and chooses badly: an app in a sandbox is as small to it as the
/// sandbox. The agent knows better ([`crate::app::pressure`]), and this is the time that it needs for it.
const TIME_TO_CHOOSE: u64 = 32 << 20;

/// So much is left to all containers together while they hold more than they may.
const UNTIL_THEY_FIT: u64 = 64 << 20;

/// What all containers together get before the kernel holds them back, when they have this limit.
fn held_back_from(limit: u64) -> u64 {
    limit.saturating_sub(TIME_TO_CHOOSE.max(limit / 32))
}

/// Gives all containers together a limit. It holds at once, for those too that run already. When it is new on a
/// server and they hold more than that, nobody ends for it: it is then a little above what they hold, and comes down
/// with it, with every call. Returns the limit that they have.
pub fn limit_all(all: &Path, may_hold: Option<u64>) -> std::io::Result<Option<u64>> {
    std::fs::create_dir_all(all)?;
    let limit = may_hold.map(|most| {
        let now = parse_limit(all, "memory.max").unwrap_or(u64::MAX);
        let own = memory_look(all).map_or(0, |look| look.own);
        if now <= most || own < held_back_from(most) {
            most
        } else {
            now.min(own + UNTIL_THEY_FIT + (most - held_back_from(most)))
        }
    });
    let text = |bytes: Option<u64>| bytes.map_or_else(|| "max".to_owned(), |bytes| bytes.to_string());
    // This first: for this the kernel takes back what was read from files, and for the other it would also end one.
    std::fs::write(all.join("memory.high"), text(limit.map(held_back_from)))?;
    std::fs::write(all.join("memory.max"), text(limit))?;
    Ok(limit)
}

/// While the memory of all containers together is short, the kernel takes back what was read from files, and that from
/// every one of them: the pages of its own program too, which it then reads again and again. This keeps some for each.
/// What it keeps itself and its part of `files` nobody takes from it for the limit of all (`memory.min`); the server
/// still gets them when it is short itself. `None`: it is no longer short.
pub fn keep_files(all: &Path, files: Option<u64>) {
    /// Not for every page more or less.
    const STEP: u64 = 4 << 20;
    let Ok(entries) = std::fs::read_dir(all) else { return };
    let dirs = entries.filter_map(Result::ok).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path());
    let containers: Vec<_> = dirs.filter_map(|dir| memory_look(&dir).map(|look| (dir, look))).collect();
    let part = files.map(|files| part_for_each(files, containers.iter().map(|(_, look)| look.files).collect()));
    for (dir, look) in containers {
        let (has, keep) = (parse_limit(&dir, "memory.min").unwrap_or(0), part.map_or(0, |part| look.own + part));
        if has == keep || (part.is_some() && has.abs_diff(keep) < STEP) {
            continue;
        }
        if let Err(e) = std::fs::write(dir.join("memory.min"), keep.to_string())
            && !is_gone(&e)
        {
            tracing::warn!(cgroup = %dir.display(), keep, error = %e, "cannot keep the files of a container in memory");
        }
    }
}

/// So much of `files` is for each, by what each `has` of them now: who has less leaves the rest to the others. At most
/// [`ROOM_FOR_FILES`].
fn part_for_each(files: u64, mut has: Vec<u64>) -> u64 {
    has.sort_unstable();
    let (mut left, mut others) = (files, has.len() as u64);
    for one in has {
        if one * others > left {
            return (left / others).min(ROOM_FOR_FILES);
        }
        (left, others) = (left - one, others - 1);
    }
    ROOM_FOR_FILES
}

/// With less than this, the names of some ten thousand files, there is nothing to gain ([`forget_names`]).
const MANY_NAMES: u64 = 16 << 20;

/// Gives back what a cgroup has in memory of the files that its processes have looked at, their names above all. For every
/// file that somebody only counts the kernel keeps more than a kibibyte, as memory of whoever looked first, in case that it
/// is asked again. It takes that back late and in small parts: on a server that is nearly full it first takes the pages of
/// all programs, which read them again at once, and nobody answers any more. What a cgroup still has when it goes its
/// parent gets, and that one has nobody who could give it back.
///
/// The processes keep their own memory, and read files again that they need again. A kernel before 5.19 cannot do this,
/// and nothing happens there. It takes a moment: not for the thread that answers.
pub fn forget_names(cgroup_dir: &Path) {
    let read = |name: &str| std::fs::read_to_string(cgroup_dir.join(name)).unwrap_or_default();
    let write = |name: &str, text: &str| {
        let file = std::fs::OpenOptions::new().write(true).open(cgroup_dir.join(name));
        file.and_then(|mut file| file.write_all(text.as_bytes()))
    };
    let names = field(&read("memory.stat"), "slab_reclaimable").unwrap_or(0);
    if names < MANY_NAMES {
        return;
    }
    // Where the server has swap, the memory of the processes would go there for this.
    let _ = write("memory.swap.max", "0");
    // As much as it has. The kernel does not count names in what it takes back for this, so it goes on until nothing is left
    // to take, and says that (EAGAIN).
    if let Err(e) = write("memory.reclaim", read("memory.current").trim())
        && !is_gone(&e)
        && e.kind() != std::io::ErrorKind::WouldBlock
    {
        tracing::debug!(cgroup = %cgroup_dir.display(), names, error = %e, "cannot give back the names of files");
    }
}

/// [`forget_names`] for the agent itself, where systemd gave it a cgroup of its own.
pub fn forget_own_names() {
    static OWN: OnceLock<Option<PathBuf>> = OnceLock::new();
    let own = OWN.get_or_init(|| {
        let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        agents_unit(&text).map(|path| Path::new("/sys/fs/cgroup").join(path))
    });
    if let Some(dir) = own {
        forget_names(dir);
    }
}

/// [`forget_names`] for everybody at once, and on every kernel. All of them read again what they need again, so this is
/// only for a server that stands still ([`crate::app::standstill`]). It goes through all names, and that takes a moment.
pub fn forget_all_names() {
    if let Err(e) = std::fs::write("/proc/sys/vm/drop_caches", "2") {
        tracing::warn!(error = %e, "cannot give back the names of files");
    }
}

/// The cgroup of the agent's unit in `/proc/self/cgroup`. Another one may be somebody else's too: of a test, or of whoever
/// started the agent by hand.
fn agents_unit(text: &str) -> Option<&Path> {
    let path = Path::new(text.lines().find_map(|line| line.strip_prefix("0::/"))?);
    (path.file_name()? == "oxarium-node.service").then_some(path)
}

/// What the kernel ends the processes of a cgroup at. `None` without a limit.
pub fn memory_max(cgroup_dir: &Path) -> Option<u64> {
    parse_limit(cgroup_dir, "memory.max")
}

/// `memory.max`, `memory.high` or `memory.min`. `None` without a limit.
fn parse_limit(cgroup_dir: &Path, file: &str) -> Option<u64> {
    std::fs::read_to_string(cgroup_dir.join(file)).ok()?.trim().parse().ok()
}

/// All containers together at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommonLook {
    pub memory: MemoryLook,
    /// What they may hold together before the kernel holds them back, when they have a limit.
    pub limit: Option<u64>,
    /// How often one of them had to wait for that: at a limit of its own it does not count here.
    pub held_back: u64,
    /// Microseconds in which at least one of them waited for memory. `None` when the kernel does not count them.
    pub waited_us: Option<u64>,
}

impl CommonLook {
    /// `None` when the cgroup is gone.
    pub fn at(all: &Path) -> Option<Self> {
        let read = |name: &str| std::fs::read_to_string(all.join(name)).unwrap_or_default();
        let events = read("memory.events.local");
        Some(Self {
            memory: memory_look(all)?,
            limit: parse_limit(all, "memory.high"),
            held_back: ["high", "max"].iter().filter_map(|name| field(&events, name)).sum(),
            waited_us: parse_stall(&read("memory.pressure"), "some "),
        })
    }

    /// What the containers can still take for themselves before the kernel holds them back. `None`: they have no limit.
    pub fn left(&self) -> Option<u64> {
        self.limit.map(|limit| limit.saturating_sub(self.memory.own))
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

/// `oom_kill` of the cgroup's `memory.events`: how many processes of the
/// cgroup the kernel killed for memory. `None` when the cgroup is gone.
pub fn oom_kills(cgroup_dir: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(cgroup_dir.join("memory.events")).ok()?;
    parse_oom_kills(&text)
}

/// `oom` of the cgroup's `memory.events`: how often its own limit left it no memory. The kernel also ends processes
/// of a cgroup that is far below its limit, when all containers together are at theirs.
pub fn own_ooms(cgroup_dir: &Path) -> Option<u64> {
    field(&std::fs::read_to_string(cgroup_dir.join("memory.events")).ok()?, "oom")
}

/// `max` of the cgroup's `pids.events`: how often a process of it got no other one, because it has as many as it may.
pub fn pids_refused(cgroup_dir: &Path) -> Option<u64> {
    field(&std::fs::read_to_string(cgroup_dir.join("pids.events")).ok()?, "max")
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

/// Whether the cgroup and those below it have no process any more, also none that the kernel cannot end yet. `false` when
/// the kernel does not say so.
pub fn is_empty(cgroup_dir: &Path) -> bool {
    std::fs::read_to_string(cgroup_dir.join("cgroup.events")).is_ok_and(|v| field(&v, "populated") == Some(0))
}

/// Removes a cgroup that has no process any more, with those below it.
pub fn remove(cgroup_dir: &Path) -> std::io::Result<()> {
    for below in std::fs::read_dir(cgroup_dir)?.flatten() {
        if below.file_type().is_ok_and(|t| t.is_dir()) {
            remove(&below.path())?;
        }
    }
    std::fs::remove_dir(cgroup_dir)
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

/// What a task has of memory, and what it waited for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryLook {
    /// `memory.current`: all of it.
    pub current: u64,
    /// What it keeps itself, and nobody can take back: its memory, files that lie in memory, and what the kernel keeps for
    /// it. Added up from its parts, which are never above the whole: `memory.current` less the pages of files would be,
    /// for a moment, when the one is newer than the other.
    pub own: u64,
    /// The pages of files that it uses, and those of them that are not on the disk yet.
    pub files: u64,
    pub unwritten: u64,
    /// Pages of files that it has read again soon after the kernel had taken them from it.
    pub back: u64,
    /// Microseconds in which every process of it waited for memory (`total` of the `full` line of `memory.pressure`).
    /// `None` when the kernel does not count them.
    pub memory_us: Option<u64>,
}

/// What the processes of a cgroup hold ([`MemoryLook::own`]). `None` when it is gone.
pub fn memory_held(cgroup_dir: &Path) -> Option<u64> {
    memory_look(cgroup_dir).map(|look| look.own)
}

/// [`MemoryLook`] of a cgroup: three small files. `None` when it is gone.
pub fn memory_look(cgroup_dir: &Path) -> Option<MemoryLook> {
    const OWN: [&str; 7] = ["anon", "shmem", "slab_unreclaimable", "kernel_stack", "pagetables", "percpu", "sock"];
    let read = |name: &str| std::fs::read_to_string(cgroup_dir.join(name)).ok();
    let current = read("memory.current")?.trim().parse().ok()?;
    let stat = read("memory.stat").unwrap_or_default();
    let of = |name: &str| field(&stat, name).unwrap_or(0);
    Some(MemoryLook {
        current,
        own: OWN.into_iter().map(of).fold(0, u64::saturating_add),
        files: parse_page_cache(&stat),
        unwritten: of("file_dirty").saturating_add(of("file_writeback")),
        back: of("workingset_refault_file"),
        memory_us: read("memory.pressure").and_then(|pressure| parse_stall(&pressure, "full ")),
    })
}

/// `total=` of a line of a PSI file: `some ` or `full `.
pub fn parse_stall(pressure: &str, line: &str) -> Option<u64> {
    let line = pressure.lines().find(|l| l.starts_with(line))?;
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
    fn a_server_keeps_no_less_the_larger_it_is_and_its_containers_get_half_of_it_at_least() {
        let sizes = [968, 1_974, 3_914, 7_940, 64_000].map(|mib: u64| mib << 20);
        let kept = sizes.map(server_reserve);
        assert!(kept.is_sorted() && kept.iter().all(|keeps| (256 << 20..=1 << 30).contains(keeps)), "{kept:?}");
        for (total, keeps) in sizes.into_iter().zip(kept) {
            assert_eq!(all_may_hold(total, None), Some(total - keeps));
        }
        let small = server_reserve(400 << 20);
        assert!(small > 200 << 20 && all_may_hold(400 << 20, None) == Some(200 << 20), "{small}");
        // What the settings say instead.
        let may_hold = |reserve: u64| all_may_hold(968 << 20, Some(reserve << 20)).map(|most| most >> 20);
        assert_eq!([0, 256, 900].map(may_hold), [None, Some(712), Some(484)]);
    }

    #[test]
    fn a_helper_lies_beside_all_containers_and_a_sandbox_among_the_sandboxes() {
        let ids = ["i-1-g1", "disks-1", "s-1"];
        assert_eq!(ids.map(path_of), ["/oxarium/i-1-g1", "/oxarium-disks-1", "/oxarium/sandboxes/s-1"]);
        let root = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let is_at = |id: &str| dir_of(root.path(), id);
        let below = |path: &str| root.path().join(path);
        assert_eq!(ids.map(is_at), ["oxarium/i-1-g1", "oxarium-disks-1", "oxarium/sandboxes/s-1"].map(below));
        // One that an agent before this one has started, and the next one.
        std::fs::create_dir_all(below("oxarium/disks-1")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(["disks-1", "disks-2"].map(is_at), ["oxarium/disks-1", "oxarium-disks-2"].map(below));
    }

    #[test]
    fn a_new_limit_comes_down_with_what_the_containers_hold() {
        const MIB: u64 = 1 << 20;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let write = |file: &str, text: String| {
            std::fs::write(dir.path().join(file), text).unwrap_or_else(|e| panic!("{e}"));
        };
        let limit = |held: u64| {
            write("memory.current", ((held + 100) * MIB).to_string());
            write("memory.stat", format!("anon {}\nfile {}\nshmem 0\n", held * MIB, 100 * MIB));
            limit_all(dir.path(), Some(500 * MIB)).ok().flatten().map(|limit| limit / MIB)
        };
        write("memory.max", "max\n".to_owned());
        // It never goes up again, and stays where it belongs once it is there: when nobody is held back for it.
        assert_eq!([700, 690, 720, 500, 467, 900].map(limit), [796, 786, 786, 596, 500, 500].map(Some));
        let held_back = || parse_limit(dir.path(), "memory.high").map(|bytes| bytes / MIB);
        assert_eq!(held_back(), Some(468));
        write("memory.max", format!("{}\n", 400 * MIB));
        assert_eq!(limit(400), Some(500), "the settings give them more now");
        assert_eq!(limit_all(dir.path(), None).ok(), Some(None));
        assert_eq!((held_back(), parse_limit(dir.path(), "memory.max")), (None, None));
        assert_eq!([591, 1_462, 3_169].map(|mib| held_back_from(mib * MIB) / MIB), [559, 1_416, 3_069]);
    }

    #[test]
    fn each_container_keeps_some_of_its_files_while_memory_is_short() {
        const MIB: u64 = 1 << 20;
        let all = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let names = ["app", "other"];
        // What each keeps itself, and its files.
        let hold = |containers: [(u64, u64); 2]| {
            for (name, (own, files)) in names.iter().zip(containers) {
                let dir = all.path().join(name);
                let stat = format!("anon {}\nfile {}\n", own * MIB, files * MIB);
                let written = std::fs::create_dir_all(&dir)
                    .and_then(|()| std::fs::write(dir.join("memory.current"), ((own + files) * MIB).to_string()))
                    .and_then(|()| std::fs::write(dir.join("memory.stat"), stat));
                written.unwrap_or_else(|e| panic!("{e}"));
            }
        };
        let kept = || names.map(|name| parse_limit(&all.path().join(name), "memory.min").map(|bytes| bytes / MIB));
        hold([(100, 40), (20, 6)]);
        keep_files(all.path(), None);
        assert_eq!(kept(), [None, None], "there is nothing to take back");
        keep_files(all.path(), Some(64 * MIB));
        assert_eq!(kept(), [Some(132), Some(52)]);
        hold([(103, 40), (30, 6)]);
        keep_files(all.path(), Some(64 * MIB));
        assert_eq!(kept(), [Some(132), Some(62)], "a little more is not worth it");
        keep_files(all.path(), Some(30 * MIB));
        assert_eq!(kept(), [Some(127), Some(54)]);
        keep_files(all.path(), None);
        assert_eq!(kept(), [Some(0), Some(0)]);
        // Two routers and three apps on a server with 1 GB.
        assert_eq!(part_for_each(64, vec![24, 4, 30, 4, 28]), 18);
        assert_eq!([part_for_each(64 * MIB, vec![0; 9]), part_for_each(5, vec![])], [ROOM_FOR_FILES; 2]);
        assert_eq!(part_for_each(0, vec![1; 3]), 0);
    }

    #[test]
    fn what_was_looked_at_goes_back_when_it_is_much() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let write = |file: &str, text: &str| {
            std::fs::write(dir.path().join(file), text).unwrap_or_else(|e| panic!("{e}"));
        };
        let asked = |names: u64| {
            write("memory.stat", &format!("anon 9000000\nslab_reclaimable {names}\nslab_unreclaimable 500000\n"));
            forget_names(dir.path());
            ["memory.reclaim", "memory.swap.max"].map(|file| std::fs::read_to_string(dir.path().join(file)).ok())
        };
        write("memory.current", "250000000\n");
        assert_eq!(asked(200_000_000), [None, None], "a kernel that cannot do it");
        write("memory.reclaim", "");
        write("memory.swap.max", "9");
        assert_eq!(asked(9_000_000), ["", "9"].map(|text| Some(text.to_owned())), "not worth it");
        assert_eq!(asked(200_000_000), ["250000000", "0"].map(|text| Some(text.to_owned())));
        // A cgroup that is gone.
        forget_names(&dir.path().join("gone"));
    }

    #[test]
    fn the_agent_gives_back_only_what_is_its_own() {
        let own = Path::new("system.slice/oxarium-node.service");
        assert_eq!(agents_unit("12:memory:/x\n0::/system.slice/oxarium-node.service\n"), Some(own));
        let others = ["0::/\n", "0::/system.slice/ssh.service\n", "0::/user.slice/user-0.slice/session-1.scope\n", ""];
        assert_eq!(others.map(agents_unit), [None; 4]);
    }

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
        for (events, empty) in [("populated 1\nfrozen 0\n", false), ("populated 0\nfrozen 0\n", true), ("", false)] {
            write(&root.join("cgroup.events"), events);
            assert_eq!(is_empty(root), empty, "{events:?}");
        }
        assert!(!is_empty(&root.join("gone")), "nobody has said so");
        let below = root.join("one/below/it");
        std::fs::create_dir_all(&below).unwrap_or_else(|e| panic!("{e}"));
        assert!(remove(&root.join("one")).is_ok() && !root.join("one").exists());
        assert_eq!(remove(&root.join("one")).map_err(|e| e.kind()), Err(std::io::ErrorKind::NotFound));
        assert_eq!(oom_group(root), None);
        set_oom_group(root).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(oom_group(root), Some(true));
        write(&root.join("memory.oom.group"), "0\n");
        assert_eq!(oom_group(root), Some(false));
    }

    #[test]
    fn what_a_task_holds_is_without_its_page_cache() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = dir.path();
        let write = |name: &str, v: &str| std::fs::write(root.join(name), v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(memory_held(root), None, "no cgroup");
        write("memory.current", "300\n");
        write("memory.stat", "anon 180\nfile 120\nshmem 20\n");
        assert_eq!(memory_held(root), Some(200));
    }

    #[test]
    fn what_a_task_has_of_memory_and_what_it_waited_for() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = dir.path();
        let write = |name: &str, v: &str| std::fs::write(root.join(name), v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(memory_look(root), None, "no cgroup");
        write("memory.current", "134000000\n");
        // As the kernel writes it, less what nobody reads. `file` has `shmem` in it, and `kernel` what is named after it.
        write(
            "memory.stat",
            "anon 15000000\nfile 118000000\nkernel 4000000\nkernel_stack 1000000\npagetables 1500000\nsec_pagetables 0\n\
             percpu 300000\nsock 200000\nvmalloc 0\nshmem 100000000\nfile_mapped 90000000\nfile_dirty 4000000\n\
             file_writeback 1000000\nslab_reclaimable 700000\nslab_unreclaimable 500000\nslab 1200000\n\
             workingset_refault_anon 5\nworkingset_refault_file 900\npgscan 7000\npgsteal 1000\n",
        );
        let look = MemoryLook {
            current: 134_000_000,
            own: 118_500_000,
            files: 18_000_000,
            unwritten: 5_000_000,
            back: 900,
            memory_us: None,
        };
        assert_eq!(memory_look(root), Some(look), "a kernel without PSI");
        write(
            "memory.pressure",
            "some avg10=61.50 avg60=15.00 avg300=3.00 total=9000000\nfull avg10=60.00 avg60=14.00 avg300=2.00 total=7000000\n",
        );
        assert_eq!(memory_look(root), Some(MemoryLook { memory_us: Some(7_000_000), ..look }));
        assert_eq!(
            ["some ", "full "].map(|line| parse_stall("some avg10=0.00 avg60=0.00 total=5\n", line)),
            [Some(5), None]
        );
    }

    #[test]
    fn an_app_has_room_for_files_above_its_limit() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for limit in [64, 256, 8192] {
            hold_at(Some(dir.path()), limit << 20);
            let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
            let expected = (((limit + 32) << 20).to_string(), ((limit + 64) << 20).to_string());
            assert_eq!((read("memory.high"), read("memory.max")), expected, "{limit} MiB");
        }
        // A cgroup that is gone: a warning, nothing else.
        hold_at(Some(&dir.path().join("gone")), 1 << 20);
        hold_at(None, 1 << 20);
    }

    #[test]
    fn an_app_that_has_more_room_keeps_it_when_its_limit_is_written_again() {
        const LIMIT: u64 = 256 << 20;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let dir = dir.path();
        // A container that has just been made.
        std::fs::write(dir.join("memory.high"), "max\n").unwrap_or_else(|e| panic!("{e}"));
        hold_at(Some(dir), LIMIT);
        assert_eq!(room(dir, LIMIT), ROOM_FOR_FILES);
        for more in [96 << 20, MOST_ROOM_FOR_FILES] {
            set_room(dir, LIMIT, more);
            hold_at(Some(dir), LIMIT);
            assert_eq!(room(dir, LIMIT), more);
            let max = std::fs::read_to_string(dir.join("memory.max")).unwrap_or_default();
            assert_eq!(max, (LIMIT + more + ROOM_FOR_WRITERS).to_string());
        }
        // Another limit: neither less than usual nor more than there may be.
        hold_at(Some(dir), 4 * LIMIT);
        assert_eq!(room(dir, 4 * LIMIT), ROOM_FOR_FILES);
        hold_at(Some(dir), LIMIT);
        assert_eq!(room(dir, LIMIT), MOST_ROOM_FOR_FILES);
        assert_eq!(room(&dir.join("gone"), LIMIT), ROOM_FOR_FILES);
    }

    #[test]
    fn the_kernel_tells_at_the_limit_of_an_app_that_is_far_from_it() {
        const LIMIT: u64 = 256 << 20;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let dir = dir.path();
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        let most = (LIMIT + ROOM_FOR_FILES + ROOM_FOR_WRITERS).to_string();
        set_room(dir, LIMIT, MOST_ROOM_FOR_FILES);
        tell_at(dir, LIMIT);
        assert_eq!((read("memory.high"), read("memory.max")), (LIMIT.to_string(), most.clone()));
        // Then it has its room again.
        hold_at(Some(dir), LIMIT);
        assert_eq!((read("memory.high"), read("memory.max")), ((LIMIT + ROOM_FOR_FILES).to_string(), most));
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
