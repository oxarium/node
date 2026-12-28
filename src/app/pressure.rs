//! The memory-pressure rule (`compute.md` "Sleep and wake"): when memory on
//! the node runs short as an instance starts (a wake, a first start, a new
//! version, a restart), the agent first puts to sleep the idle sleepable
//! instance (app or free database) that has been idle longest, and the next
//! one if that was not enough (fleet-protocol.md "Fit on a `system` node").
//!
//! Every awake instance with `sleep_after_s` registers here while nothing
//! is connected to it, with the time it became idle and a [`Notify`] its
//! supervisor listens on. A waking instance that finds too little
//! `MemAvailable` asks the longest-idle one to sleep now; the asked
//! supervisor counts its connections once more and declines if it is in
//! use after all.
//!
//! A victim is taken out of the list as it is asked, under the lock: two
//! starts at once never ask the same one. One whose memory does not come
//! back in [`EVICT_WAIT`] (it declined, or it is a database that first
//! archives its WAL, up to a minute) is passed over for the next.
//!
//! All containers together have a limit ([`cgroup::limit_all`]), so that
//! the console, the routers and SSH answer whatever they do. What a start may
//! count on is therefore also what is left below that limit.
//!
//! What is left there also holds the pages of all their programs. When hardly
//! anything is left ([`UsedUp`]), the kernel takes those pages as soon as they
//! are read, from every app: then none answers, also one that needs nothing.
//! At the limit the kernel would end one of them, and not always one that has
//! much. A little below it holds them back, and that is the agent's time: it
//! looks closely when they come near, and within about a second those that
//! have been idle longest sleep, or else a build or a sandbox ends, or the app
//! that is furthest above what was counted for it. The same when they stand still a
//! little further below, as one app can at its own limit ([`super::crawl`]).
//! Until then each container keeps some of its files ([`cgroup::keep_files`]),
//! so that those that need nothing answer as before.
//!
//! The same loop looks at the server as a whole, which can have no memory left
//! while the containers are below their limit ([`super::standstill`]).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use super::alarm::Alarms;
use super::crawl::{Crawl, Finds, at_least_per_s};
use super::standstill::{self, StandStill};
use crate::cgroup::{self, CommonLook};

/// Memory kept free beyond what the waking instance is expected to use.
pub const DEFAULT_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
/// How long a start waits for the memory of an instance it put to sleep.
pub const EVICT_WAIT: Duration = Duration::from_secs(2);
/// The most instances one start asks to sleep.
pub const MAX_VICTIMS: usize = 4;
/// From one look at all containers together to the next: a few small files. The kernel tells in between when they come to
/// their limit.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// It would tell at every file that is read where they have read so many that these fill the limit: no sooner than this.
const LISTEN_AFTER: Duration = Duration::from_secs(1);
/// And once their memory is short.
const LOOK_CLOSELY: Duration = Duration::from_millis(500);
/// Their memory is not short while the kernel can still give out this part of the limit, a quarter: then one app reads
/// more than fits and waits for its disk, and the others have nothing to do.
const SHORT_BELOW: u64 = 4;
/// It is used up when not even this part of the limit is left, a sixteenth, but at least and at most so much.
const USED_UP_BELOW: u64 = 16;
const USED_UP_MIB: (u64, u64) = (64, 256);
/// With less than this there is no room for the pages of the program of a single app.
const HARDLY_ANY: u64 = 32 << 20;
/// Pages a second that they read again from the disk then: about 160 MiB.
const READ_AGAIN_PER_S: u64 = 40_000;
const STANDS_STILL: &str = "the server has no memory left and stands still";

struct Candidate {
    idle_since: Instant,
    sleep_now: Arc<Notify>,
}

/// An app, a cron run, a build or a sandbox that runs. Nothing else is ever told to end for the others: a database is
/// somebody's, and with a router every site of the server would go.
pub struct Running {
    pub cgroup: PathBuf,
    /// What was counted for an app, in bytes. `None` for a build and for a sandbox: they are the first to go.
    pub counted: Option<u64>,
    /// It writes to a disk of its own. That may be a database too.
    pub has_disk: bool,
    /// Its task hears that it is ended for the others: it writes that down, and sees to the rest.
    pub end_now: Arc<Notify>,
    /// Ends its processes at once ([`crate::runtime::RuntimeDriver::kill_first`]). Its task may just wait for an answer of
    /// containerd, and on a server without memory that takes as long as nobody ends.
    pub kill: Box<dyn Fn() + Send + Sync>,
}

/// Whether it has been said that this one ends for the others ([`Running::end_now`]). For a task that has ended while its
/// own was at something else.
pub async fn is_told(end_now: &Notify) -> bool {
    tokio::select! {
        biased;
        () = end_now.notified() => true,
        () = std::future::ready(()) => false,
    }
}

/// Whether the memory of all containers together is used up, look by look: hardly anything is left below their limit, that
/// limit holds them back, and somebody has waited for memory most of the time since the last look. Or somebody reads what
/// was just taken from it again and again, from a disk that is so fast that it waits only for a moment each time: an app
/// that does something twice a second never waits most of the time, and still crawls. Twice in a row, because a program that
/// begins there does all that for a moment.
#[derive(Debug, Default)]
struct UsedUp {
    before: Option<(Instant, CommonLook)>,
    found: bool,
}

impl UsedUp {
    fn observe(&mut self, now: Instant, look: CommonLook) -> bool {
        let found = self.before.replace((now, look)).is_some_and(|(at, before)| {
            let span = now.duration_since(at);
            let read_again = look.memory.back.saturating_sub(before.memory.back);
            // What has happened since an older look says little about this moment.
            span < LOOK_CLOSELY * 3
                && look.held_back > before.held_back
                && look.left().zip(look.limit).is_some_and(|(left, limit)| {
                    (left < used_up_below(limit) && waited(&before, &look, span))
                        || (left < HARDLY_ANY && at_least_per_s(read_again, span, READ_AGAIN_PER_S))
                })
        });
        std::mem::replace(&mut self.found, found) && found
    }
}

fn used_up_below(limit: u64) -> u64 {
    let (least, most) = USED_UP_MIB;
    (limit / USED_UP_BELOW).clamp(least << 20, most << 20)
}

/// Whether one of them waited for memory at least half of the time between two looks. Where the kernel does not count that:
/// whether they read again what it had just taken from them.
fn waited(before: &CommonLook, after: &CommonLook, span: Duration) -> bool {
    match (before.waited_us, after.waited_us) {
        (Some(then), Some(now)) => u128::from(now.saturating_sub(then)) * 2 >= span.as_micros(),
        _ => super::crawl::again_and_again(after.memory.back.saturating_sub(before.memory.back), span),
    }
}

#[derive(Clone)]
pub struct Pressure {
    inner: Arc<Mutex<HashMap<String, Candidate>>>,
    running: Arc<Mutex<HashMap<String, Running>>>,
    reserve_bytes: u64,
    /// The cgroup that those of all containers are in.
    all: Option<PathBuf>,
}

impl Default for Pressure {
    fn default() -> Self {
        Self::new(DEFAULT_RESERVE_BYTES)
    }
}

impl Pressure {
    pub fn new(reserve_bytes: u64) -> Self {
        Self { inner: Arc::default(), running: Arc::default(), reserve_bytes, all: None }
    }

    /// `all`: the cgroup that those of all containers are in.
    pub fn within(self, all: Option<PathBuf>) -> Self {
        Self { all, ..self }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Candidate>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn running(&self) -> MutexGuard<'_, HashMap<String, Running>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Something runs, and may be told to end.
    pub fn set_running(&self, id: &str, one: Running) {
        self.running().insert(id.to_owned(), one);
    }

    /// Registers (`Some`) or withdraws (`None`) an instance as idle.
    pub fn set_idle(&self, id: &str, idle_since: Option<Instant>, sleep_now: &Arc<Notify>) {
        let mut map = self.lock();
        match idle_since {
            Some(idle_since) => match map.get_mut(id) {
                Some(c) => c.idle_since = idle_since,
                None => {
                    map.insert(id.to_owned(), Candidate { idle_since, sleep_now: sleep_now.clone() });
                }
            },
            None => {
                map.remove(id);
            }
        }
    }

    pub fn remove(&self, id: &str) {
        self.lock().remove(id);
        self.running().remove(id);
    }

    /// The memory that a container can still get: the server has it, and all containers together may have it.
    pub fn available(&self) -> Option<u64> {
        let server = crate::metrics::mem_available()?;
        let left = self.all.as_deref().and_then(CommonLook::at).and_then(|look| look.left());
        Some(left.map_or(server, |left| left.min(server)))
    }

    /// Holds all containers together to so much (`None`: they have no limit together), and looks after them for as long as
    /// the agent runs.
    pub async fn watch(self, may_hold: Option<u64>, alarms: Alarms) {
        let Some(all) = &self.all else { return };
        let mut limit = limit_all(all, may_hold).await;
        tracing::info!(?may_hold, ?limit, "the memory of all containers together");
        let at_their_limit = Arc::new(Notify::new());
        let (mut used_up, mut crawl, mut closely) = (UsedUp::default(), Crawl::default(), false);
        let (mut kept, mut server) = (None::<Instant>, StandStill::default());
        loop {
            if closely {
                tokio::time::sleep(LOOK_CLOSELY).await;
            } else {
                tokio::time::sleep(LISTEN_AFTER).await;
                let _alarm = alarms.set(&all.join("memory.events.local"), &at_their_limit);
                let _ = tokio::time::timeout(LOOK_EVERY - LISTEN_AFTER, at_their_limit.notified()).await;
            }
            match server.observe(Instant::now(), standstill::Look::now()) {
                Some(standstill::Finds::Names) => {
                    tracing::warn!("{STANDS_STILL}: the names of all files go");
                    self.put_to_sleep(STANDS_STILL);
                    let _ =
                        tokio::time::timeout(LOOK_EVERY, tokio::task::spawn_blocking(cgroup::forget_all_names)).await;
                    server.begin(Instant::now(), standstill::Look::now());
                }
                Some(standstill::Finds::NoMemory) => self.end_one(STANDS_STILL, standstill::HELPS),
                None => {}
            }
            let look = CommonLook::at(all);
            // The cgroup went with its last container, and the limit with the cgroup.
            let gone = limit.is_some() && look.is_none_or(|look| look.limit.is_none());
            if gone || limit > may_hold {
                let before = std::mem::replace(&mut limit, limit_all(all, may_hold).await);
                if before != limit && limit == may_hold {
                    tracing::info!(?limit, "all containers together hold no more than they may");
                }
            }
            let short = look
                .and_then(|look| Some((look, look.limit?)))
                .filter(|(look, limit)| look.left().is_some_and(|left| left < limit / SHORT_BELOW));
            closely = short.is_some();
            let now = Instant::now();
            let Some((look, limit)) = short else {
                (used_up, crawl) = Default::default();
                if kept.take().is_some() {
                    cgroup::keep_files(all, None);
                }
                continue;
            };
            // Again after a while: some have come since, and less is left. Only half of that, because when all is kept the
            // kernel has nothing more to give for the next file that somebody reads, and would end one of them for it.
            if kept.is_none_or(|at| now.duration_since(at) >= LOOK_EVERY) {
                let left = look.left().unwrap_or_default();
                cgroup::keep_files(all, Some(used_up_below(limit).min(left / 2)));
                kept = Some(now);
            }
            let why = if used_up.observe(now, look) {
                "all containers together have used up their memory"
            } else if crawl.observe(now, Some(look.memory), limit) == Some(Finds::Crawls) {
                "all containers together stand still at their limit"
            } else {
                continue;
            };
            (used_up, crawl) = Default::default();
            if self.make_way(why) {
                // Who sleeps comes to an orderly end first, and that takes a moment here.
                tokio::time::sleep(EVICT_WAIT).await;
            }
        }
    }

    /// Those that have been idle longest are to sleep (`true`), or somebody is to end.
    fn make_way(&self, why: &str) -> bool {
        let sleeps = self.put_to_sleep(why);
        if !sleeps {
            self.end_one(why, 0);
        }
        sleeps
    }

    /// Those that have been idle longest are to sleep. `false`: nobody is idle.
    fn put_to_sleep(&self, why: &str) -> bool {
        let asleep: Vec<String> = (0..MAX_VICTIMS).map_while(|_| self.evict_longest_idle("")).collect();
        if !asleep.is_empty() {
            tracing::warn!(instances = ?asleep, "{why}: those that have been idle longest are to sleep");
        }
        !asleep.is_empty()
    }

    /// Of those that hold at least so much themselves a build or a sandbox is to end, or else the app that is furthest above
    /// what was counted for it.
    fn end_one(&self, why: &str, least: u64) {
        let running = self.running();
        let above = |one: &Running| {
            let own = cgroup::memory_look(&one.cgroup).map_or(0, |look| look.own);
            let above = one.counted.map_or(u64::MAX, |counted| own.saturating_sub(counted));
            // Whoever has less than was counted for it goes last: those with a disk after the others, and the largest first.
            (above, !one.has_disk, own)
        };
        let all = running.iter().map(|(id, one)| (above(one), id, one)).filter(|((.., own), ..)| *own >= least);
        match all.max_by_key(|(above, ..)| *above) {
            Some(((above, _, own), id, one)) => {
                let is_app = one.counted.is_some();
                tracing::warn!(instance = %id, own, above, is_app, "{why}: this one is to end");
                one.end_now.notify_one();
                (one.kill)();
            }
            None if running.is_empty() => tracing::warn!("{why}, and no app runs"),
            None => tracing::warn!("{why}, and no app holds so much that its end would help"),
        }
    }

    /// Asks the instance that has been idle longest (other than `except`)
    /// to sleep now and withdraws it. Returns its id.
    pub fn evict_longest_idle(&self, except: &str) -> Option<String> {
        let mut map = self.lock();
        let id = map.iter().filter(|(id, _)| id.as_str() != except).min_by_key(|(_, c)| c.idle_since)?.0.clone();
        let candidate = map.remove(&id)?;
        candidate.sleep_now.notify_one();
        Some(id)
    }

    /// Whether starting something that needs `need_bytes` leaves less than
    /// the reserve, given `available_bytes` ([`Pressure::available`]).
    pub fn short(&self, need_bytes: u64, available_bytes: u64) -> bool {
        available_bytes < need_bytes.saturating_add(self.reserve_bytes)
    }

    /// Before every start: while memory is short, puts the longest-idle
    /// instance to sleep and waits (briefly) for its memory, at most
    /// [`MAX_VICTIMS`] of them. Never fails the start.
    pub async fn make_room(&self, id: &str, need_bytes: u64) {
        self.make_room_with(id, need_bytes, || self.available()).await;
    }

    /// [`Pressure::make_room`] with another `available`. Returns
    /// the instances asked to sleep.
    async fn make_room_with(&self, id: &str, need_bytes: u64, available: impl Fn() -> Option<u64>) -> Vec<String> {
        let mut asked = Vec::new();
        while asked.len() < MAX_VICTIMS {
            let Some(now) = available() else { return asked };
            if !self.short(need_bytes, now) {
                return asked;
            }
            let Some(victim) = self.evict_longest_idle(id) else {
                tracing::info!(
                    instance = id,
                    available = now,
                    need_bytes,
                    asked = asked.len(),
                    "memory is short and nothing idle can sleep"
                );
                return asked;
            };
            tracing::info!(instance = id, victim = %victim, available = now, need_bytes, "memory is short: putting the longest-idle instance to sleep");
            asked.push(victim);
            let deadline = Instant::now() + EVICT_WAIT;
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
                match available() {
                    Some(now) if self.short(need_bytes, now) => {}
                    _ => return asked,
                }
            }
        }
        tracing::warn!(
            instance = id,
            need_bytes,
            asked = asked.len(),
            "memory is still short after asking idle instances to sleep"
        );
        asked
    }
}

/// [`cgroup::limit_all`]. `None`: there is no limit, or it cannot be set.
async fn limit_all(all: &Path, may_hold: Option<u64>) -> Option<u64> {
    let all = all.to_owned();
    // It lasts as long as the kernel needs to take back what was read from files.
    let limit = tokio::task::spawn_blocking(move || cgroup::limit_all(&all, may_hold)).await.ok()?;
    limit.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cannot limit the memory of all containers together");
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_longest_idle_instance_is_asked_to_sleep() {
        let pressure = Pressure::new(100);
        let now = Instant::now();
        let (a, b, c) = (Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
        pressure.set_idle("a", Some(now + Duration::from_secs(870)), &a);
        pressure.set_idle("b", Some(now + Duration::from_secs(600)), &b);
        pressure.set_idle("c", Some(now), &c);
        // The waking instance itself is never chosen.
        assert_eq!(pressure.evict_longest_idle("c").as_deref(), Some("b"));
        tokio::time::timeout(Duration::from_secs(1), b.notified()).await.unwrap_or_else(|e| panic!("b: {e}"));
        // Asked once: it is withdrawn until it registers again.
        assert_eq!(pressure.evict_longest_idle("c").as_deref(), Some("a"));
        assert_eq!(pressure.evict_longest_idle("c"), None);
        // An instance in use withdraws itself.
        pressure.set_idle("a", Some(now), &a);
        pressure.set_idle("a", None, &a);
        assert_eq!(pressure.evict_longest_idle("x").as_deref(), Some("c"));
        assert_eq!(pressure.evict_longest_idle("x"), None);
        // So does one that goes away.
        pressure.set_idle("c", Some(now), &c);
        pressure.remove("c");
        assert_eq!(pressure.evict_longest_idle("x"), None);
    }

    /// A victim whose memory does not come back in time is passed over for
    /// the next; once there is room nobody else is asked; never more than
    /// MAX_VICTIMS; two starts at once never ask the same one.
    #[tokio::test(start_paused = true)]
    async fn the_next_victim_is_asked_while_memory_stays_short() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let pressure = Pressure::new(0);
        let now = Instant::now();
        let notifies: Vec<Arc<Notify>> = (0..6).map(|_| Arc::new(Notify::new())).collect();
        for (i, n) in notifies.iter().enumerate() {
            pressure.set_idle(&format!("v{i}"), Some(now + Duration::from_secs(i as u64)), n);
        }
        // Memory comes back with the second victim only (the first declined, or archives).
        let available = Arc::new(AtomicU64::new(10));
        let room = {
            let (pressure, available) = (pressure.clone(), available.clone());
            move || {
                let asked = 6 - pressure.lock().len() as u64;
                Some(if asked >= 2 { 100 } else { available.load(Ordering::SeqCst) })
            }
        };
        assert_eq!(pressure.make_room_with("w", 50, room).await, ["v0", "v1"]);
        // Short for good: at most MAX_VICTIMS are asked.
        assert_eq!(pressure.make_room_with("w", 50, || Some(10)).await.len(), MAX_VICTIMS);
        assert!(pressure.lock().is_empty());
        // Two at once take different victims.
        let p = Pressure::new(0);
        for (i, n) in notifies.iter().take(2).enumerate() {
            p.set_idle(&format!("x{i}"), Some(now + Duration::from_secs(i as u64)), n);
        }
        let (a, b) = tokio::join!(p.make_room_with("w1", 50, || Some(10)), p.make_room_with("w2", 50, || Some(10)));
        let mut all: Vec<String> = a.into_iter().chain(b).collect();
        all.sort();
        assert_eq!(all, ["x0", "x1"]);
        // Room enough: nobody is asked.
        p.set_idle("y", Some(now), &notifies[0]);
        assert!(p.make_room_with("w", 50, || Some(1000)).await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn who_has_taken_more_than_was_counted_for_it_ends_before_the_others() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let pressure = Pressure::new(0);
        let killed = Arc::new(Mutex::new(Vec::new()));
        let run = |id: &str, counted: Option<u64>, own: u64, has_disk: bool| {
            let cgroup = dir.path().join(id);
            std::fs::create_dir(&cgroup).unwrap_or_else(|e| panic!("{e}"));
            let files =
                [("memory.current", (own + 9_000).to_string()), ("memory.stat", format!("anon {own}\nfile 9000\n"))];
            for (file, text) in files {
                std::fs::write(cgroup.join(file), text).unwrap_or_else(|e| panic!("{e}"));
            }
            let end_now = Arc::new(Notify::new());
            let (name, killed) = (id.to_owned(), killed.clone());
            let kill = Box::new(move || killed.lock().unwrap_or_else(PoisonError::into_inner).push(name.clone()));
            pressure.set_running(id, Running { cgroup, counted, has_disk, end_now: end_now.clone(), kill });
            (id.to_owned(), end_now)
        };
        let all = [
            run("small", Some(50), 10, false),
            run("large", Some(4_000), 3_000, false),
            run("database", Some(4_000), 3_500, true),
            run("leaks", Some(100), 900, true),
            run("build", None, 20, false),
        ];
        let sleeps = Arc::new(Notify::new());
        pressure.set_idle("small", Some(Instant::now()), &sleeps);
        // Sleep costs nobody anything.
        assert!(pressure.make_way("why"));
        assert!(tokio::time::timeout(Duration::from_millis(50), sleeps.notified()).await.is_ok());
        let told = async || {
            let mut told = Vec::new();
            for (id, end_now) in &all {
                if tokio::time::timeout(Duration::from_millis(50), end_now.notified()).await.is_ok() {
                    told.push(id.as_str());
                }
            }
            told
        };
        // The server itself has nothing left: the same, but nobody who holds too little to help it.
        for (least, who) in [
            (10, Some("build")),
            (100, Some("leaks")),
            (1_000, Some("large")),
            (3_100, Some("database")),
            (3_501, None),
        ] {
            pressure.end_one("why", least);
            assert_eq!(told().await, Vec::from_iter(who), "{least}");
            let killed = std::mem::take(&mut *killed.lock().unwrap_or_else(PoisonError::into_inner));
            assert_eq!(killed, Vec::from_iter(who), "who is told does not have to hear it: {least}");
        }
        let mut ended = Vec::new();
        for _ in 0..6 {
            assert!(!pressure.make_way("why"));
            for id in told().await {
                pressure.remove(id);
                ended.push(id);
            }
        }
        assert_eq!(ended, ["build", "leaks", "large", "small", "database"]);
    }

    #[test]
    fn their_memory_is_used_up_when_nothing_is_left_and_somebody_waits_for_it() {
        const LIMIT: u64 = 1462 << 20;
        // Looks half a second apart: MiB left, of what they were held back, and of the time somebody waited, and pages read
        // again. The number of the look that finds it.
        let finds = |looks: &[(u64, bool, Option<u64>, u64)]| {
            let (start, mut used_up) = (Instant::now(), UsedUp::default());
            let (mut held_back, mut waited, mut back) = (0, 0, 0);
            let mut look = |n: usize, (left, held, percent, pages): (u64, bool, Option<u64>, u64)| {
                (held_back, waited, back) =
                    (held_back + u64::from(held), waited + percent.unwrap_or(0) * 5_000, back + pages);
                let memory = cgroup::MemoryLook { own: LIMIT - (left << 20), back, ..Default::default() };
                let look = CommonLook { memory, limit: Some(LIMIT), held_back, waited_us: percent.map(|_| waited) };
                used_up.observe(start + LOOK_CLOSELY * u32::try_from(n).unwrap_or(0), look)
            };
            looks.iter().enumerate().position(|(n, one)| look(n, *one))
        };
        let at = |left: u64, percent: u64| (left, true, Some(percent), 0);
        assert_eq!(finds(&[at(5, 90), at(5, 90), at(5, 90)]), Some(2), "a second after the first look");
        assert_eq!(finds(&[at(5, 90), at(5, 40), at(5, 90), at(5, 90)]), Some(3), "twice in a row");
        assert_eq!(finds(&[at(24, 1); 100]), None, "little is left, and everybody gets on");
        assert_eq!(finds(&[at(95, 90); 100]), None, "there is some");
        assert_eq!(finds(&[(5, false, Some(90), 0); 100]), None, "one waits at its own limit");
        // Read again from a fast disk in that half second.
        let reads = |pages: u64| (18, true, Some(15), pages);
        assert_eq!(finds(&[reads(30_000); 3]), Some(2), "nobody waits long, and nobody gets on");
        assert_eq!(finds(&[0, 90_000, 9_000, 90_000, 60_000].map(reads)), Some(4), "twice in a row");
        assert_eq!(finds(&[reads(9_000); 100]), None, "somebody reads a little again");
        assert_eq!(
            finds(&[(40, true, Some(15), 90_000); 100]),
            None,
            "one reads more than fits, and the others get on"
        );
        // A kernel that does not count who waits.
        assert_eq!((finds(&[(5, true, None, 9_000); 9]), finds(&[(5, true, None, 90); 100])), (Some(2), None));
        let below = [591, 1_462, 3_169, 60_000].map(|mib| used_up_below(mib << 20) >> 20);
        assert_eq!(below, [64, 91, 198, 256]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_is_there_again_when_the_cgroup_was_gone() {
        async fn limit(all: &Path) -> u64 {
            for _ in 0..100 {
                if let Ok(limit) = std::fs::read_to_string(all.join("memory.max")) {
                    return limit.parse().unwrap_or_else(|e| panic!("{limit}: {e}"));
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            panic!("no limit")
        }
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let all = dir.path().join("all");
        let watch = tokio::spawn(Pressure::new(0).within(Some(all.clone())).watch(Some(256 << 20), Alarms::start()));
        assert_eq!(limit(&all).await, 256 << 20);
        std::fs::remove_dir_all(&all).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(limit(&all).await, 256 << 20);
        watch.abort();
    }

    #[test]
    fn what_can_be_had_is_also_what_all_containers_may_still_have() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let write = |file: &str, text: &str| {
            std::fs::write(dir.path().join(file), text).unwrap_or_else(|e| panic!("{e}"));
        };
        let pressure = Pressure::new(0).within(Some(dir.path().to_owned()));
        write("memory.current", "900\n");
        write("memory.stat", "anon 100\nfile 600\nshmem 200\nslab_reclaimable 50\n");
        write("memory.high", "max\n");
        assert!(pressure.available() > Some(1_000), "the server's");
        write("memory.high", "1000\n");
        // The rest are files, and the kernel can take them back.
        assert_eq!(pressure.available(), Some(700));
    }

    #[test]
    fn short_means_less_than_need_plus_reserve() {
        let pressure = Pressure::new(64);
        assert!(pressure.short(100, 163));
        assert!(!pressure.short(100, 164));
        assert!(Pressure::new(u64::MAX).short(1, u64::MAX - 1), "no overflow");
    }
}
