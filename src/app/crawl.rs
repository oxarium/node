//! When an app is out of memory without the kernel's word, and when it needs more room for its files.
//!
//! **It keeps more than its limit.** The limit of an app is about what it keeps itself ([`MemoryLook::own`]). Files that
//! it reads and writes have room above it, and the kernel knows only one number for both ([`crate::cgroup::hold_at`]): so
//! the agent looks, and ends it as the kernel would.
//!
//! **It reads itself again.** The pages of its own program are files too. When the room is too small for those that an app
//! uses all the time, the kernel takes them as soon as they are read, and the app reads them again, a hundred thousand of
//! them a second, and gets nowhere: nothing answers, for minutes. So one that has read [`MIN_BACK_PER_S`] pages a second
//! that were taken from it just before gets twice the room above its limit, and twice that at the next look when it was not
//! enough, up to [`MOST_ROOM_FOR_FILES`] and no more than the server has. They are pages of files: the kernel takes them
//! back when somebody else needs memory.
//!
//! **It only crawls.** Where that does not help, or the server has nothing to give, an app or a cron run that has been at
//! its limit ([`AT_LIMIT_PERCENT`]) for [`WINDOW`] and waited for memory at least [`MIN_WAIT_PERCENT`] of that time is ended
//! like an OOM. "Waited" is the `full` line of `memory.pressure` (every process of the cgroup waiting at once), from its
//! `total` (microseconds) over the window rather than from `avg10`: `avg10` is a moving average that needs about 7 s of a
//! full stall to reach 50. One that reads files larger than its memory waits for the disk, and that is its right. Where the
//! kernel does not count it, one that reads itself again at every look of the window has to do instead.
//!
//! An app that writes faster than the disk waits at its limit too, for as long as it writes, and that is no crawl: when a
//! look finds that it stood still and that most of its files are not written yet, the window begins anew.
//!
//! Only apps (services and cron runs) are looked at for a crawl: a database may live at its limit on purpose, and a build
//! has limits of its own. Looking costs nothing below [`WATCH_FROM_PERCENT`] (the usual samples read the memory anyway, and
//! the kernel tells when an app has taken all of its limit: [`super::alarm`]); above it, three small files every
//! [`CHECK_EVERY`].

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

use super::pressure::DEFAULT_RESERVE_BYTES;
use crate::cgroup::{MOST_ROOM_FOR_FILES, MemoryLook, ROOM_FOR_FILES};

/// From this share of its limit on, a task is looked at every [`CHECK_EVERY`].
pub const WATCH_FROM_PERCENT: u64 = 90;
/// At its limit: at least this share of it.
pub const AT_LIMIT_PERCENT: u64 = 95;
pub const WINDOW: Duration = Duration::from_secs(10);
pub const CHECK_EVERY: Duration = Duration::from_secs(1);
pub const MIN_WAIT_PERCENT: u64 = 50;
pub const MIN_BACK_PER_S: u64 = 1_000;
/// Where pages are larger than this, new room counts as full a little later.
const PAGE: u64 = 4096;

/// What a look finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finds {
    /// It reads again what the kernel has just taken from it.
    NeedsRoom,
    /// It is out of memory: it keeps more than its limit.
    Above,
    /// It is out of memory: it is at its limit and gets nowhere.
    Crawls,
}

/// The room for files that an app gets that has `room` and needs more, on a server with so much memory `available`: twice
/// as much, but what the starts of the others need stays, and a step that is hardly one is none.
pub fn more_room(room: u64, available: Option<u64>) -> Option<u64> {
    let there = available.map_or(MOST_ROOM_FOR_FILES, |bytes| bytes.saturating_sub(DEFAULT_RESERVE_BYTES));
    let more = room.saturating_mul(2).min(MOST_ROOM_FOR_FILES).min(there / ROOM_FOR_FILES * ROOM_FOR_FILES);
    (more > room).then_some(more)
}

fn at_least(part: u64, percent: u64, whole: u64) -> bool {
    part.saturating_mul(100) >= whole.saturating_mul(percent)
}

/// Whether a task with `current` bytes is near enough to its `limit` to be looked at closely.
pub fn near(current: u64, limit: u64) -> bool {
    limit > 0 && at_least(current, WATCH_FROM_PERCENT, limit)
}

/// The looks at one task while it is at its limit.
#[derive(Debug, Default)]
pub struct Crawl {
    looks: VecDeque<(Instant, MemoryLook)>,
    /// So many pages it reads again only to fill the room that it has just got.
    fills: u64,
}

impl Crawl {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// It has so many bytes more room for its files now. The next look says whether that is enough, and the window begins
    /// anew.
    pub fn has_more_room(&mut self, bytes: u64) {
        self.looks.drain(..self.looks.len().saturating_sub(1));
        self.fills = bytes / PAGE;
    }

    /// One look at a task with this `limit` (`None`: the cgroup is gone), and what it says.
    pub fn observe(&mut self, now: Instant, look: Option<MemoryLook>, limit: u64) -> Option<Finds> {
        let Some(look) = look.filter(|look| limit > 0 && at_least(look.current, AT_LIMIT_PERCENT, limit)) else {
            self.reset();
            return None;
        };
        if look.own > limit {
            return Some(Finds::Above);
        }
        let mut needs_room = false;
        if let Some((at, before)) = self.looks.back() {
            let (span, back) = (now.duration_since(*at), look.back.saturating_sub(before.back));
            // Who has that much of files and reads them again has larger ones, and waits for the disk.
            needs_room = look.files < MOST_ROOM_FOR_FILES && again_and_again(back.saturating_sub(self.fills), span);
            self.fills = self.fills.saturating_sub(back);
            if waited_for_memory(before, &look, span) == Some(true) && writes(&look) {
                self.looks.clear();
            }
        }
        self.looks.push_back((now, look));
        // The newest look at least a window old is the base; older ones go.
        while self.looks.len() >= 2 && self.looks.get(1).is_some_and(|(at, _)| now.duration_since(*at) >= WINDOW) {
            self.looks.pop_front();
        }
        let (since, base) = self.looks.front()?;
        let span = now.duration_since(*since);
        let every_time = || {
            let next = self.looks.iter().skip(1);
            let mut pairs = self.looks.iter().zip(next);
            pairs.all(|((at, a), (then, b))| again_and_again(b.back.saturating_sub(a.back), then.duration_since(*at)))
        };
        let crawls = || waited_for_memory(base, &look, span).unwrap_or_else(every_time);
        if span >= WINDOW && crawls() {
            return Some(Finds::Crawls);
        }
        needs_room.then_some(Finds::NeedsRoom)
    }
}

/// Whether most of the files of a task are not on the disk yet, and that is no trifle beside its memory.
fn writes(look: &MemoryLook) -> bool {
    look.unwritten.saturating_mul(2) >= look.files
        && look.unwritten.saturating_mul(32) >= look.files.saturating_add(look.own)
}

/// Whether a task waited for memory most of the time between two looks. `None` when the kernel does not count it.
fn waited_for_memory(before: &MemoryLook, after: &MemoryLook, span: Duration) -> Option<bool> {
    let waited = after.memory_us?.saturating_sub(before.memory_us?);
    Some(at_least(waited, MIN_WAIT_PERCENT, u64::try_from(span.as_micros()).unwrap_or(u64::MAX)))
}

/// Whether so many pages, read again soon after the kernel had taken them, are much for this time.
pub(super) fn again_and_again(back: u64, span: Duration) -> bool {
    at_least_per_s(back, span, MIN_BACK_PER_S)
}

/// Whether that are at least `per_s` pages a second.
pub(super) fn at_least_per_s(pages: u64, span: Duration, per_s: u64) -> bool {
    pages > 0 && u128::from(pages) * 1000 >= u128::from(per_s) * span.as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 128 << 20;

    /// A look at one that keeps half of its limit and has waited so long for memory.
    fn waits(current: u64, memory_us: u64) -> Option<MemoryLook> {
        let half = LIMIT / 2;
        Some(MemoryLook { current, own: half, files: half, memory_us: Some(memory_us), ..MemoryLook::default() })
    }

    #[test]
    fn a_task_that_waits_for_memory_at_its_limit_for_ten_seconds_is_out_of_memory() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        // At its limit and waiting for memory 80 % of every second.
        for s in 0..10 {
            assert_eq!(crawl.observe(at(s), waits(LIMIT - 1, s * 800_000), LIMIT), None, "not yet at {s} s");
        }
        assert_eq!(crawl.observe(at(10), waits(LIMIT - 1, 8_000_000), LIMIT), Some(Finds::Crawls));
    }

    #[test]
    fn a_task_at_its_limit_that_still_works_is_left_alone() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        // At its limit for a minute, waiting 20 % of the time (a cache that fills its limit).
        for s in 0..=60 {
            assert_eq!(crawl.observe(start + Duration::from_secs(s), waits(LIMIT, s * 200_000), LIMIT), None);
        }
    }

    #[test]
    fn the_window_starts_again_below_the_limit() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        for s in 0..6 {
            assert_eq!(crawl.observe(at(s), waits(LIMIT, s * 1_000_000), LIMIT), None);
        }
        // Below 95 % for one look: the window begins anew.
        assert_eq!(crawl.observe(at(6), waits(LIMIT / 2, 6_000_000), LIMIT), None);
        for s in 7..17 {
            assert_eq!(crawl.observe(at(s), waits(LIMIT, s * 1_000_000), LIMIT), None, "{s}");
        }
        assert_eq!(crawl.observe(at(17), waits(LIMIT, 17_000_000), LIMIT), Some(Finds::Crawls));
        // A cgroup that is gone ends the looks too, and nothing is near no limit.
        assert_eq!(crawl.observe(at(18), None, LIMIT), None);
        assert_eq!(crawl.observe(at(19), waits(LIMIT, 19_000_000), LIMIT), None);
        assert_eq!(crawl.observe(at(29), waits(LIMIT, 29_000_000), 0), None);
    }

    #[test]
    fn the_last_ten_seconds_count_not_the_first() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        // 20 s at the limit with little waiting, then it starts to crawl.
        let mut waited = 0;
        for s in 0..=20 {
            waited += 100_000;
            assert_eq!(crawl.observe(at(s), waits(LIMIT, waited), LIMIT), None);
        }
        let mut fired = None;
        for s in 21..=40 {
            waited += 900_000;
            if crawl.observe(at(s), waits(LIMIT, waited), LIMIT).is_some() {
                fired = Some(s);
                break;
            }
        }
        // 50 % of the last 10 s reached after about 6 s of crawling.
        assert!(fired.is_some_and(|s| (25..=31).contains(&s)), "{fired:?}");
    }

    #[test]
    fn what_an_app_keeps_itself_is_all_that_its_limit_is_about() {
        let mut crawl = Crawl::default();
        let look = |own, files| Some(MemoryLook { current: own + files, own, files, ..MemoryLook::default() });
        assert_eq!(crawl.observe(Instant::now(), look(LIMIT, 40 << 20), LIMIT), None, "files have room above it");
        assert_eq!(crawl.observe(Instant::now(), look(1 << 20, LIMIT + (31 << 20)), LIMIT), None);
        assert_eq!(crawl.observe(Instant::now(), look(LIMIT + 4096, 0), LIMIT), Some(Finds::Above));
    }

    /// What the looks find in a minute, each with its second, when every second is like this.
    fn finds(files: u64, back: u64, memory_ms: Option<u64>) -> Vec<(u64, Finds)> {
        let (start, mut crawl) = (Instant::now(), Crawl::default());
        let look = |s: u64| {
            let look = MemoryLook { current: LIMIT + files, own: LIMIT - 4096, files, ..MemoryLook::default() };
            MemoryLook { back: s * back, memory_us: memory_ms.map(|ms| s * ms * 1000), ..look }
        };
        let find = |s| crawl.observe(start + Duration::from_secs(s), Some(look(s)), LIMIT).map(|found| (s, found));
        (0..=60).filter_map(find).collect()
    }

    #[test]
    fn a_task_that_reads_its_own_program_again_and_again_needs_more_room() {
        // One that hung for minutes on Linux 7.0: it waited for the disk, as the kernel says.
        let hangs = finds(60 << 20, 110_000, Some(50));
        assert_eq!((hangs.len(), hangs.first()), (60, Some(&(1, Finds::NeedsRoom))));
        // It writes a large file, or reads one for the first time.
        assert!(finds(60 << 20, 900, Some(50)).is_empty());
        assert!(finds(60 << 20, 0, Some(50)).is_empty());
        // It reads a file again and again that is larger than any room.
        assert!(finds(MOST_ROOM_FOR_FILES, 110_000, Some(50)).is_empty());
        // And where the kernel says that it waits for memory, it gets nowhere even so.
        let crawls = finds(60 << 20, 110_000, Some(600));
        assert_eq!((crawls.first(), crawls.get(9)), (Some(&(1, Finds::NeedsRoom)), Some(&(10, Finds::Crawls))));
        assert_eq!(finds(MOST_ROOM_FOR_FILES, 0, Some(600)).first(), Some(&(10, Finds::Crawls)));
        // A kernel that does not count that.
        assert_eq!(finds(MOST_ROOM_FOR_FILES, 110_000, None).first(), Some(&(10, Finds::Crawls)));
        assert!(finds(60 << 20, 900, None).is_empty());
    }

    #[test]
    fn who_begins_to_read_itself_again_gets_room_before_anybody_ends_it() {
        // At its limit for half a minute without trouble, on a kernel that does not count who waits.
        let (start, mut crawl) = (Instant::now(), Crawl::default());
        let mut look = |s: u64, back: u64| {
            let look = MemoryLook { current: LIMIT, own: LIMIT - 4096, files: 60 << 20, back, ..MemoryLook::default() };
            crawl.observe(start + Duration::from_secs(s), Some(look), LIMIT)
        };
        assert!((0..=30).all(|s| look(s, 0).is_none()));
        // The server has no more: ten seconds of it are a crawl, and a pause begins them anew.
        for s in 31..=35 {
            assert_eq!(look(s, (s - 30) * 100_000), Some(Finds::NeedsRoom), "{s}");
        }
        assert_eq!(look(36, 500_000), None);
        for s in 37..=45 {
            assert_eq!(look(s, (s - 31) * 100_000), Some(Finds::NeedsRoom), "{s}");
        }
        assert_eq!(look(46, 1_500_000), Some(Finds::Crawls));
    }

    #[test]
    fn what_fills_its_new_room_does_not_say_that_it_needs_more() {
        let (start, mut crawl) = (Instant::now(), Crawl::default());
        // A look, and so many MiB more after it.
        let mut look = |s: u64, back: u64, more: u64| {
            let look = MemoryLook { current: LIMIT, own: LIMIT - 4096, files: 60 << 20, back, ..MemoryLook::default() };
            let found = crawl.observe(start + Duration::from_secs(s), Some(look), LIMIT);
            if more > 0 {
                crawl.has_more_room(more << 20);
            }
            found
        };
        assert_eq!(look(0, 0, 0), None);
        assert_eq!(look(1, 50_000, 32), Some(Finds::NeedsRoom));
        // 32 MiB are 8,192 pages.
        assert_eq!(look(2, 59_000, 0), None, "it was enough");
        assert_eq!(look(3, 59_500, 0), None);
        assert_eq!(look(4, 61_000, 64), Some(Finds::NeedsRoom), "a second time, later");
        // And one for which it is not enough.
        assert_eq!(look(5, 161_000, 0), Some(Finds::NeedsRoom));
    }

    #[test]
    fn an_app_gets_twice_the_room_as_long_as_the_server_has_it() {
        let more = |room: u64, available: Option<u64>| {
            more_room(room << 20, available.map(|mib| mib << 20)).map(|bytes| bytes >> 20)
        };
        assert_eq!([32, 64, 128, 256].map(|room| more(room, Some(4000))), [Some(64), Some(128), Some(256), None]);
        assert_eq!(more(64, Some(200)), Some(128), "64 MiB stay for the others");
        assert_eq!(more(128, Some(200)), None);
        assert_eq!(more(128, Some(300)), Some(224), "all that there is, in steps of 32");
        assert_eq!((more(32, Some(120)), more(32, Some(10))), (None, None), "nothing to give");
        assert_eq!(more(32, None), Some(64));
    }

    #[test]
    fn who_stands_still_until_its_files_are_written_does_not_crawl() {
        let ends = |own: u64, files: u64, unwritten: u64| {
            let (start, mut crawl) = (Instant::now(), Crawl::default());
            (0..=60).find(|&s| {
                let (own, files, unwritten) = (own << 20, files << 20, unwritten << 20);
                let look = MemoryLook { current: LIMIT, own, files, unwritten, ..MemoryLook::default() };
                let look = MemoryLook { memory_us: Some(s * 900_000), ..look };
                crawl.observe(start + Duration::from_secs(s), Some(look), LIMIT).is_some()
            })
        };
        assert_eq!(ends(20, 170, 150), None, "a large file on its way");
        assert_eq!(ends(100, 20, 11), None, "and beside much memory of its own");
        assert_eq!(ends(20, 170, 65), Some(10), "most of its files could go at once");
        assert_eq!(ends(120, 5, 3), Some(10), "its own program and a line in a log");
        assert_eq!(ends(128, 0, 0), Some(10), "no files at all");
    }

    #[test]
    fn near_the_limit_from_ninety_percent() {
        assert!(near(LIMIT / 10 * 9 + 1024, LIMIT));
        assert!(!near(LIMIT / 2, LIMIT));
        assert!(!near(1, 0), "no limit, nothing to watch");
    }
}
