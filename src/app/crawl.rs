//! An app that only crawls at its memory limit counts as out of memory.
//!
//! At its limit, the kernel takes a file page away each time the task asks
//! for memory (its own code, its files) and kills nothing while there is one
//! to take: the task reads the page back at once and waits for memory most of
//! the time. Nothing answers, for minutes, until the kernel finally kills one
//! process of it. So an app or a cron run whose memory has been at its limit
//! (at least [`AT_LIMIT_PERCENT`]) for [`WINDOW`] and that waited for memory
//! at least [`MIN_STALL_PERCENT`] of that time is ended like an OOM.
//!
//! "Waited" is PSI's `full` line of `memory.pressure` (every process of the
//! cgroup waiting at once), from its `total` (microseconds) over the window
//! rather than from `avg10`: `avg10` is a moving average that needs about 7 s
//! of a full stall to reach 50. Without PSI in the kernel: the limit was hit
//! again during the window (`max` of `memory.events`) and at least
//! [`MIN_REFAULTS_PER_S`] file pages a second were read again right after the
//! kernel took them (`workingset_refault_file`).
//!
//! An app that writes faster than the disk waits at its limit too
//! ([`crate::cgroup::hold_at`]), for as long as it writes, and that is no
//! crawl: when a look finds that it stood still and that it is the disk that
//! it waits for ([`crate::cgroup::waits_for_disk`]), the window begins anew.
//!
//! Only apps (services and cron runs) are looked at this way: a database may
//! live at its limit on purpose, and a build has limits of its own. Looking
//! costs nothing below [`WATCH_FROM_PERCENT`] (the usual samples read the
//! memory anyway); above it, three small files every [`CHECK_EVERY`].

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

use crate::cgroup::MemoryStall;

/// From this share of its limit on, a task is looked at every [`CHECK_EVERY`].
pub const WATCH_FROM_PERCENT: u64 = 90;
/// At its limit: at least this share of it.
pub const AT_LIMIT_PERCENT: u64 = 95;
pub const WINDOW: Duration = Duration::from_secs(10);
pub const CHECK_EVERY: Duration = Duration::from_secs(1);
pub const MIN_STALL_PERCENT: u64 = 50;
pub const MIN_REFAULTS_PER_S: u64 = 1_000;

fn share_at_least(m: &MemoryStall, percent: u64) -> bool {
    m.max.is_some_and(|max| max > 0 && m.current.saturating_mul(100) >= max.saturating_mul(percent))
}

/// Whether a task is near enough to its limit to be looked at closely.
pub fn near_limit(m: &MemoryStall) -> bool {
    share_at_least(m, WATCH_FROM_PERCENT)
}

/// Whether `current` (bytes) is near the `limit` of a spec: the usual sample
/// starts the close look with it.
pub fn near(current: u64, limit: u64) -> bool {
    limit > 0 && current.saturating_mul(100) >= limit.saturating_mul(WATCH_FROM_PERCENT)
}

/// The looks of one task while it is at its limit.
#[derive(Debug, Default)]
pub struct Crawl {
    looks: VecDeque<(Instant, MemoryStall)>,
}

impl Crawl {
    pub fn reset(&mut self) {
        self.looks.clear();
    }

    /// Whether the task mostly waited for memory since the look before.
    pub fn stood_still(&self, now: Instant, look: &MemoryStall) -> bool {
        self.looks.back().is_some_and(|(at, before)| waited(before, look, now.duration_since(*at)))
    }

    /// One look (`None`: the cgroup is gone). `true` when the task has been
    /// at its limit for the whole [`WINDOW`] and crawled during it.
    pub fn observe(&mut self, now: Instant, look: Option<MemoryStall>) -> bool {
        let Some(look) = look.filter(|m| share_at_least(m, AT_LIMIT_PERCENT)) else {
            self.looks.clear();
            return false;
        };
        self.looks.push_back((now, look));
        // The newest look at least a window old is the base; older ones go.
        while self.looks.len() >= 2 && self.looks.get(1).is_some_and(|(at, _)| now.duration_since(*at) >= WINDOW) {
            self.looks.pop_front();
        }
        let Some(&(since, base)) = self.looks.front() else { return false };
        let span = now.duration_since(since);
        span >= WINDOW && waited(&base, &look, span)
    }
}

/// Whether a task waited for memory for most of the time between two looks.
fn waited(before: &MemoryStall, after: &MemoryStall, span: Duration) -> bool {
    match (before.full_stall_us, after.full_stall_us) {
        (Some(before), Some(after)) => {
            let span_us = u64::try_from(span.as_micros()).unwrap_or(u64::MAX);
            after.saturating_sub(before).saturating_mul(100) >= span_us.saturating_mul(MIN_STALL_PERCENT)
        }
        _ => {
            let refaults = after.refaults.saturating_sub(before.refaults);
            after.limit_hits > before.limit_hits && refaults >= MIN_REFAULTS_PER_S.saturating_mul(span.as_secs())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 128 << 20;

    fn psi(current: u64, stall_us: u64) -> Option<MemoryStall> {
        Some(MemoryStall { current, max: Some(LIMIT), full_stall_us: Some(stall_us), ..MemoryStall::default() })
    }

    fn no_psi(current: u64, limit_hits: u64, refaults: u64) -> Option<MemoryStall> {
        Some(MemoryStall { current, max: Some(LIMIT), full_stall_us: None, limit_hits, refaults })
    }

    #[test]
    fn a_task_that_crawls_at_its_limit_for_ten_seconds_is_out_of_memory() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        // At its limit and waiting for memory 80 % of every second.
        for s in 0..10 {
            assert!(!crawl.observe(at(s), psi(LIMIT - 1, s * 800_000)), "not yet at {s} s");
        }
        assert!(crawl.observe(at(10), psi(LIMIT - 1, 8_000_000)), "10 s at the limit, 80 % stalled");
    }

    #[test]
    fn a_task_at_its_limit_that_still_works_is_left_alone() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        // At its limit for a minute, waiting 20 % of the time (a cache that fills its limit).
        for s in 0..=60 {
            assert!(!crawl.observe(start + Duration::from_secs(s), psi(LIMIT, s * 200_000)));
        }
    }

    #[test]
    fn the_window_starts_again_below_the_limit() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        for s in 0..6 {
            assert!(!crawl.observe(at(s), psi(LIMIT, s * 1_000_000)));
        }
        // Below 95 % for one look: the window begins anew.
        assert!(!crawl.observe(at(6), psi(LIMIT / 2, 6_000_000)));
        for s in 7..17 {
            assert!(!crawl.observe(at(s), psi(LIMIT, s * 1_000_000)), "{s}");
        }
        assert!(crawl.observe(at(17), psi(LIMIT, 17_000_000)));
        // A cgroup that is gone ends the looks too.
        assert!(!crawl.observe(at(18), None));
        assert!(!crawl.observe(at(19), psi(LIMIT, 19_000_000)));
    }

    #[test]
    fn the_last_ten_seconds_count_not_the_first() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        // 20 s at the limit with little waiting, then it starts to crawl.
        let mut stall = 0;
        for s in 0..=20 {
            stall += 100_000;
            assert!(!crawl.observe(at(s), psi(LIMIT, stall)));
        }
        let mut fired = None;
        for s in 21..=40 {
            stall += 900_000;
            if crawl.observe(at(s), psi(LIMIT, stall)) {
                fired = Some(s);
                break;
            }
        }
        // 50 % of the last 10 s reached after about 6 s of crawling.
        assert!(fired.is_some_and(|s| (25..=31).contains(&s)), "{fired:?}");
    }

    #[test]
    fn without_psi_the_limit_hits_and_refaults_count() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let at = |s: u64| start + Duration::from_secs(s);
        for s in 0..10 {
            assert!(!crawl.observe(at(s), no_psi(LIMIT, 100 + s, s * 12_000)));
        }
        assert!(crawl.observe(at(10), no_psi(LIMIT, 110, 120_000)), "12 000 refaults a second");
        let mut calm = Crawl::default();
        for s in 0..=20 {
            assert!(!calm.observe(at(s), no_psi(LIMIT, 100 + s, s * 10)), "few refaults: it works");
        }
        let mut quiet = Crawl::default();
        for s in 0..=20 {
            assert!(!quiet.observe(at(s), no_psi(LIMIT, 100, s * 12_000)), "the limit was not hit again");
        }
    }

    #[test]
    fn who_stood_still_since_the_last_look() {
        let start = Instant::now();
        let mut crawl = Crawl::default();
        let stood_still = |crawl: &Crawl, stall_us| {
            let look = psi(LIMIT, stall_us).unwrap_or_default();
            crawl.stood_still(start + Duration::from_secs(1), &look)
        };
        assert!(!stood_still(&crawl, 900_000), "the first look");
        assert!(!crawl.observe(start, psi(LIMIT, 100_000)));
        assert!(stood_still(&crawl, 600_000) && !stood_still(&crawl, 590_000));
    }

    #[test]
    fn near_the_limit_from_ninety_percent() {
        assert!(near(LIMIT / 10 * 9 + 1024, LIMIT));
        assert!(!near(LIMIT / 2, LIMIT));
        assert!(!near(1, 0), "no limit, nothing to watch");
        let m = |current, max| MemoryStall { current, max, ..MemoryStall::default() };
        assert!(near_limit(&m(LIMIT, Some(LIMIT))));
        assert!(!near_limit(&m(LIMIT, None)), "unlimited");
        assert!(!near_limit(&m(LIMIT / 2, Some(LIMIT))));
    }
}
