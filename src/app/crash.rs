//! Crash handling of app instances (`compute.md` "Limits"): an instance
//! that exits is restarted with backoff (1 s → 60 s); 5 failures in 10
//! minutes are a crash loop, reported as `failed` (`crash_loop`) while the
//! restarts go on at the capped backoff.
//!
//! A failure is an exit of the instance's process that the agent did not
//! ask for, a start that did not become ready in time and a restart after
//! failed health checks. Failure times are wall-clock seconds, so the
//! window survives an agent restart (they are persisted).

use std::time::Duration;

use crate::backoff::Backoff;

pub const WINDOW_S: i64 = 600;
pub const THRESHOLD: usize = 5;
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A task that ran this long is stable: the backoff starts over.
pub const STABLE_RUN: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct CrashTracker {
    failures: Vec<i64>,
    backoff: Backoff,
}

impl Default for CrashTracker {
    fn default() -> Self {
        Self::restore(Vec::new(), 0)
    }
}

impl CrashTracker {
    /// From persisted failure times (after an agent restart).
    pub fn restore(mut failures: Vec<i64>, now: i64) -> Self {
        failures.retain(|at| now - *at < WINDOW_S && *at <= now);
        failures.sort_unstable();
        let mut backoff = Backoff::new(BACKOFF_MIN, BACKOFF_MAX);
        // Continue roughly where the previous process stopped.
        for _ in 0..failures.len() {
            let _ = backoff.next_delay();
        }
        Self { failures, backoff }
    }

    /// Records a failure at `now`; returns how long to wait before the next
    /// start.
    pub fn failure(&mut self, now: i64) -> Duration {
        self.prune(now);
        self.failures.push(now);
        // Exactly 1, 2, 4, ... 60 seconds: no jitter, nothing here is a
        // herd of clients.
        let delay = self.backoff.ceiling();
        self.backoff.next_delay();
        delay
    }

    fn prune(&mut self, now: i64) {
        self.failures.retain(|at| now - *at < WINDOW_S);
        // Bounded even with a broken clock.
        let excess = self.failures.len().saturating_sub(64);
        self.failures.drain(..excess);
    }

    /// Failures in the last 10 minutes.
    pub fn recent(&self, now: i64) -> usize {
        self.failures.iter().filter(|at| now - **at < WINDOW_S).count()
    }

    pub fn looping(&self, now: i64) -> bool {
        self.recent(now) >= THRESHOLD
    }

    /// The task ran for [`STABLE_RUN`]: the next failure waits 1 s again.
    /// The window is kept: an instance that dies every two minutes is
    /// still a crash loop.
    pub fn stable(&mut self) {
        self.backoff.reset();
    }

    /// A new generation or a restart requested by an operation.
    pub fn reset(&mut self) {
        self.failures.clear();
        self.backoff.reset();
    }

    pub fn failures(&self) -> &[i64] {
        &self.failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_from_one_second_to_a_minute() {
        let mut crash = CrashTracker::default();
        let mut ceilings = Vec::new();
        for i in 0..9 {
            let ceiling = crash.backoff.ceiling();
            let delay = crash.failure(1000 + i);
            assert_eq!(delay, ceiling);
            ceilings.push(ceiling.as_secs());
        }
        assert_eq!(ceilings, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        crash.stable();
        assert_eq!(crash.failure(2000), Duration::from_secs(1));
    }

    #[test]
    fn five_failures_in_ten_minutes_are_a_crash_loop() {
        let mut crash = CrashTracker::default();
        for i in 0..4 {
            crash.failure(1000 + i * 100);
            assert!(!crash.looping(1000 + i * 100));
        }
        crash.failure(1400);
        assert!(crash.looping(1400));
        assert_eq!(crash.recent(1400), 5);
        // The first failure leaves the window at 1600.
        assert!(crash.looping(1599));
        assert!(!crash.looping(1600));
        // A stable run restarts the backoff, not the window.
        crash.stable();
        assert!(crash.looping(1500));
        crash.reset();
        assert!(!crash.looping(1500));
        assert!(crash.failures().is_empty());
    }

    #[test]
    fn slow_failures_are_not_a_loop() {
        let mut crash = CrashTracker::default();
        for i in 0..20 {
            crash.failure(i * 151);
            assert!(!crash.looping(i * 151), "4 failures per 10 minutes at most");
        }
    }

    #[test]
    fn restored_from_persisted_times() {
        let crash = CrashTracker::restore(vec![100, 5000, 5100, 5200, 5300, 5400, 9999], 5450);
        assert_eq!(crash.failures(), [5000, 5100, 5200, 5300, 5400], "old and future entries are dropped");
        assert!(crash.looping(5450));
        assert_eq!(crash.backoff.ceiling(), Duration::from_secs(32));
    }
}
