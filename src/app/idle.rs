//! The idle rule (`compute.md` "Sleep and wake"): the agent counts the
//! inbound TCP connections to an instance's ports every 15 s, those that have
//! just ended too; after `sleep_after_s` without any, the instance is put to
//! sleep.
//!
//! [`IdleTracker`] is the bookkeeping of one instance. A start, a wake and
//! a wake request for a running instance count as activity (a router is
//! about to connect). A sample that could not be taken counts as activity
//! too: an instance is never put to sleep on missing information.

use std::time::Duration;

use tokio::time::Instant;

/// How often connections are counted.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct IdleTracker {
    last_active: Instant,
    /// Connections at the last sample; `None` before the first sample
    /// since the last activity.
    last_sample: Option<u32>,
}

impl IdleTracker {
    pub fn new(now: Instant) -> Self {
        Self { last_active: now, last_sample: None }
    }

    /// The instance started, woke or is about to be used.
    pub fn touch(&mut self, now: Instant) {
        self.last_active = now;
        self.last_sample = None;
    }

    /// Records a sample: `Some(n)` connections, open or just ended, `None`
    /// when they could not be counted.
    pub fn observe(&mut self, connections: Option<u32>, now: Instant) {
        match connections {
            Some(0) => self.last_sample = Some(0),
            Some(n) => {
                self.last_active = now;
                self.last_sample = Some(n);
            }
            None => self.touch(now),
        }
    }

    /// Since when nothing was connected, if the last sample saw nothing.
    pub fn idle_since(&self) -> Option<Instant> {
        (self.last_sample == Some(0)).then_some(self.last_active)
    }

    /// Whether the instance was idle for `sleep_after` (and a sample since
    /// its last activity confirmed that nothing is connected).
    pub fn should_sleep(&self, sleep_after: Option<Duration>, now: Instant) -> bool {
        match (sleep_after, self.idle_since()) {
            (Some(after), Some(since)) => now.saturating_duration_since(since) >= after,
            _ => false,
        }
    }

    /// When [`Self::should_sleep`] can first become true.
    pub fn sleep_due_at(&self, sleep_after: Option<Duration>) -> Option<Instant> {
        sleep_after.map(|after| self.last_active + after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn sleeps_after_the_idle_time_without_connections() {
        let t0 = Instant::now();
        let after = Some(60 * S);
        let mut idle = IdleTracker::new(t0);
        // Never before a sample confirmed that nothing is connected.
        assert!(!idle.should_sleep(after, t0 + 600 * S));
        idle.observe(Some(0), t0 + 15 * S);
        assert!(!idle.should_sleep(after, t0 + 59 * S));
        assert!(idle.should_sleep(after, t0 + 60 * S));
        assert_eq!(idle.idle_since(), Some(t0));
        assert_eq!(idle.sleep_due_at(after), Some(t0 + 60 * S));
        // `sleep_after_s: null`: never.
        assert!(!idle.should_sleep(None, t0 + 3600 * S));
    }

    #[test]
    fn connections_and_wakes_restart_the_clock() {
        let t0 = Instant::now();
        let after = Some(60 * S);
        let mut idle = IdleTracker::new(t0);
        idle.observe(Some(2), t0 + 45 * S);
        assert_eq!(idle.idle_since(), None);
        idle.observe(Some(0), t0 + 60 * S);
        assert!(!idle.should_sleep(after, t0 + 100 * S), "idle since the last sample with connections");
        assert!(idle.should_sleep(after, t0 + 105 * S));
        // A wake request for a running instance: a client is on its way.
        idle.touch(t0 + 104 * S);
        assert!(!idle.should_sleep(after, t0 + 105 * S));
        idle.observe(Some(0), t0 + 119 * S);
        assert!(idle.should_sleep(after, t0 + 164 * S));
    }

    #[test]
    fn an_unknown_count_keeps_the_instance_awake() {
        let t0 = Instant::now();
        let after = Some(30 * S);
        let mut idle = IdleTracker::new(t0);
        idle.observe(Some(0), t0 + 15 * S);
        idle.observe(None, t0 + 30 * S);
        assert!(!idle.should_sleep(after, t0 + 45 * S));
        assert_eq!(idle.idle_since(), None);
        idle.observe(Some(0), t0 + 45 * S);
        assert!(!idle.should_sleep(after, t0 + 59 * S));
        assert!(idle.should_sleep(after, t0 + 60 * S));
    }
}
