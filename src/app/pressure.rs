//! The memory-pressure rule (`compute.md` "Sleep and wake"): when memory on
//! the node runs short during a wake, the agent first puts to sleep the
//! idle sleepable instance (app or free database) that has been idle
//! longest.
//!
//! Every awake instance with `sleep_after_s` registers here while nothing
//! is connected to it, with the time it became idle and a [`Notify`] its
//! supervisor listens on. A waking instance that finds too little
//! `MemAvailable` asks the longest-idle one to sleep now; the asked
//! supervisor counts its connections once more and declines if it is in
//! use after all.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Memory kept free beyond what the waking instance is expected to use.
pub const DEFAULT_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
/// How long a wake waits for the memory of an instance it put to sleep.
pub const EVICT_WAIT: Duration = Duration::from_secs(2);

struct Candidate {
    idle_since: Instant,
    sleep_now: Arc<Notify>,
}

#[derive(Clone)]
pub struct Pressure {
    inner: Arc<Mutex<HashMap<String, Candidate>>>,
    reserve_bytes: u64,
}

impl Default for Pressure {
    fn default() -> Self {
        Self::new(DEFAULT_RESERVE_BYTES)
    }
}

impl Pressure {
    pub fn new(reserve_bytes: u64) -> Self {
        Self { inner: Arc::default(), reserve_bytes }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Candidate>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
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
    /// the reserve, given `available_bytes` (`MemAvailable`).
    pub fn short(&self, need_bytes: u64, available_bytes: u64) -> bool {
        available_bytes < need_bytes.saturating_add(self.reserve_bytes)
    }

    /// Before a wake: if memory is short, puts the longest-idle instance to
    /// sleep and waits (briefly) for its memory. Never fails the wake.
    pub async fn make_room(&self, id: &str, need_bytes: u64) {
        let Some(available) = crate::metrics::mem_available() else { return };
        if !self.short(need_bytes, available) {
            return;
        }
        let Some(victim) = self.evict_longest_idle(id) else {
            tracing::info!(instance = id, available, need_bytes, "memory is short and nothing idle can sleep");
            return;
        };
        tracing::info!(instance = id, victim = %victim, available, need_bytes, "memory is short: putting the longest-idle instance to sleep");
        let deadline = Instant::now() + EVICT_WAIT;
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
            match crate::metrics::mem_available() {
                Some(available) if self.short(need_bytes, available) => {}
                _ => return,
            }
        }
    }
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

    #[test]
    fn short_means_less_than_need_plus_reserve() {
        let pressure = Pressure::new(64);
        assert!(pressure.short(100, 163));
        assert!(!pressure.short(100, 164));
        assert!(Pressure::new(u64::MAX).short(1, u64::MAX - 1), "no overflow");
    }
}
