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

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Memory kept free beyond what the waking instance is expected to use.
pub const DEFAULT_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
/// How long a start waits for the memory of an instance it put to sleep.
pub const EVICT_WAIT: Duration = Duration::from_secs(2);
/// The most instances one start asks to sleep.
pub const MAX_VICTIMS: usize = 4;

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

    /// Before every start: while memory is short, puts the longest-idle
    /// instance to sleep and waits (briefly) for its memory, at most
    /// [`MAX_VICTIMS`] of them. Never fails the start.
    pub async fn make_room(&self, id: &str, need_bytes: u64) {
        self.make_room_with(id, need_bytes, crate::metrics::mem_available).await;
    }

    /// [`Pressure::make_room`] with `available` for `MemAvailable`. Returns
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

    #[test]
    fn short_means_less_than_need_plus_reserve() {
        let pressure = Pressure::new(64);
        assert!(pressure.short(100, 163));
        assert!(!pressure.short(100, 164));
        assert!(Pressure::new(u64::MAX).short(1, u64::MAX - 1), "no overflow");
    }
}
