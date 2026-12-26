//! How far a run is, and how fast it may go.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// What was not used before is lost, but for so long.
const SAVED: Duration = Duration::from_millis(50);

/// So many bytes in a second, on average, for all who share it.
pub struct Pace {
    per_second: u64,
    /// When the next byte may go.
    next: Mutex<Instant>,
}

impl Pace {
    pub fn new(per_second: u64) -> Self {
        Self { per_second: per_second.max(1), next: Mutex::new(Instant::now()) }
    }

    /// How long these bytes have to wait.
    pub fn wait(&self, bytes: usize) -> Duration {
        let now = Instant::now();
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let from = now.checked_sub(SAVED).map_or(*next, |least| least.max(*next));
        *next = from + Duration::from_secs_f64(bytes as f64 / self.per_second as f64);
        from.saturating_duration_since(now)
    }
}

/// What a run is doing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Reading,
    StandingStill,
    Sending,
    Deleting,
    Restoring,
    Checking,
}

const PHASES: [Phase; 6] =
    [Phase::Reading, Phase::StandingStill, Phase::Sending, Phase::Deleting, Phase::Restoring, Phase::Checking];

/// How far it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub phase: Phase,
    pub done_bytes: u64,
    /// Of so many. `0`: nobody knows.
    pub bytes: u64,
}

/// Written by the run, read by whoever wants to know.
#[derive(Default)]
pub struct Progress {
    phase: AtomicU8,
    done: AtomicU64,
    of: AtomicU64,
}

impl Progress {
    /// Something begins that goes over so many bytes.
    pub fn begin(&self, phase: Phase, of: u64) {
        self.phase.store(phase as u8, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
        self.of.store(of, Ordering::Relaxed);
    }

    /// The same bytes, but in another phase.
    pub fn phase(&self, phase: Phase) {
        self.phase.store(phase as u8, Ordering::Relaxed);
    }

    pub fn add(&self, bytes: u64) {
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }

    /// It has come so far. It never goes back, though another pass may begin again.
    pub fn reached(&self, bytes: u64) {
        self.done.fetch_max(bytes, Ordering::Relaxed);
    }

    pub fn point(&self) -> Point {
        let phase = PHASES.get(usize::from(self.phase.load(Ordering::Relaxed))).copied().unwrap_or_default();
        Point { phase, done_bytes: self.done.load(Ordering::Relaxed), bytes: self.of.load(Ordering::Relaxed) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pace_is_kept_on_average() {
        let pace = Pace::new(1000);
        let waits: Vec<f64> = (0..5).map(|_| pace.wait(500).as_secs_f64()).collect();
        // Half a second each, less what had been saved.
        for (n, wait) in waits.iter().enumerate() {
            let expected = (n as f64 * 0.5 - 0.05).max(0.0);
            assert!((wait - expected).abs() < 0.05, "{waits:?}");
        }
    }

    #[test]
    fn every_phase_is_told_by_its_name() {
        let progress = Progress::default();
        for phase in PHASES {
            progress.begin(phase, 10);
            progress.add(3);
            progress.reached(2);
            assert_eq!(progress.point(), Point { phase, done_bytes: 3, bytes: 10 });
        }
        let text = serde_json::to_string(&Point { phase: Phase::StandingStill, done_bytes: 1, bytes: 2 });
        assert_eq!(text.unwrap_or_default(), r#"{"phase":"standing_still","done_bytes":1,"bytes":2}"#);
    }
}
