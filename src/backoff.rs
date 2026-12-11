//! Exponential backoff with full jitter (contract: 1 s → 60 s for the
//! control plane; also used for crash-restarts and image pulls).

use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl Backoff {
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self { base, max, attempt: 0 }
    }

    /// The control-plane policy from the contract.
    pub const fn control_plane() -> Self {
        Self::new(Duration::from_secs(1), Duration::from_secs(60))
    }

    /// Next delay: a uniformly random value in `[ceiling/2, ceiling]` where
    /// the ceiling doubles every attempt up to `max` ("equal jitter": never
    /// zero, so a flapping peer cannot turn the loop into a busy loop).
    pub fn next_delay(&mut self) -> Duration {
        let ceiling = self.ceiling();
        self.attempt = self.attempt.saturating_add(1);
        let half = ceiling / 2;
        let spread = ceiling.saturating_sub(half).as_millis() as u64;
        half + Duration::from_millis(random_below(spread.saturating_add(1)))
    }

    /// Upper bound of the next delay (no jitter).
    pub fn ceiling(&self) -> Duration {
        let factor = 1u32.checked_shl(self.attempt.min(20)).unwrap_or(u32::MAX);
        self.base.saturating_mul(factor).min(self.max)
    }

    pub fn attempts(&self) -> u32 {
        self.attempt
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// Uniform-ish random number in `[0, bound)` from the OS CSPRNG (modulo bias
/// is irrelevant for jitter). Falls back to 0 if the CSPRNG is unavailable.
pub fn random_below(bound: u64) -> u64 {
    if bound == 0 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        return 0;
    }
    u64::from_le_bytes(buf) % bound
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_to_the_cap_with_jitter_in_range() {
        let mut b = Backoff::control_plane();
        let mut last_ceiling = Duration::ZERO;
        for _ in 0..12 {
            let ceiling = b.ceiling();
            assert!(ceiling >= last_ceiling);
            let d = b.next_delay();
            assert!(d >= ceiling / 2 && d <= ceiling, "{d:?} not in [{:?}, {ceiling:?}]", ceiling / 2);
            last_ceiling = ceiling;
        }
        assert_eq!(b.ceiling(), Duration::from_secs(60));
        b.reset();
        assert_eq!(b.ceiling(), Duration::from_secs(1));
    }

    #[test]
    fn never_overflows() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(3600));
        for _ in 0..200 {
            let _ = b.next_delay();
        }
        assert_eq!(b.ceiling(), Duration::from_secs(3600));
    }
}
