//! The lane clock rsh-cluster runs on: event time, never backwards, advanced on ticks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::Env;

/// No event seen yet: the base clock answers.
pub(super) const UNSET: u64 = 0;

/// An [`Env`] whose time is the lane clock (milliseconds since the epoch). rsh-cluster draws
/// no randomness; `fill_random` delegates to the base environment.
pub(super) struct LaneClock {
    base: Arc<dyn Env>,
    ms: AtomicU64,
}

impl LaneClock {
    pub(super) fn new(base: Arc<dyn Env>) -> Self {
        Self {
            base,
            ms: AtomicU64::new(UNSET),
        }
    }

    /// The lane clock ([`UNSET`] before the first event).
    pub(super) fn ms(&self) -> u64 {
        self.ms.load(Ordering::Relaxed)
    }

    /// The lane clock, or the base clock before the first event.
    pub(super) fn now_ms(&self) -> u64 {
        match self.ms() {
            UNSET => self.base_ms(),
            ms => ms,
        }
    }

    /// Moves the clock forward to `ms` (never backwards).
    pub(super) fn advance_to(&self, ms: u64) {
        self.ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// Sets the clock (restore).
    pub(super) fn set(&self, ms: u64) {
        self.ms.store(ms, Ordering::Relaxed);
    }

    /// The base environment's time, milliseconds.
    pub(super) fn base_ms(&self) -> u64 {
        to_ms(self.base.now())
    }
}

impl Env for LaneClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.now_ms())
    }

    fn monotonic(&self) -> Duration {
        self.base.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        self.base.fill_random(buf);
    }
}

/// Milliseconds since the epoch (0 before it, saturating).
pub(super) fn to_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_never_goes_back() {
        let c = LaneClock::new(Arc::new(rsh_base::TestEnv::new(1_000, 1)));
        assert_eq!(c.now_ms(), 1_000_000);
        c.advance_to(5_000_000);
        c.advance_to(4_000_000);
        assert_eq!(to_ms(c.now()), 5_000_000);
    }
}
