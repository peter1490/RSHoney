//! The engine's environment: the lane clock (event time) and the item's deterministic
//! randomness.
//!
//! rsh-alert reads time and randomness only from the `Env` it was built with. The stage hands
//! it a [`LaneEnv`] whose clock is the lane clock (the latest activity time seen, advanced on
//! ticks) and whose randomness is the current item's [`ItemEnv`], so that the same input in
//! the same order produces the same alert identifiers after a restart or a replay.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rsh_base::Env;

use crate::idempotency::{ItemEnv, sha256};

/// Lane clock value meaning "no event seen yet".
pub(super) const UNSET: i64 = i64::MIN;

/// See the module documentation.
pub(super) struct LaneEnv {
    base: Arc<dyn Env>,
    clock_ms: AtomicI64,
    rng: Mutex<Option<ItemEnv>>,
}

impl LaneEnv {
    pub(super) fn new(base: Arc<dyn Env>) -> Self {
        Self {
            base,
            clock_ms: AtomicI64::new(UNSET),
            rng: Mutex::new(None),
        }
    }

    /// The lane clock, milliseconds since the epoch ([`UNSET`] before the first event).
    pub(super) fn clock_ms(&self) -> i64 {
        self.clock_ms.load(Ordering::Relaxed)
    }

    /// Moves the lane clock forward to `ms` (never backwards).
    pub(super) fn advance_to(&self, ms: i64) {
        self.clock_ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// Sets the clock (restore).
    pub(super) fn set(&self, ms: i64) {
        self.clock_ms.store(ms, Ordering::Relaxed);
    }

    /// The clock of the pipeline environment, milliseconds.
    pub(super) fn base_ms(&self) -> i64 {
        to_ms(self.base.now())
    }

    /// Uses `env` for randomness until [`LaneEnv::end_item`].
    pub(super) fn begin_item(&self, env: ItemEnv) {
        *self.rng.lock() = Some(env);
    }

    /// Randomness for a tick: seeded by the stage, the lane clock and a tick counter, so a
    /// replay that ticks at the same lane times draws the same values.
    pub(super) fn begin_tick(&self, stage: &str, n: u64) {
        let seed = sha256(format!("{stage}\0tick\0{}\0{n}", self.clock_ms()).as_bytes());
        let env = ItemEnv::new(self.base.clone(), &seed, "tick", stage);
        *self.rng.lock() = Some(env);
    }

    pub(super) fn end_item(&self) {
        *self.rng.lock() = None;
    }
}

impl Env for LaneEnv {
    fn now(&self) -> SystemTime {
        match self.clock_ms() {
            UNSET => self.base.now(),
            ms => from_ms(ms),
        }
    }

    fn monotonic(&self) -> Duration {
        self.base.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        match self.rng.lock().as_ref() {
            Some(env) => env.fill_random(buf),
            None => self.base.fill_random(buf),
        }
    }
}

/// Milliseconds since the epoch of `t` (negative before it, saturating).
pub(super) fn to_ms(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_millis()).map_or(i64::MIN, |v| -v),
    }
}

/// The instant `ms` milliseconds after the epoch (the epoch for negative values).
pub(super) fn from_ms(ms: i64) -> SystemTime {
    if ms <= 0 {
        return UNIX_EPOCH;
    }
    UNIX_EPOCH
        .checked_add(Duration::from_millis(ms.unsigned_abs()))
        .unwrap_or(UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn clock_only_moves_forward_and_randomness_follows_the_item() {
        let base: Arc<dyn Env> = Arc::new(TestEnv::new(1_000, 1));
        let env = LaneEnv::new(base.clone());
        assert_eq!(to_ms(env.now()), 1_000_000);
        env.advance_to(5_000_000);
        env.advance_to(4_000_000);
        assert_eq!(env.clock_ms(), 5_000_000);
        let draw = |env: &LaneEnv| {
            let mut b = [0u8; 16];
            env.fill_random(&mut b);
            b
        };
        env.begin_item(ItemEnv::new(base.clone(), &[1; 32], "k", "alert"));
        let a = draw(&env);
        env.begin_item(ItemEnv::new(base.clone(), &[1; 32], "k", "alert"));
        assert_eq!(a, draw(&env));
        env.end_item();
        assert_eq!(from_ms(-5), UNIX_EPOCH);
    }
}
