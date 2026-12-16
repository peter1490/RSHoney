//! Local bounds on API use, so that a looping assistant cannot flood the API: a cap on
//! requests in flight and a token bucket on the request rate. Both fail fast; the API's own
//! rate limits and audit stay in force behind them.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Why a request was not let through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Too many requests in flight.
    Busy,
    /// The rate budget is spent; retry after this many seconds.
    Rate(u64),
}

/// Holds a slot until dropped.
#[derive(Debug)]
pub struct Permit {
    _slot: OwnedSemaphorePermit,
}

/// Concurrency cap plus token bucket.
pub struct Gate {
    slots: Arc<Semaphore>,
    bucket: Mutex<Bucket>,
    env: Arc<dyn Env>,
}

struct Bucket {
    /// Capacity in thousandths of a request.
    capacity: u128,
    /// Available, in thousandths of a request.
    tokens: u128,
    /// Refill: requests per minute.
    per_minute: u128,
    /// Monotonic time of the last refill.
    last: Duration,
}

const UNIT: u128 = 1000;

impl Gate {
    /// A gate allowing `concurrent` requests in flight, `per_minute` sustained, `burst` at once.
    pub fn new(env: Arc<dyn Env>, concurrent: usize, per_minute: u32, burst: u32) -> Self {
        let capacity = u128::from(burst.max(1)).saturating_mul(UNIT);
        let last = env.monotonic();
        Self {
            slots: Arc::new(Semaphore::new(concurrent.max(1))),
            bucket: Mutex::new(Bucket {
                capacity,
                tokens: capacity,
                per_minute: u128::from(per_minute.max(1)),
                last,
            }),
            env,
        }
    }

    /// Takes a slot and one request of rate budget, or says why not.
    pub fn try_enter(&self) -> Result<Permit, Refusal> {
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Refusal::Busy)?;
        let now = self.env.monotonic();
        let mut b = self.bucket.lock();
        let elapsed_ms = now.saturating_sub(b.last).as_millis();
        // per_minute requests per 60 000 ms = per_minute thousandths per 60 ms.
        let refill = elapsed_ms.saturating_mul(b.per_minute) / 60;
        if refill > 0 {
            b.tokens = b.tokens.saturating_add(refill).min(b.capacity);
            b.last = now;
        }
        if b.tokens >= UNIT {
            b.tokens = b.tokens.saturating_sub(UNIT);
            Ok(Permit { _slot: slot })
        } else {
            let missing = UNIT.saturating_sub(b.tokens);
            let ms = missing.saturating_mul(60) / b.per_minute.max(1);
            let secs = u64::try_from(ms.div_ceil(1000)).unwrap_or(u64::MAX).max(1);
            Err(Refusal::Rate(secs))
        }
    }

    /// Requests in flight now.
    pub fn in_flight(&self, concurrent: usize) -> usize {
        concurrent.saturating_sub(self.slots.available_permits())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn burst_then_refill() {
        let env = Arc::new(TestEnv::default());
        let gate = Gate::new(env.clone(), 8, 60, 3);
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(gate.try_enter());
        }
        assert!(held.iter().all(Result::is_ok));
        drop(held);
        assert_eq!(gate.try_enter().err(), Some(Refusal::Rate(1)));
        env.advance(Duration::from_millis(1000));
        assert!(gate.try_enter().is_ok());
        assert!(gate.try_enter().is_err());
    }

    #[test]
    fn concurrency_cap() {
        let env = Arc::new(TestEnv::default());
        let gate = Gate::new(env, 2, 6000, 100);
        let a = gate.try_enter();
        let b = gate.try_enter();
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(gate.try_enter().err(), Some(Refusal::Busy));
        drop(a);
        assert!(gate.try_enter().is_ok());
    }
}
