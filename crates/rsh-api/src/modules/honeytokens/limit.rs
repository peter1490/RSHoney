//! The budget of honeytoken reports of each caller: a token bucket that takes a batch whole or
//! not at all, so that a sender who waits as long as `Retry-After` says is accepted.

use std::collections::HashMap;
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::Env;

/// Slack for the rounding of fractions of a report.
const SLACK: f64 = 1e-6;

/// Why a batch is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntakeRefused {
    /// It holds more reports than a caller may ever send at once.
    TooLarge {
        /// Most reports at once.
        most: u32,
    },
    /// The budget has not that many reports left; it will in this many seconds.
    Wait(u64),
}

/// One bucket per caller, at most `max_keys` of them.
pub(crate) struct IntakeLimiter {
    rate_per_sec: f64,
    burst: u32,
    max_keys: usize,
    buckets: Mutex<HashMap<String, (f64, Duration)>>,
}

impl IntakeLimiter {
    /// `rate_per_sec` reports sustained, `burst` at once.
    pub(crate) fn new(rate_per_sec: f64, burst: u32, max_keys: usize) -> Self {
        Self {
            rate_per_sec: if rate_per_sec.is_finite() && rate_per_sec > 0.0 {
                rate_per_sec
            } else {
                1.0
            },
            burst: burst.max(1),
            max_keys: max_keys.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn refill(&self, left: f64, last: Duration, now: Duration) -> f64 {
        let dt = now.saturating_sub(last).as_secs_f64();
        (left + dt * self.rate_per_sec).min(f64::from(self.burst))
    }

    /// Takes `n` reports of the budget of `key`, all of them or none.
    pub(crate) fn take(&self, key: &str, n: usize, env: &dyn Env) -> Result<(), IntakeRefused> {
        let too_large = IntakeRefused::TooLarge { most: self.burst };
        let n = u32::try_from(n).map_err(|_| too_large)?;
        if n > self.burst {
            return Err(too_large);
        }
        let n = f64::from(n);
        let now = env.monotonic();
        let mut buckets = self.buckets.lock();
        if !buckets.contains_key(key) && buckets.len() >= self.max_keys {
            // Forget callers whose bucket has refilled: they are idle.
            let full = f64::from(self.burst);
            buckets.retain(|_, (left, last)| self.refill(*left, *last, now) < full);
            if buckets.len() >= self.max_keys {
                return Err(IntakeRefused::Wait(1));
            }
        }
        let (left, last) = buckets
            .entry(key.to_owned())
            .or_insert((f64::from(self.burst), now));
        let have = self.refill(*left, *last, now);
        *last = now;
        if have + SLACK >= n {
            *left = (have - n).max(0.0);
            return Ok(());
        }
        *left = have;
        let wait = ((n - have) / self.rate_per_sec).ceil();
        Err(IntakeRefused::Wait(if wait.is_finite() && wait >= 1.0 {
            wait as u64
        } else {
            1
        }))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rsh_base::TestEnv;

    use super::*;

    /// A sender of full batches who waits as long as it is told is always accepted, whatever
    /// the sizes, and never takes more than the rate allows.
    #[test]
    fn a_sender_who_waits_as_told_is_accepted() {
        for (rate, burst, batch) in [(20.0, 500, 100), (0.7, 100, 100), (3.0, 101, 100)] {
            let env = TestEnv::new(1_767_225_600, 1);
            let limiter = IntakeLimiter::new(rate, burst, 4);
            let (mut sent, mut waited) = (0u32, 0u64);
            for _ in 0..50 {
                match limiter.take("siem", batch, &env) {
                    Ok(()) => {}
                    Err(IntakeRefused::Wait(seconds)) => {
                        env.advance(Duration::from_secs(seconds));
                        waited += seconds;
                        assert_eq!(limiter.take("siem", batch, &env), Ok(()), "{rate} {burst}");
                    }
                    Err(e) => panic!("{e:?}"),
                }
                sent += u32::try_from(batch).unwrap();
            }
            assert!(f64::from(sent) <= f64::from(burst) + waited as f64 * rate + 1.0);
        }
    }

    #[test]
    fn a_batch_is_taken_whole_or_not_at_all() {
        let env = TestEnv::new(1_767_225_600, 1);
        let limiter = IntakeLimiter::new(1.0, 10, 2);
        assert_eq!(limiter.take("a", 8, &env), Ok(()));
        assert_eq!(limiter.take("a", 5, &env), Err(IntakeRefused::Wait(3)));
        // The refused batch took nothing.
        assert_eq!(limiter.take("a", 2, &env), Ok(()));
        assert_eq!(
            limiter.take("a", 11, &env),
            Err(IntakeRefused::TooLarge { most: 10 })
        );
        assert_eq!(limiter.take("b", 1, &env), Ok(()));
        assert_eq!(limiter.take("c", 1, &env), Err(IntakeRefused::Wait(1)));
        env.advance(Duration::from_secs(20));
        assert_eq!(limiter.take("c", 1, &env), Ok(()));
    }

    proptest! {
        #[test]
        fn any_batch_is_answered(n in any::<usize>(), rate in any::<f64>(), burst in any::<u32>()) {
            let env = TestEnv::new(1_767_225_600, 1);
            let limiter = IntakeLimiter::new(rate, burst, 1);
            let _ = limiter.take("a", n, &env);
            let _ = limiter.take("a", n, &env);
        }
    }
}
