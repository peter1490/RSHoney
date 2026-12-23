//! A bound on the memory that connections which have not logged in can make the process hold.
//!
//! A real server accepts large packets before authentication, and so does this engine (the
//! persona's `limits.max_payload`). Without a bound of its own, a handful of connections that
//! declare large packets take hundreds of megabytes. Each connection may hold
//! [`PRE_AUTH_ALLOWANCE`] bytes of packet data free of charge, which every ordinary login
//! fits into; what it holds beyond that is taken from a [`PreAuthBudget`] shared between
//! connections, and a packet that does not fit is refused as an oversized one is. Small logins
//! therefore still work while the budget is used up.
//!
//! Sizing: connections not logged in hold at most about
//! `2 × (budget + connections × PRE_AUTH_ALLOWANCE)` bytes of packet data (twice, because a
//! packet is held in the read buffer and in the assembled payload while it is put together).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

/// Packet bytes each connection may hold before login without using the shared budget.
pub const PRE_AUTH_ALLOWANCE: usize = 64 * 1024;

/// The budget used where no other is given: one for the whole process.
pub const DEFAULT_PRE_AUTH_BUDGET: usize = 256 << 20;

static PROCESS: LazyLock<Arc<PreAuthBudget>> =
    LazyLock::new(|| PreAuthBudget::new(DEFAULT_PRE_AUTH_BUDGET));

/// Bytes that connections not yet logged in may hold between them, beyond each one's
/// allowance.
#[derive(Debug)]
pub struct PreAuthBudget {
    limit: usize,
    used: AtomicUsize,
}

impl PreAuthBudget {
    /// A budget of `limit` bytes, to be shared by the connections of a listener or of several.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
        })
    }

    /// The process-wide budget of [`DEFAULT_PRE_AUTH_BUDGET`] bytes.
    pub fn process() -> Arc<Self> {
        Arc::clone(&PROCESS)
    }

    /// Bytes the budget allows.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes taken now.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// One connection's part of a budget; given back when dropped.
pub(crate) struct Charge {
    budget: Arc<PreAuthBudget>,
    held: usize,
}

impl Charge {
    pub(crate) fn new(budget: Arc<PreAuthBudget>) -> Self {
        Self { budget, held: 0 }
    }

    pub(crate) fn limit(&self) -> usize {
        self.budget.limit
    }

    /// Makes room for `bytes` of packet data in all. False, and nothing changes, when the
    /// budget has no room for the growth.
    pub(crate) fn hold(&mut self, bytes: usize) -> bool {
        let want = bytes.saturating_sub(PRE_AUTH_ALLOWANCE);
        if want <= self.held {
            self.give_back(self.held - want);
            return true;
        }
        let more = want - self.held;
        let limit = self.budget.limit;
        let taken = self
            .budget
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(more).filter(|&n| n <= limit)
            });
        if taken.is_ok() {
            self.held = want;
        }
        taken.is_ok()
    }

    /// Returns everything: the connection logged in or ends.
    pub(crate) fn release(&mut self) {
        self.give_back(self.held);
    }

    fn give_back(&mut self, n: usize) {
        self.budget.used.fetch_sub(n, Ordering::Relaxed);
        self.held -= n;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// Whatever connections ask for, the budget is never over its limit and everything
        /// comes back.
        #[test]
        fn charges_stay_within_the_budget_and_come_back(
            steps in proptest::collection::vec((0usize..4, 0usize..3 << 20, any::<bool>()), 0..60),
        ) {
            let budget = PreAuthBudget::new(4 << 20);
            let mut charges: Vec<Charge> = (0..4).map(|_| Charge::new(budget.clone())).collect();
            for (who, bytes, release) in steps {
                if release {
                    charges[who].release();
                } else {
                    let before = budget.used();
                    if !charges[who].hold(bytes) {
                        prop_assert_eq!(budget.used(), before);
                        prop_assert!(bytes > PRE_AUTH_ALLOWANCE);
                    }
                }
                prop_assert!(budget.used() <= budget.limit());
                prop_assert_eq!(
                    budget.used(),
                    charges.iter().map(|c| c.held).sum::<usize>()
                );
            }
            drop(charges);
            prop_assert_eq!(budget.used(), 0);
        }
    }
}
