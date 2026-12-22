//! The bytes of upload content one connection may hold in memory at once, shared by every
//! SFTP session, SCP transfer and shell session of it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
struct Inner {
    limit: usize,
    used: AtomicUsize,
}

/// A connection's budget for upload content held in memory
/// (`limits.max_buffered_uploads`). The engine charges what its own SFTP and SCP services
/// hold; a backend that keeps what a client pipes into a shell takes its share from
/// [`crate::SessionIo::uploads`].
#[derive(Clone, Debug)]
pub struct UploadBudget(Arc<Inner>);

impl UploadBudget {
    /// A budget of `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Inner {
            limit,
            used: AtomicUsize::new(0),
        }))
    }

    /// A share of the budget, empty until it grows.
    pub fn reservation(&self) -> UploadReservation {
        UploadReservation {
            budget: self.clone(),
            held: 0,
        }
    }

    /// Bytes held now by all reservations.
    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Relaxed)
    }

    /// The whole budget.
    pub fn limit(&self) -> usize {
        self.0.limit
    }
}

/// The share of an [`UploadBudget`] one upload holds. Dropping it gives the bytes back.
#[derive(Debug)]
pub struct UploadReservation {
    budget: UploadBudget,
    held: usize,
}

impl UploadReservation {
    /// Raises the share to `total` bytes, as far as the budget allows. Returns the share
    /// held now: hold no more than that.
    pub fn grow_to(&mut self, total: usize) -> usize {
        let wanted = total.saturating_sub(self.held);
        if wanted > 0 {
            let limit = self.budget.0.limit;
            let mut granted = 0;
            // Never fails: the closure always returns a value.
            let _ = self
                .budget
                .0
                .used
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    granted = wanted.min(limit.saturating_sub(used));
                    Some(used.saturating_add(granted))
                });
            self.held = self.held.saturating_add(granted);
        }
        self.held
    }

    /// Gives back what is held beyond `total` bytes.
    pub fn shrink_to(&mut self, total: usize) {
        let freed = self.held.saturating_sub(total);
        if freed > 0 {
            self.budget.0.used.fetch_sub(freed, Ordering::Relaxed);
            self.held = total;
        }
    }

    /// Bytes held.
    pub fn held(&self) -> usize {
        self.held
    }
}

impl Drop for UploadReservation {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

/// What a connection may still have filled, copied or read into its captures without the
/// client having sent it (`limits.max_generated_bytes`). It is spent once: nothing comes
/// back when a capture goes, so that the same request cannot be repeated for ever.
#[derive(Clone, Debug)]
pub(crate) struct Allowance(Arc<AtomicUsize>);

impl Allowance {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(AtomicUsize::new(bytes)))
    }

    /// Takes `bytes`, all of them or none.
    pub(crate) fn take(&self, bytes: usize) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(bytes)
            })
            .is_ok()
    }

    /// Gives back what was taken and turned out not to be needed.
    pub(crate) fn give_back(&self, bytes: usize) {
        // Never fails: the closure always returns a value.
        let _ = self
            .0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                Some(left.saturating_add(bytes))
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn shares_never_pass_the_limit_and_come_back() {
        let budget = UploadBudget::new(100);
        let mut a = budget.reservation();
        let mut b = budget.reservation();
        assert_eq!(a.grow_to(60), 60);
        assert_eq!(b.grow_to(60), 40);
        assert_eq!(budget.used(), 100);
        assert_eq!(a.grow_to(70), 60);
        a.shrink_to(10);
        assert_eq!(b.grow_to(60), 60);
        assert_eq!(budget.used(), 70);
        drop(a);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    proptest! {
        #[test]
        fn any_sequence_of_calls_stays_within_the_limit(
            ops in proptest::collection::vec((0..4usize, 0..2usize, any::<usize>()), 0..64),
            limit in 0..1000usize,
        ) {
            let budget = UploadBudget::new(limit);
            let mut shares = [budget.reservation(), budget.reservation(), budget.reservation(),
                budget.reservation()];
            for (who, op, n) in ops {
                let share = &mut shares[who];
                if op == 0 { share.grow_to(n); } else { share.shrink_to(n); }
                let total: usize = shares.iter().map(UploadReservation::held).sum();
                prop_assert_eq!(total, budget.used());
                prop_assert!(total <= limit);
            }
        }
    }
}
