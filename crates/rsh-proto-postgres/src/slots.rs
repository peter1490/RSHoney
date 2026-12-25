//! Connection slots: `max_connections` and the slots kept for superusers.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Connections holding a slot, shared by the clones of one persona (so: by every connection
/// served with it).
#[derive(Clone, Debug, Default)]
pub(crate) struct SlotCounter(Arc<AtomicU32>);

/// Two personas with the same description are equal whatever they serve now.
impl PartialEq for SlotCounter {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for SlotCounter {}

impl SlotCounter {
    /// Takes a slot when fewer than `max` are held.
    pub(crate) fn take(&self, max: u32) -> Option<Slot> {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n.saturating_add(1))
            })
            .ok()
            .map(|_| Slot(self.0.clone()))
    }

    /// Slots held now.
    pub(crate) fn held(&self) -> u32 {
        self.0.load(Ordering::SeqCst)
    }
}

/// One held slot, given back on drop.
#[derive(Debug)]
pub(crate) struct Slot(Arc<AtomicU32>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_bounded_and_given_back() {
        let c = SlotCounter::default();
        let first = c.take(2);
        let second = c.clone().take(2);
        assert!(first.is_some() && second.is_some());
        assert!(c.take(2).is_none());
        assert_eq!(c.held(), 2);
        drop(first);
        assert_eq!(c.held(), 1);
        assert!(c.take(2).is_some());
        assert!(c.take(0).is_none());
    }
}
