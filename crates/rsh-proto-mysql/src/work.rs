//! The work one statement may cost. A statement chooses how many conditions it has, how long
//! its patterns are and how many subqueries it asks, and the rows and values these are
//! applied to may be many or long: the product is bounded here, for the statement as a whole.
//! A statement that runs out is not answered (a miss).
//!
//! The meter belongs to the thread that answers: an answer is worked out without yielding.

use std::cell::Cell;

thread_local! {
    static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
}

/// Gives the statement about to be answered `units` of work: roughly one unit for each byte
/// compared or built.
pub(crate) fn start(units: u64) {
    LEFT.set(units);
}

/// Takes `units`; false once the statement has no work left, and it then has none.
pub(crate) fn spend(units: usize) -> bool {
    let units = u64::try_from(units).unwrap_or(u64::MAX);
    let left = LEFT.get();
    LEFT.set(left.saturating_sub(units));
    left > units
}

/// Whether the statement ran out.
pub(crate) fn exhausted() -> bool {
    LEFT.get() == 0
}
