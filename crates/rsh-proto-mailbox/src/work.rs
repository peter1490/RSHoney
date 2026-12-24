//! What one command costs a session, and the turns a long one gives to other tasks.
//!
//! A unit is about the work of one octet looked at or copied; a message, an item, a key or a
//! name and a flag count as several. Every loop over any of these counts what it does here.
//! The task gives the others a turn after every [`TURN`] units, across commands too, so
//! pipelined commands are no way around it. A command which has spent its budget
//! (`limits.command_work_max`) is refused.

use bytes::Bytes;

/// Units of work between two turns given to other tasks.
pub(crate) const TURN: u64 = 64 * 1024;
/// A command, whatever it does.
pub(crate) const COMMAND: u64 = 1024;
/// A message looked at.
pub(crate) const MESSAGE: u64 = 128;
/// A data item, a search key or a name taken up for one message or mailbox.
pub(crate) const ITEM: u64 = 32;
/// A flag compared or written.
pub(crate) const FLAG: u64 = 16;

/// The count of one session.
#[derive(Debug)]
pub(crate) struct Work {
    /// What the current command may still spend.
    left: u64,
    /// Done since the last turn.
    since_turn: u64,
}

impl Default for Work {
    fn default() -> Self {
        Self {
            left: u64::MAX,
            since_turn: 0,
        }
    }
}

impl Work {
    /// A new command has the whole budget again. What was done since the last turn still
    /// counts towards the next one.
    pub(crate) fn begin(&mut self, budget: u64) {
        self.left = budget;
    }

    /// Counts `units` towards the next turn only: the work every command does to keep its
    /// view of a mailbox, and what a command whose size the store bounds does, are paid in
    /// turns and never refused.
    pub(crate) async fn turn(&mut self, units: u64) {
        self.since_turn = self.since_turn.saturating_add(units);
        if self.since_turn >= TURN {
            self.since_turn = 0;
            tokio::task::yield_now().await;
        }
    }

    /// Counts `units` and gives a turn when enough have gathered. `false` once the command
    /// has spent its budget.
    pub(crate) async fn charge(&mut self, units: u64) -> bool {
        self.turn(units).await;
        match self.left.checked_sub(units) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                self.left = 0;
                false
            }
        }
    }

    /// What the current command may still spend.
    pub(crate) fn left(&self) -> u64 {
        self.left
    }

    /// Whether a charge was refused (or used up the last of the budget).
    #[cfg(test)]
    pub(crate) fn spent(&self) -> bool {
        self.left == 0
    }
}

/// What was worked out from the octets of messages, kept for their copies, which share
/// them. The octets are held, so that no other message can come to stand at the same place.
pub(crate) struct ByOctets<K, T> {
    kept: Vec<(Bytes, K, T)>,
    max: usize,
}

impl<K: PartialEq, T: Clone> ByOctets<K, T> {
    /// Keeps the `max` results found last.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            kept: Vec::new(),
            max,
        }
    }

    pub(crate) fn get(&self, raw: &Bytes, key: &K) -> Option<T> {
        self.kept
            .iter()
            .find(|(o, k, _)| o.as_ptr() == raw.as_ptr() && o.len() == raw.len() && k == key)
            .map(|(_, _, t)| t.clone())
    }

    pub(crate) fn put(&mut self, raw: &Bytes, key: K, found: T) {
        if self.kept.len() >= self.max && !self.kept.is_empty() {
            self.kept.remove(0);
        }
        self.kept.push((raw.clone(), key, found));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_budget_is_spent_once_and_renewed_by_the_next_command() {
        let mut w = Work::default();
        w.begin(100);
        assert!(w.charge(60).await);
        assert!(!w.charge(60).await);
        assert!(w.spent());
        assert!(!w.charge(1).await);
        w.begin(100);
        w.turn(1000).await;
        assert!(w.charge(100).await);
        assert_eq!(w.left(), 0);
    }
}
