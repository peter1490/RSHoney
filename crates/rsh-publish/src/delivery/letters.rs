//! The live set behind both dead-letter stores: letters in arrival order, holding each item at
//! most once per destination.
//!
//! A dead letter is stored before the delivery log says so, so that a crash between the two
//! cannot lose it. The other side of that order is that whoever reads the log may send the same
//! items again, and they may be given up again: storing them must replace, not add.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::DeadLetter;

/// What inserting a letter did to older ones.
#[derive(Debug)]
pub(super) enum Superseded {
    /// Every item of this letter is in the newer one.
    Removed(u64),
    /// Some items of this letter are in the newer one; this is what is left of it.
    Trimmed(u64, DeadLetter),
}

#[derive(Debug, Default)]
pub(super) struct Letters {
    by_seq: BTreeMap<u64, DeadLetter>,
    /// `(destination, item id)` to the letter holding it.
    by_item: HashMap<(String, String), u64>,
}

impl Letters {
    pub(super) fn len(&self) -> usize {
        self.by_seq.len()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &DeadLetter)> {
        self.by_seq.iter().map(|(s, d)| (*s, d))
    }

    pub(super) fn snapshot(&self) -> Vec<DeadLetter> {
        self.by_seq.values().cloned().collect()
    }

    pub(super) fn remove(&mut self, seq: u64) -> Option<DeadLetter> {
        let letter = self.by_seq.remove(&seq)?;
        for item in &letter.batch.items {
            let key = (letter.destination.clone(), item.id.clone());
            if self.by_item.get(&key) == Some(&seq) {
                self.by_item.remove(&key);
            }
        }
        Some(letter)
    }

    /// Removes the oldest letter and returns its sequence number.
    pub(super) fn evict_oldest(&mut self) -> Option<u64> {
        let seq = *self.by_seq.keys().next()?;
        self.remove(seq);
        Some(seq)
    }

    /// Stores `letter` as `seq`. Its items are taken away from older letters of the same
    /// destination; items a newer letter already holds are left there. Inserting a `seq` that
    /// exists replaces that letter.
    pub(super) fn insert(&mut self, seq: u64, mut letter: DeadLetter) -> Vec<Superseded> {
        self.remove(seq);
        let had_items = !letter.batch.items.is_empty();
        let mut older: BTreeMap<u64, HashSet<String>> = BTreeMap::new();
        letter.batch.items.retain(|item| {
            match self
                .by_item
                .get(&(letter.destination.clone(), item.id.clone()))
            {
                Some(&held) if held > seq => false,
                Some(&held) => {
                    older.entry(held).or_default().insert(item.id.clone());
                    true
                }
                None => true,
            }
        });
        let mut changes = Vec::new();
        for (held, ids) in older {
            let Some(mut old) = self.remove(held) else {
                continue;
            };
            old.batch.items.retain(|i| !ids.contains(&i.id));
            if old.batch.items.is_empty() {
                changes.push(Superseded::Removed(held));
            } else {
                self.index(held, &old);
                self.by_seq.insert(held, old.clone());
                changes.push(Superseded::Trimmed(held, old));
            }
        }
        if had_items && letter.batch.items.is_empty() {
            return changes;
        }
        self.index(seq, &letter);
        self.by_seq.insert(seq, letter);
        changes
    }

    fn index(&mut self, seq: u64, letter: &DeadLetter) {
        for item in &letter.batch.items {
            self.by_item
                .insert((letter.destination.clone(), item.id.clone()), seq);
        }
    }

    /// Removes and returns the letters of `destination` (all when `None`), oldest first, with
    /// their sequence numbers.
    pub(super) fn take(&mut self, destination: Option<&str>) -> Vec<(u64, DeadLetter)> {
        let seqs: Vec<u64> = self
            .by_seq
            .iter()
            .filter(|(_, d)| destination.is_none_or(|n| d.destination == n))
            .map(|(s, _)| *s)
            .collect();
        seqs.into_iter()
            .filter_map(|s| self.remove(s).map(|d| (s, d)))
            .collect()
    }
}
