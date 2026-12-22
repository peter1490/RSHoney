//! Per-producer sequence tracking: gaps, late arrivals and duplicates.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

/// What a sequence number tells about an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeqVerdict {
    /// The next one, or the first.
    InOrder,
    /// Ahead of the next expected: `missing` numbers were skipped.
    Gap {
        /// Numbers skipped.
        missing: u64,
    },
    /// A number recorded as missing arrived.
    Filled,
    /// Behind the window: cannot tell.
    TooOld,
    /// Seen before with the same payload.
    Duplicate,
    /// Seen before with a different payload.
    Reused,
}

/// Sequence state of one producer.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProducerSeq {
    /// Highest number seen.
    pub highest: Option<u64>,
    /// Recently seen numbers and a digest of their payload.
    pub seen: BTreeMap<u64, u64>,
    /// Missing numbers (bounded).
    pub missing: BTreeSet<u64>,
}

impl ProducerSeq {
    /// Records `seq` with payload digest `digest`.
    pub fn observe(&mut self, seq: u64, digest: u64, window: usize) -> SeqVerdict {
        if let Some(d) = self.seen.get(&seq) {
            return if *d == digest {
                SeqVerdict::Duplicate
            } else {
                SeqVerdict::Reused
            };
        }
        let verdict = match self.highest {
            None => SeqVerdict::InOrder,
            Some(h) if seq == h.saturating_add(1) => SeqVerdict::InOrder,
            Some(h) if seq > h => {
                let missing = seq - h - 1;
                // Record at most `window` missing numbers (the most recent ones).
                let from = seq.saturating_sub(window as u64).max(h.saturating_add(1));
                for m in from..seq {
                    self.missing.insert(m);
                }
                SeqVerdict::Gap { missing }
            }
            Some(_) => {
                if self.missing.remove(&seq) {
                    SeqVerdict::Filled
                } else if self.seen.keys().next().is_some_and(|lo| seq < *lo) {
                    SeqVerdict::TooOld
                } else {
                    // Below the highest, inside the window, not recorded as missing: a number
                    // skipped before tracking started (restart without state).
                    SeqVerdict::Filled
                }
            }
        };
        self.seen.insert(seq, digest);
        if self.highest.is_none_or(|h| seq > h) {
            self.highest = Some(seq);
        }
        while self.seen.len() > window {
            self.seen.pop_first();
        }
        while self.missing.len() > window {
            self.missing.pop_first();
        }
        verdict
    }
}

/// Sequence state of every producer on a lane, plus a bounded memory of recent event keys
/// (duplicates of events without a sequence number).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SequenceState {
    /// By producer.
    pub producers: HashMap<String, ProducerSeq>,
    /// Least recently used producer first.
    pub producer_order: VecDeque<String>,
    /// Recent keys (digest).
    pub recent: VecDeque<u64>,
    /// Same, for lookups.
    #[serde(skip)]
    pub recent_set: std::collections::HashSet<u64>,
}

impl SequenceState {
    /// Rebuilds lookup tables after deserialisation.
    pub fn reindex(&mut self) {
        self.recent_set = self.recent.iter().copied().collect();
    }

    /// The state of `producer`, created if needed (at most `max_producers` are kept).
    pub fn producer(&mut self, producer: &str, max_producers: usize) -> &mut ProducerSeq {
        if !self.producers.contains_key(producer) {
            while self.producers.len() >= max_producers.max(1) {
                match self.producer_order.pop_front() {
                    Some(old) => {
                        self.producers.remove(&old);
                    }
                    None => break,
                }
            }
            self.producer_order.push_back(producer.to_owned());
        }
        self.producers.entry(producer.to_owned()).or_default()
    }

    /// Whether `key_digest` was seen recently; records it.
    pub fn seen_key(&mut self, key_digest: u64, capacity: usize) -> bool {
        if self.recent_set.contains(&key_digest) {
            return true;
        }
        self.recent.push_back(key_digest);
        self.recent_set.insert(key_digest);
        while self.recent.len() > capacity.max(1) {
            if let Some(old) = self.recent.pop_front() {
                self.recent_set.remove(&old);
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        let mut p = ProducerSeq::default();
        assert_eq!(p.observe(1, 10, 100), SeqVerdict::InOrder);
        assert_eq!(p.observe(2, 20, 100), SeqVerdict::InOrder);
        assert_eq!(p.observe(5, 50, 100), SeqVerdict::Gap { missing: 2 });
        assert_eq!(p.observe(3, 30, 100), SeqVerdict::Filled);
        assert_eq!(p.observe(3, 30, 100), SeqVerdict::Duplicate);
        assert_eq!(p.observe(3, 31, 100), SeqVerdict::Reused);
        assert_eq!(
            p.observe(u64::MAX, 1, 100),
            SeqVerdict::Gap {
                missing: u64::MAX - 6
            }
        );
        assert!(p.missing.len() <= 100);
    }
}
