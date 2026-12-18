//! Inverted index from values to the sources that carry them, with exact populations while
//! a value fits and a Count-Min sketch beyond.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::evidence::EvidenceKind;
use crate::ids::{SourceId, Timestamp, ValueDigest, map_vec};
use crate::sketch::CountMinSketch;

/// A value in the index: its kind and digest. Also the key of a link contribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IndexKey {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// Digest of the canonical value.
    pub digest: ValueDigest,
}

impl IndexKey {
    /// Builds a key.
    pub const fn new(kind: EvidenceKind, digest: ValueDigest) -> Self {
        Self { kind, digest }
    }

    /// Digest used in the frequency sketch: the kind is folded in, so issued and used
    /// honeytokens (which share a value digest) are counted separately.
    fn sketch_digest(&self) -> ValueDigest {
        let mut d = self.digest;
        let code = self.kind as u8;
        d.0[0] ^= code;
        d.0[8] ^= code.rotate_left(3);
        d
    }
}

/// One value's population and posting list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ValueEntry {
    /// Number of distinct sources that carried the value (exact unless the value was
    /// forgotten once, in which case it restarted from the sketch estimate).
    pub df: u32,
    /// Sources currently holding the value, sorted. Emptied once saturated.
    pub postings: Vec<SourceId>,
    /// The value reached its posting cap: it no longer carries weight, so nobody is listed.
    pub saturated: bool,
    /// When the value entered the index.
    pub first_seen: Timestamp,
}

/// Result of adding a (source, value) pair.
#[derive(Debug, Default)]
pub(crate) struct AddOutcome {
    /// Population after the add.
    pub df: u32,
    /// Sources listed when the value saturated (their links need re-evaluation).
    pub newly_saturated: Vec<SourceId>,
    /// False when the index was full and the value could not be listed.
    pub indexed: bool,
    /// A value forgotten to make room.
    pub evicted: Option<IndexKey>,
}

/// The inverted index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Index {
    #[serde(with = "map_vec")]
    pub entries: BTreeMap<IndexKey, ValueEntry>,
    /// Values carried by exactly one source, oldest first: the first to be forgotten.
    pub singletons: BTreeSet<(Timestamp, IndexKey)>,
    pub sketch: CountMinSketch,
    /// Values forgotten so far. While zero, populations are exact.
    pub evictions: u64,
    /// Values that could not be listed because the index was full.
    pub refused: u64,
}

impl Index {
    pub fn new(width: u32, depth: u8) -> Self {
        Self {
            entries: BTreeMap::new(),
            singletons: BTreeSet::new(),
            sketch: CountMinSketch::new(width, depth),
            evictions: 0,
            refused: 0,
        }
    }

    /// Whether every posting list is strictly sorted and no longer than its population.
    pub fn is_consistent(&self) -> bool {
        self.sketch.is_well_formed()
            && self.entries.values().all(|e| {
                e.postings.windows(2).all(|w| w.first() < w.last())
                    && u32::try_from(e.postings.len()).is_ok_and(|n| n <= e.df)
            })
    }

    /// Population of a value.
    pub fn df(&self, key: &IndexKey) -> u32 {
        match self.entries.get(key) {
            Some(e) => e.df,
            None if self.evictions == 0 => 0,
            None => self.sketch.estimate(&key.sketch_digest()),
        }
    }

    /// Sources currently listed for a value.
    pub fn postings(&self, key: &IndexKey) -> &[SourceId] {
        self.entries
            .get(key)
            .map(|e| e.postings.as_slice())
            .unwrap_or(&[])
    }

    /// Records that `source` carries `key`. The caller guarantees it is called once per
    /// (source, value) while the source holds the value.
    pub fn add(
        &mut self,
        key: IndexKey,
        source: &SourceId,
        at: Timestamp,
        posting_cap: u32,
        max_entries: u32,
    ) -> AddOutcome {
        let sd = key.sketch_digest();
        self.sketch.increment(&sd);
        let cap = usize::try_from(posting_cap.max(1)).unwrap_or(usize::MAX);
        let mut out = AddOutcome {
            indexed: true,
            ..AddOutcome::default()
        };
        if let Some(e) = self.entries.get_mut(&key) {
            e.df = e.df.saturating_add(1);
            if e.df == 2 {
                self.singletons.remove(&(e.first_seen, key));
            }
            if !e.saturated {
                if let Err(pos) = e.postings.binary_search(source) {
                    e.postings.insert(pos, source.clone());
                }
                if e.postings.len() >= cap {
                    e.saturated = true;
                    out.newly_saturated = std::mem::take(&mut e.postings);
                }
            }
            out.df = e.df;
            return out;
        }
        let max = usize::try_from(max_entries).unwrap_or(usize::MAX);
        if self.entries.len() >= max {
            match self.singletons.pop_first() {
                Some((_, old)) => {
                    self.entries.remove(&old);
                    self.evictions = self.evictions.saturating_add(1);
                    out.evicted = Some(old);
                }
                None => {
                    self.refused = self.refused.saturating_add(1);
                    out.indexed = false;
                    out.df = self.sketch.estimate(&sd);
                    return out;
                }
            }
        }
        // Exact while nothing was ever forgotten; afterwards the sketch remembers how many
        // sources carried the value before (an upper bound: links only get weaker).
        let df = if self.evictions == 0 {
            1
        } else {
            self.sketch.estimate(&sd).max(1)
        };
        let saturated = cap <= 1;
        let postings = if saturated {
            Vec::new()
        } else {
            vec![source.clone()]
        };
        if df == 1 {
            self.singletons.insert((at, key));
        }
        self.entries.insert(
            key,
            ValueEntry {
                df,
                postings,
                saturated,
                first_seen: at,
            },
        );
        out.df = df;
        out
    }

    /// Removes `source` from a value's posting list (the population is historical and
    /// does not decrease).
    pub fn remove_posting(&mut self, key: &IndexKey, source: &SourceId) {
        if let Some(e) = self.entries.get_mut(key)
            && let Ok(pos) = e.postings.binary_search(source)
        {
            e.postings.remove(pos);
        }
    }

    /// Number of values listed.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u32) -> IndexKey {
        IndexKey::new(
            EvidenceKind::PayloadHash,
            ValueDigest::of("t", &[&i.to_le_bytes()]),
        )
    }

    fn src(i: u32) -> SourceId {
        SourceId::new(format!("s{i}")).unwrap()
    }

    #[test]
    fn populations_and_saturation() {
        let mut ix = Index::new(1024, 4);
        let k = key(1);
        for i in 0..4 {
            let o = ix.add(k, &src(i), Timestamp(0), 5, 100);
            assert_eq!(o.df, i + 1);
        }
        assert_eq!(ix.postings(&k).len(), 4);
        let o = ix.add(k, &src(9), Timestamp(0), 5, 100);
        assert_eq!(o.newly_saturated.len(), 5);
        assert!(ix.postings(&k).is_empty());
        assert_eq!(ix.df(&k), 5);
        assert_eq!(ix.df(&key(2)), 0);
    }

    #[test]
    fn full_index_forgets_singletons_first_and_remembers_counts() {
        let mut ix = Index::new(4096, 4);
        let shared = key(0);
        ix.add(shared, &src(1), Timestamp(0), 100, 3);
        ix.add(shared, &src(2), Timestamp(0), 100, 3);
        ix.add(key(1), &src(1), Timestamp(1), 100, 3);
        ix.add(key(2), &src(1), Timestamp(2), 100, 3);
        // Full: the oldest singleton (key 1) goes.
        let o = ix.add(key(3), &src(1), Timestamp(3), 100, 3);
        assert_eq!(o.evicted, Some(key(1)));
        assert!(ix.entries.contains_key(&shared));
        // Key 1 comes back: the sketch remembers one earlier carrier.
        ix.add(key(1), &src(5), Timestamp(4), 100, 3);
        assert!(ix.df(&key(1)) >= 2);
    }

    #[test]
    fn refuses_when_nothing_can_be_forgotten() {
        let mut ix = Index::new(64, 2);
        for i in 0..2 {
            ix.add(key(i), &src(1), Timestamp(0), 100, 2);
            ix.add(key(i), &src(2), Timestamp(0), 100, 2);
        }
        let o = ix.add(key(7), &src(1), Timestamp(0), 100, 2);
        assert!(!o.indexed);
        assert_eq!(ix.len(), 2);
    }
}
