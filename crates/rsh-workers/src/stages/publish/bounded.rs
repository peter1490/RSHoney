//! A map with a capacity that forgets its oldest entries (insertion order), serialisable in
//! that order so a snapshot restores the same eviction sequence.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Insertion-ordered map holding at most `cap` entries.
#[derive(Clone, Debug)]
pub(super) struct Bounded<K: Ord + Clone, V> {
    map: BTreeMap<K, V>,
    order: VecDeque<K>,
    cap: usize,
}

impl<K: Ord + Clone, V> Bounded<K, V> {
    /// An empty map (capacity at least 1).
    pub(super) fn new(cap: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    /// Sets the capacity (after a restore), evicting if needed.
    pub(super) fn set_cap(&mut self, cap: usize) {
        self.cap = cap.max(1);
        self.evict();
    }

    fn evict(&mut self) {
        while self.order.len() > self.cap {
            if let Some(k) = self.order.pop_front() {
                self.map.remove(&k);
            }
        }
    }

    /// Value for `k`.
    pub(super) fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k)
    }

    /// Whether `k` is present.
    pub(super) fn contains(&self, k: &K) -> bool {
        self.map.contains_key(k)
    }

    /// Inserts or replaces; a new key evicts the oldest beyond capacity.
    pub(super) fn insert(&mut self, k: K, v: V) {
        if let Some(slot) = self.map.get_mut(&k) {
            *slot = v;
            return;
        }
        self.order.push_back(k.clone());
        self.map.insert(k, v);
        self.evict();
    }

    /// The value for `k`, inserted with `f` when absent.
    pub(super) fn entry_or(&mut self, k: K, f: impl FnOnce() -> V) -> Option<&mut V> {
        if !self.map.contains_key(&k) {
            self.insert(k.clone(), f());
        }
        self.map.get_mut(&k)
    }

    /// Removes `k`.
    pub(super) fn remove(&mut self, k: &K) -> Option<V> {
        let v = self.map.remove(k)?;
        self.order.retain(|o| o != k);
        Some(v)
    }

    /// Entries in insertion order.
    pub(super) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.order
            .iter()
            .filter_map(|k| self.map.get(k).map(|v| (k, v)))
    }

    /// Number of entries.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.map.len()
    }
}

impl<K: Ord + Clone + Serialize, V: Serialize> Serialize for Bounded<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

impl<'de, K: Ord + Clone + Deserialize<'de>, V: Deserialize<'de>> Deserialize<'de>
    for Bounded<K, V>
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let entries: Vec<(K, V)> = Vec::deserialize(d)?;
        // Capacity is reset by the owner after restore; until then keep what was saved.
        let mut b = Bounded::new(entries.len());
        for (k, v) in entries {
            b.insert(k, v);
        }
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_oldest_and_round_trips() {
        let mut b = Bounded::new(2);
        b.insert(3, "c");
        b.insert(1, "a");
        b.insert(1, "a2");
        b.insert(2, "b");
        assert!(!b.contains(&3));
        assert_eq!(b.get(&1), Some(&"a2"));
        let json = serde_json::to_string(&b).unwrap_or_default();
        let mut back: Bounded<i32, String> = serde_json::from_str(&json).unwrap_or(Bounded::new(1));
        back.set_cap(1);
        assert_eq!(back.len(), 1);
        assert!(back.contains(&2));
    }
}
