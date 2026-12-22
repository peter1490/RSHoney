//! A deterministic bounded map with least-recently-used eviction.
//!
//! Built from ordered maps (key → value, use-stamp → key and (rank, use-stamp)), so every
//! operation is `O(log n)` and iteration order never depends on a random hasher, which keeps
//! the engine deterministic under a test environment.
//!
//! An entry may carry a rank: room is made among the lowest rank first, least recently used
//! within it. Entries inserted with [`LruMap::insert`] all have rank 0.

use std::collections::{BTreeMap, BTreeSet};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A bounded map that evicts the least recently used entry when full.
#[derive(Clone, Debug)]
pub struct LruMap<K: Ord + Clone, V> {
    entries: BTreeMap<K, (V, u64, u8)>,
    order: BTreeMap<u64, K>,
    /// `(rank, stamp)` of every entry: the first is the one to evict.
    ranked: BTreeSet<(u8, u64)>,
    next: u64,
    cap: usize,
}

impl<K: Ord + Clone, V> LruMap<K, V> {
    /// An empty map holding at most `cap` entries (at least one).
    pub fn new(cap: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            ranked: BTreeSet::new(),
            next: 0,
            cap: cap.max(1),
        }
    }

    /// Capacity.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Changes the capacity, evicting entries if needed. Returns how many were evicted.
    pub fn set_cap(&mut self, cap: usize) -> usize {
        self.cap = cap.max(1);
        let mut n = 0;
        while self.entries.len() > self.cap {
            if self.pop_victim().is_none() {
                break;
            }
            n += 1;
        }
        n
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when `k` is present.
    pub fn contains(&self, k: &K) -> bool {
        self.entries.contains_key(k)
    }

    /// The value for `k`, without marking it used.
    pub fn peek(&self, k: &K) -> Option<&V> {
        self.entries.get(k).map(|(v, _, _)| v)
    }

    /// The value for `k`, marking it used.
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        let stamp = self.bump();
        let (v, s, rank) = self.entries.get_mut(k)?;
        self.order.remove(s);
        self.ranked.remove(&(*rank, *s));
        *s = stamp;
        self.order.insert(stamp, k.clone());
        self.ranked.insert((*rank, stamp));
        Some(v)
    }

    /// The value for `k`, without marking it used.
    pub fn peek_mut(&mut self, k: &K) -> Option<&mut V> {
        self.entries.get_mut(k).map(|(v, _, _)| v)
    }

    /// Inserts or replaces, marking the entry used. Returns the entry evicted to make room.
    pub fn insert(&mut self, k: K, v: V) -> Option<(K, V)> {
        self.insert_ranked(k, v, 0)
    }

    /// [`Self::insert`] with a rank. When the map is full of entries of higher rank, the new
    /// one is itself the one evicted: it is returned and not inserted.
    pub fn insert_ranked(&mut self, k: K, v: V, rank: u8) -> Option<(K, V)> {
        let stamp = self.bump();
        if let Some((old_v, old_s, old_rank)) = self.entries.get_mut(&k) {
            self.order.remove(old_s);
            self.ranked.remove(&(*old_rank, *old_s));
            *old_v = v;
            *old_s = stamp;
            *old_rank = rank;
            self.order.insert(stamp, k);
            self.ranked.insert((rank, stamp));
            return None;
        }
        let evicted = if self.entries.len() >= self.cap {
            if self
                .ranked
                .first()
                .is_some_and(|(lowest, _)| rank < *lowest)
            {
                return Some((k, v));
            }
            self.pop_victim()
        } else {
            None
        };
        self.order.insert(stamp, k.clone());
        self.ranked.insert((rank, stamp));
        self.entries.insert(k, (v, stamp, rank));
        evicted
    }

    /// Changes the rank of `k`, leaving its place in the use order.
    pub fn set_rank(&mut self, k: &K, rank: u8) {
        if let Some((_, stamp, old)) = self.entries.get_mut(k) {
            self.ranked.remove(&(*old, *stamp));
            *old = rank;
            self.ranked.insert((rank, *stamp));
        }
    }

    /// Gives every entry the rank `of` its value (ranks are not serialised).
    pub fn rerank(&mut self, of: impl Fn(&V) -> u8) {
        self.ranked.clear();
        for (v, stamp, rank) in self.entries.values_mut() {
            *rank = of(v);
            self.ranked.insert((*rank, *stamp));
        }
    }

    /// Removes `k`.
    pub fn remove(&mut self, k: &K) -> Option<V> {
        let (v, s, rank) = self.entries.remove(k)?;
        self.order.remove(&s);
        self.ranked.remove(&(rank, s));
        Some(v)
    }

    /// Removes and returns the entry to evict: lowest rank, least recently used within it.
    pub fn pop_victim(&mut self) -> Option<(K, V)> {
        let (_, stamp) = self.ranked.pop_first()?;
        let k = self.order.remove(&stamp)?;
        let (v, _, _) = self.entries.remove(&k)?;
        Some((k, v))
    }

    /// Entries in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(k, (v, _, _))| (k, v))
    }

    /// Entries with keys after `start` (bound), in key order, without marking them used.
    pub fn range_from<'a>(
        &'a self,
        start: std::ops::Bound<&K>,
    ) -> impl Iterator<Item = (&'a K, &'a V)> + 'a {
        self.entries
            .range((start, std::ops::Bound::Unbounded))
            .map(|(k, (v, _, _))| (k, v))
    }

    /// Entries in key order, mutable (does not mark them used).
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.entries.iter_mut().map(|(k, (v, _, _))| (k, v))
    }

    /// Keys from least to most recently used.
    pub fn keys_lru(&self) -> impl Iterator<Item = &K> {
        self.order.values()
    }

    /// Keeps only the entries for which `f` returns true. Returns how many were removed.
    pub fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) -> usize {
        let mut dropped = Vec::new();
        for (k, (v, s, rank)) in self.entries.iter_mut() {
            if !f(k, v) {
                dropped.push((k.clone(), *s, *rank));
            }
        }
        for (k, s, rank) in &dropped {
            self.entries.remove(k);
            self.order.remove(s);
            self.ranked.remove(&(*rank, *s));
        }
        dropped.len()
    }

    fn bump(&mut self) -> u64 {
        let s = self.next;
        self.next = self.next.wrapping_add(1);
        s
    }
}

impl<K: Ord + Clone, V: PartialEq> PartialEq for LruMap<K, V> {
    /// Equal when capacity, entries and use order are equal.
    fn eq(&self, other: &Self) -> bool {
        self.cap == other.cap
            && self.entries.len() == other.entries.len()
            && self
                .order
                .values()
                .zip(other.order.values())
                .all(|(a, b)| a == b && self.peek(a) == other.peek(b))
    }
}

impl<K: Ord + Clone + Serialize, V: Serialize> Serialize for LruMap<K, V> {
    /// Serialised as `{cap, entries: [[key, value], …]}`, least recently used first.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Repr<'a, K, V> {
            cap: usize,
            entries: Vec<(&'a K, &'a V)>,
        }
        let entries = self
            .order
            .values()
            .filter_map(|k| self.entries.get(k).map(|(v, _, _)| (k, v)))
            .collect();
        Repr {
            cap: self.cap,
            entries,
        }
        .serialize(s)
    }
}

impl<'de, K: Ord + Clone + DeserializeOwned, V: DeserializeOwned> Deserialize<'de>
    for LruMap<K, V>
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(bound = "K: DeserializeOwned, V: DeserializeOwned")]
        struct Repr<K, V> {
            cap: usize,
            entries: Vec<(K, V)>,
        }
        let r: Repr<K, V> = Repr::deserialize(d)?;
        let mut m = LruMap::new(r.cap);
        for (k, v) in r.entries {
            m.insert(k, v);
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recently_used() {
        let mut m = LruMap::new(2);
        assert!(m.insert("a", 1).is_none());
        assert!(m.insert("b", 2).is_none());
        let _ = m.get_mut(&"a");
        assert_eq!(m.insert("c", 3), Some(("b", 2)));
        assert!(m.contains(&"a") && m.contains(&"c"));
        assert_eq!(m.keys_lru().copied().collect::<Vec<_>>(), vec!["a", "c"]);
        assert_eq!(m.retain(|k, _| *k != "a"), 1);
        assert_eq!(m.len(), 1);
        assert_eq!(m.set_cap(0), 0);
    }

    #[test]
    fn room_is_made_in_the_lowest_rank_first() {
        let mut m = LruMap::new(3);
        assert!(m.insert_ranked("high", 1, 3).is_none());
        assert!(m.insert_ranked("low-old", 2, 1).is_none());
        assert!(m.insert_ranked("low-new", 3, 1).is_none());
        assert_eq!(m.insert_ranked("mid", 4, 2), Some(("low-old", 2)));
        assert_eq!(m.insert_ranked("mid2", 5, 2), Some(("low-new", 3)));
        // Nothing of its rank or lower is there: the newcomer is the one with no room.
        assert_eq!(m.insert_ranked("lowest", 6, 1), Some(("lowest", 6)));
        assert!(!m.contains(&"lowest"));
        m.set_rank(&"high", 0);
        assert_eq!(m.insert_ranked("mid3", 7, 2), Some(("high", 1)));
        m.rerank(|v| if *v == 4 { 9 } else { 1 });
        assert_eq!(m.set_cap(1), 2);
        assert!(m.contains(&"mid"));
    }

    #[test]
    fn serde_preserves_order() {
        let mut m = LruMap::new(3);
        m.insert("x".to_string(), 1);
        m.insert("y".to_string(), 2);
        let _ = m.get_mut(&"x".to_string());
        let j = serde_json::to_string(&m).unwrap();
        let back: LruMap<String, i32> = serde_json::from_str(&j).unwrap();
        assert_eq!(
            back.keys_lru().cloned().collect::<Vec<_>>(),
            vec!["y".to_string(), "x".to_string()]
        );
    }
}
