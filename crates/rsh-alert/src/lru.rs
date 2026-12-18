//! A deterministic bounded map with least-recently-used eviction.
//!
//! Built from two ordered maps (key → value and use-stamp → key), so every operation is
//! `O(log n)` and iteration order never depends on a random hasher, which keeps the engine
//! deterministic under a test environment.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A bounded map that evicts the least recently used entry when full.
#[derive(Clone, Debug)]
pub struct LruMap<K: Ord + Clone, V> {
    entries: BTreeMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
    next: u64,
    cap: usize,
}

impl<K: Ord + Clone, V> LruMap<K, V> {
    /// An empty map holding at most `cap` entries (at least one).
    pub fn new(cap: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            next: 0,
            cap: cap.max(1),
        }
    }

    /// Capacity.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Changes the capacity, evicting the oldest entries if needed. Returns how many were
    /// evicted.
    pub fn set_cap(&mut self, cap: usize) -> usize {
        self.cap = cap.max(1);
        let mut n = 0;
        while self.entries.len() > self.cap {
            if self.pop_lru().is_none() {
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
        self.entries.get(k).map(|(v, _)| v)
    }

    /// The value for `k`, marking it used.
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        let stamp = self.bump();
        let (v, s) = self.entries.get_mut(k)?;
        self.order.remove(s);
        *s = stamp;
        self.order.insert(stamp, k.clone());
        Some(v)
    }

    /// The value for `k`, without marking it used.
    pub fn peek_mut(&mut self, k: &K) -> Option<&mut V> {
        self.entries.get_mut(k).map(|(v, _)| v)
    }

    /// Inserts or replaces, marking the entry used. Returns the entry evicted to make room.
    pub fn insert(&mut self, k: K, v: V) -> Option<(K, V)> {
        let stamp = self.bump();
        if let Some((old_v, old_s)) = self.entries.get_mut(&k) {
            self.order.remove(old_s);
            *old_v = v;
            *old_s = stamp;
            self.order.insert(stamp, k);
            return None;
        }
        let evicted = if self.entries.len() >= self.cap {
            self.pop_lru()
        } else {
            None
        };
        self.order.insert(stamp, k.clone());
        self.entries.insert(k, (v, stamp));
        evicted
    }

    /// Removes `k`.
    pub fn remove(&mut self, k: &K) -> Option<V> {
        let (v, s) = self.entries.remove(k)?;
        self.order.remove(&s);
        Some(v)
    }

    /// Removes and returns the least recently used entry.
    pub fn pop_lru(&mut self) -> Option<(K, V)> {
        let (_, k) = self.order.pop_first()?;
        let (v, _) = self.entries.remove(&k)?;
        Some((k, v))
    }

    /// Entries in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(k, (v, _))| (k, v))
    }

    /// Entries with keys after `start` (bound), in key order, without marking them used.
    pub fn range_from<'a>(
        &'a self,
        start: std::ops::Bound<&K>,
    ) -> impl Iterator<Item = (&'a K, &'a V)> + 'a {
        self.entries
            .range((start, std::ops::Bound::Unbounded))
            .map(|(k, (v, _))| (k, v))
    }

    /// Entries in key order, mutable (does not mark them used).
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.entries.iter_mut().map(|(k, (v, _))| (k, v))
    }

    /// Keys from least to most recently used.
    pub fn keys_lru(&self) -> impl Iterator<Item = &K> {
        self.order.values()
    }

    /// Keeps only the entries for which `f` returns true. Returns how many were removed.
    pub fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) -> usize {
        let mut dropped = Vec::new();
        for (k, (v, s)) in self.entries.iter_mut() {
            if !f(k, v) {
                dropped.push((k.clone(), *s));
            }
        }
        for (k, s) in &dropped {
            self.entries.remove(k);
            self.order.remove(s);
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
            .filter_map(|k| self.entries.get(k).map(|(v, _)| (k, v)))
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
