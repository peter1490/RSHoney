//! Bounded state: token buckets and a least-recently-used map.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::Duration;

/// A token bucket refilled continuously.
#[derive(Clone, Debug)]
pub struct TokenBucket {
    tokens: f64,
    burst: f64,
    per_sec: f64,
    last: Duration,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(burst: u32, per_sec: f64, now: Duration) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            per_sec: if per_sec.is_finite() && per_sec > 0.0 {
                per_sec
            } else {
                1.0
            },
            last: now,
        }
    }

    fn refill(&mut self, now: Duration) {
        let dt = now.saturating_sub(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.per_sec).min(self.burst);
        if now > self.last {
            self.last = now;
        }
    }

    /// Takes one token, or returns how long until one is available.
    pub fn take(&mut self, now: Duration) -> Result<(), Duration> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let missing = 1.0 - self.tokens;
            Err(Duration::from_secs_f64(
                (missing / self.per_sec).min(3600.0),
            ))
        }
    }

    /// Reserves one token ahead of time (the bucket goes negative): used to schedule a
    /// delayed response so that later requests wait behind it.
    pub fn borrow(&mut self) {
        self.tokens -= 1.0;
    }
}

/// A map holding at most `cap` entries, evicting the least recently touched.
#[derive(Debug)]
pub struct LruMap<K, V> {
    map: HashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    stamp: u64,
    cap: usize,
}

impl<K: Hash + Eq + Copy, V> LruMap<K, V> {
    /// Empty map with capacity `cap` (at least 1).
    pub fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            stamp: 0,
            cap: cap.max(1),
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Entry without touching it.
    pub fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k).map(|(v, _)| v)
    }

    /// Mutable entry, marking it most recently used.
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        if !self.map.contains_key(k) {
            return None;
        }
        self.stamp += 1;
        let g = self.stamp;
        // Stamp the entry before compacting, so that compaction keeps its new position.
        if let Some(e) = self.map.get_mut(k) {
            e.1 = g;
        }
        self.order.push_back((*k, g));
        self.compact();
        self.map.get_mut(k).map(|e| &mut e.0)
    }

    /// Inserts (or replaces) an entry as most recently used; returns an evicted entry.
    pub fn insert(&mut self, k: K, v: V) -> Option<(K, V)> {
        let evicted = if !self.map.contains_key(&k) && self.map.len() >= self.cap {
            self.pop_lru()
        } else {
            None
        };
        self.stamp += 1;
        self.map.insert(k, (v, self.stamp));
        self.order.push_back((k, self.stamp));
        self.compact();
        evicted
    }

    /// Removes an entry.
    pub fn remove(&mut self, k: &K) -> Option<V> {
        self.map.remove(k).map(|(v, _)| v)
    }

    /// The least recently used entry.
    pub fn peek_lru(&mut self) -> Option<(&K, &V)> {
        while let Some((k, g)) = self.order.front() {
            if self.map.get(k).map(|e| e.1) == Some(*g) {
                break;
            }
            self.order.pop_front();
        }
        let (k, _) = self.order.front()?;
        let (v, _) = self.map.get(k)?;
        Some((k, v))
    }

    /// Removes and returns the least recently used entry.
    pub fn pop_lru(&mut self) -> Option<(K, V)> {
        while let Some((k, g)) = self.order.pop_front() {
            if self.map.get(&k).map(|e| e.1) == Some(g) {
                return self.map.remove(&k).map(|(v, _)| (k, v));
            }
        }
        None
    }

    /// Iterates over entries in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.map.iter().map(|(k, (v, _))| (k, v))
    }

    fn compact(&mut self) {
        if self.order.len() > self.cap.saturating_mul(2).saturating_add(16) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).map(|e| e.1) == Some(*g));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills() {
        let mut b = TokenBucket::new(2, 1.0, Duration::ZERO);
        assert!(b.take(Duration::ZERO).is_ok());
        assert!(b.take(Duration::ZERO).is_ok());
        let wait = b.take(Duration::ZERO).unwrap_err();
        assert!(wait <= Duration::from_secs(1));
        assert!(b.take(Duration::from_millis(1000)).is_ok());
    }

    #[test]
    fn lru_evicts_oldest_and_stays_bounded() {
        let mut m = LruMap::new(3);
        for i in 0..3u32 {
            assert!(m.insert(i, i).is_none());
        }
        m.get_mut(&0);
        assert_eq!(m.insert(3, 3), Some((1, 1)));
        assert_eq!(m.peek_lru().map(|(k, _)| *k), Some(2));
        for i in 0..10_000u32 {
            m.insert(i % 7, i);
            m.get_mut(&(i % 5));
        }
        assert!(m.len() <= 3);
        assert!(m.order.len() <= 3 * 2 + 16 + 1);
    }

    #[test]
    fn every_entry_stays_reachable_through_compaction() {
        let mut m = LruMap::new(4);
        for i in 0..4u32 {
            m.insert(i, i);
        }
        for i in 0..1000u32 {
            m.get_mut(&(i % 4));
        }
        let mut popped = 0;
        while m.pop_lru().is_some() {
            popped += 1;
        }
        assert_eq!(popped, 4);
        assert!(m.is_empty());
    }
}
