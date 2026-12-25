//! A bounded frequency sketch (Count-Min) over value digests.
//!
//! The exact population of a value is known while the value is in the index. When the index
//! has to forget a value (capacity), the sketch still remembers roughly how many sources
//! carried it, so a value that comes back is not mistaken for a fresh, rare one. Count-Min
//! never under-estimates, so the error is always on the side of weaker links.

use serde::{Deserialize, Serialize};

use crate::ids::ValueDigest;

/// Count-Min sketch with `depth` rows of `width` saturating counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountMinSketch {
    width: u32,
    depth: u8,
    counters: Vec<u32>,
}

impl CountMinSketch {
    /// A zeroed sketch. `width` and `depth` are clamped to at least 1.
    pub fn new(width: u32, depth: u8) -> Self {
        let width = width.max(1);
        let depth = depth.max(1);
        let len = usize::try_from(width)
            .unwrap_or(usize::MAX)
            .saturating_mul(usize::from(depth));
        Self {
            width,
            depth,
            counters: vec![0; len],
        }
    }

    /// Counters per row and rows.
    pub fn shape(&self) -> (u32, u8) {
        (self.width, self.depth)
    }

    /// Whether the counter array matches the shape (a decoded sketch may not).
    pub fn is_well_formed(&self) -> bool {
        self.width > 0
            && self.depth > 0
            && usize::try_from(self.width)
                .ok()
                .and_then(|w| w.checked_mul(usize::from(self.depth)))
                == Some(self.counters.len())
    }

    fn slot(&self, d: &ValueDigest, row: u8) -> Option<usize> {
        let h1 = d.low_u64();
        let h2 = d.high_u64() | 1;
        let col = h1.wrapping_add(u64::from(row).wrapping_mul(h2)) % u64::from(self.width);
        let base = u64::from(row).checked_mul(u64::from(self.width))?;
        usize::try_from(base.checked_add(col)?).ok()
    }

    /// Adds one occurrence.
    pub fn increment(&mut self, d: &ValueDigest) {
        for row in 0..self.depth {
            if let Some(i) = self.slot(d, row)
                && let Some(c) = self.counters.get_mut(i)
            {
                *c = c.saturating_add(1);
            }
        }
    }

    /// Takes back one earlier [`increment`](Self::increment) of `d`. Only an occurrence that
    /// was added may be taken back: then no estimate falls below the true count. A counter
    /// that saturated stays.
    pub fn decrement(&mut self, d: &ValueDigest) {
        for row in 0..self.depth {
            if let Some(i) = self.slot(d, row)
                && let Some(c) = self.counters.get_mut(i)
                && *c != u32::MAX
            {
                *c = c.saturating_sub(1);
            }
        }
    }

    /// Upper-bound estimate of the number of occurrences.
    pub fn estimate(&self, d: &ValueDigest) -> u32 {
        (0..self.depth)
            .filter_map(|row| {
                self.slot(d, row)
                    .and_then(|i| self.counters.get(i).copied())
            })
            .min()
            .unwrap_or(0)
    }

    /// Number of counters.
    pub fn len(&self) -> usize {
        self.counters.len()
    }

    /// Always false for a well-formed sketch.
    pub fn is_empty(&self) -> bool {
        self.counters.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_never_underestimates() {
        let mut s = CountMinSketch::new(1024, 4);
        let a = ValueDigest::of("t", &[b"a"]);
        let b = ValueDigest::of("t", &[b"b"]);
        for _ in 0..7 {
            s.increment(&a);
        }
        s.increment(&b);
        assert!(s.estimate(&a) >= 7);
        assert!(s.estimate(&b) >= 1);
        assert!(s.is_well_formed());
        for i in 0..5000u32 {
            s.increment(&ValueDigest::of("t", &[&i.to_le_bytes()]));
        }
        assert!(s.estimate(&a) >= 7);
    }

    #[test]
    fn taking_back_what_was_added_keeps_the_rest_an_upper_bound() {
        // A sketch narrow enough to collide.
        let mut s = CountMinSketch::new(16, 2);
        let digests: Vec<ValueDigest> = (0..100u32)
            .map(|i| ValueDigest::of("t", &[&i.to_le_bytes()]))
            .collect();
        for (i, d) in digests.iter().enumerate() {
            for _ in 0..=i % 3 {
                s.increment(d);
            }
        }
        for (i, d) in digests.iter().enumerate().take(50) {
            for _ in 0..=i % 3 {
                s.decrement(d);
            }
        }
        for (i, d) in digests.iter().enumerate().skip(50) {
            assert!(s.estimate(d) > u32::try_from(i % 3).unwrap(), "{i}");
        }
        for (i, d) in digests.iter().enumerate().skip(50) {
            for _ in 0..=i % 3 {
                s.decrement(d);
            }
        }
        assert!(digests.iter().all(|d| s.estimate(d) == 0));
    }

    #[test]
    fn malformed_shape_is_detected() {
        let mut s = CountMinSketch::new(8, 2);
        s.counters.pop();
        assert!(!s.is_well_formed());
        // Still no panic.
        s.increment(&ValueDigest::default());
        let _ = s.estimate(&ValueDigest::default());
    }
}
