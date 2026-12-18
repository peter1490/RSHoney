//! Bounded sketches with documented error.
//!
//! * [`BodySketch`] — MinHash over 4-byte shingles of a normalised payload, 64 hash
//!   functions: the Jaccard similarity estimate has a standard error of at most
//!   `sqrt(J(1-J)/64) <= 0.0625`.
//! * [`DistinctCounter`] — exact for up to [`EXACT_CAP`] distinct items, then HyperLogLog with
//!   2^8 registers (256 bytes): relative standard error `1.04/sqrt(256) ≈ 6.5%`.
//! * [`CountMin`] — Count-Min with conservative update: never under-estimates; with width `w`
//!   and depth `d`, over-estimates by at most `e/w · M` (M = total inserted mass) with
//!   probability at least `1 - e^-d`.

use serde::{Deserialize, Serialize};

use crate::hashing::{hash64, mix64};

/// MinHash functions per sketch.
pub const MINHASH_K: usize = 64;
/// Shingle width in bytes.
pub const SHINGLE: usize = 4;

/// Locality-sensitive sketch of a request payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodySketch {
    /// Minimum hash per function; empty when the payload is empty.
    pub mins: Vec<u64>,
}

impl BodySketch {
    /// Sketch of already-normalised bytes (at most `cap` bytes are used).
    pub fn from_normalised(bytes: &[u8], cap: usize) -> Self {
        let bytes = bytes.get(..bytes.len().min(cap)).unwrap_or(&[]);
        if bytes.is_empty() {
            return Self::default();
        }
        let mut mins = vec![u64::MAX; MINHASH_K];
        let mut feed = |h: u64| {
            for (i, m) in mins.iter_mut().enumerate() {
                let v = mix64(h ^ SEEDS[i % SEEDS.len()].wrapping_mul(i as u64 + 1));
                if v < *m {
                    *m = v;
                }
            }
        };
        if bytes.len() < SHINGLE {
            feed(hash64(bytes, 0x5eed));
        } else {
            for w in bytes.windows(SHINGLE) {
                feed(hash64(w, 0x5eed));
            }
        }
        Self { mins }
    }

    /// Estimated Jaccard similarity of the shingle sets (1.0 for two empty payloads).
    pub fn similarity(&self, other: &BodySketch) -> f64 {
        match (self.mins.is_empty(), other.mins.is_empty()) {
            (true, true) => 1.0,
            (true, false) | (false, true) => 0.0,
            _ => {
                let n = self.mins.len().min(other.mins.len()).max(1);
                let eq = self
                    .mins
                    .iter()
                    .zip(other.mins.iter())
                    .filter(|(a, b)| a == b)
                    .count();
                eq as f64 / n as f64
            }
        }
    }
}

const SEEDS: [u64; 8] = [
    0x9E37_79B9_7F4A_7C15,
    0xC2B2_AE3D_27D4_EB4F,
    0x1656_67B1_9E37_79F9,
    0x85EB_CA77_C2B2_AE63,
    0x27D4_EB2F_1656_67C5,
    0xD6E8_FEB8_6659_FD93,
    0xA076_1D64_78BD_642F,
    0xE703_7ED1_A0B4_28DB,
];

/// Exact distinct items kept before switching to HyperLogLog.
pub const EXACT_CAP: usize = 32;
const HLL_P: u32 = 8;
const HLL_M: usize = 1 << HLL_P;

/// Distinct-count estimator: exact for small sets, HyperLogLog beyond.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DistinctCounter {
    /// Exact set of item hashes (up to `EXACT_CAP`).
    Exact {
        /// Sorted item hashes.
        items: Vec<u64>,
    },
    /// HyperLogLog registers.
    Hll {
        /// 256 registers (base64 in JSON).
        #[serde(with = "crate::b64serde::vec")]
        registers: Vec<u8>,
    },
}

impl Default for DistinctCounter {
    fn default() -> Self {
        DistinctCounter::Exact { items: Vec::new() }
    }
}

impl DistinctCounter {
    /// Adds an item by its bytes.
    pub fn insert_bytes(&mut self, b: &[u8]) {
        self.insert(hash64(b, 0xD15C));
    }

    /// Adds an item by its 64-bit hash.
    pub fn insert(&mut self, h: u64) {
        match self {
            DistinctCounter::Exact { items } => {
                if let Err(pos) = items.binary_search(&h) {
                    if items.len() < EXACT_CAP {
                        items.insert(pos, h);
                    } else {
                        let mut regs = vec![0u8; HLL_M];
                        for &x in items.iter() {
                            hll_add(&mut regs, x);
                        }
                        hll_add(&mut regs, h);
                        *self = DistinctCounter::Hll { registers: regs };
                    }
                }
            }
            DistinctCounter::Hll { registers } => {
                if registers.len() != HLL_M {
                    registers.resize(HLL_M, 0);
                }
                hll_add(registers, h);
            }
        }
    }

    /// Estimated number of distinct items.
    pub fn estimate(&self) -> u64 {
        match self {
            DistinctCounter::Exact { items } => items.len() as u64,
            DistinctCounter::Hll { registers } => hll_estimate(registers),
        }
    }

    /// True when the hash was inserted (exact mode only; HLL answers `None`).
    pub fn contains(&self, h: u64) -> Option<bool> {
        match self {
            DistinctCounter::Exact { items } => Some(items.binary_search(&h).is_ok()),
            DistinctCounter::Hll { .. } => None,
        }
    }

    /// Unites `other` into `self`: afterwards `self` counts the items of both (the union, not
    /// the sum: an item seen by both counts once).
    ///
    /// Exact ∪ exact stays exact while the union fits in [`EXACT_CAP`] and switches to
    /// HyperLogLog beyond; any HyperLogLog side gives the register-wise maximum, which is
    /// exactly the sketch of the union, so the merged estimate has the same ±6.5% error as a
    /// single counter fed every item. Merging is commutative, associative and idempotent.
    pub fn merge(&mut self, other: &DistinctCounter) {
        match other {
            DistinctCounter::Exact { items } => {
                for &h in items {
                    self.insert(h);
                }
            }
            DistinctCounter::Hll { registers } => {
                let mut regs = match self {
                    DistinctCounter::Hll { registers } => std::mem::take(registers),
                    DistinctCounter::Exact { items } => {
                        let mut r = vec![0u8; HLL_M];
                        for &x in items.iter() {
                            hll_add(&mut r, x);
                        }
                        r
                    }
                };
                regs.resize(HLL_M, 0);
                for (mine, theirs) in regs.iter_mut().zip(registers.iter()) {
                    if *theirs > *mine {
                        *mine = (*theirs).min(64);
                    }
                }
                *self = DistinctCounter::Hll { registers: regs };
            }
        }
    }
}

fn hll_add(regs: &mut [u8], h: u64) {
    let h = mix64(h);
    let idx = (h >> (64 - HLL_P)) as usize;
    let rest = h << HLL_P;
    let rho = u8::try_from(rest.leading_zeros().min(64 - HLL_P) + 1).unwrap_or(u8::MAX);
    if let Some(r) = regs.get_mut(idx)
        && rho > *r
    {
        *r = rho;
    }
}

fn hll_estimate(regs: &[u8]) -> u64 {
    let m = HLL_M as f64;
    let alpha = 0.7213 / (1.0 + 1.079 / m);
    let mut sum = 0.0f64;
    let mut zeros = 0usize;
    for &r in regs.iter().take(HLL_M) {
        sum += 2f64.powi(-i32::from(r));
        if r == 0 {
            zeros += 1;
        }
    }
    let e = alpha * m * m / sum.max(f64::MIN_POSITIVE);
    let e = if e <= 2.5 * m && zeros > 0 {
        m * (m / zeros as f64).ln()
    } else {
        e
    };
    e.round().max(0.0) as u64
}

/// Count-Min sketch with conservative update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountMin {
    /// Counters per row.
    pub width: usize,
    /// Rows.
    pub depth: usize,
    /// Row-major counters, little-endian u32, base64 in JSON.
    #[serde(with = "crate::b64serde::vec")]
    cells: Vec<u8>,
    /// Total mass inserted.
    pub mass: u64,
}

impl CountMin {
    /// A sketch of `width × depth` u32 counters (width at least 16, depth 1..=8).
    pub fn new(width: usize, depth: usize) -> Self {
        let width = width.clamp(16, 1 << 22);
        let depth = depth.clamp(1, 8);
        Self {
            width,
            depth,
            cells: vec![0u8; width * depth * 4],
            mass: 0,
        }
    }

    fn idx(&self, row: usize, h: u64) -> usize {
        let col = (mix64(h ^ SEEDS[row % SEEDS.len()]) % self.width as u64) as usize;
        (row * self.width + col) * 4
    }

    fn get(&self, i: usize) -> u32 {
        self.cells
            .get(i..i + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes)
            .unwrap_or(0)
    }

    fn set(&mut self, i: usize, v: u32) {
        if let Some(b) = self.cells.get_mut(i..i + 4) {
            b.copy_from_slice(&v.to_le_bytes());
        }
    }

    /// Estimated count of `key` (never below the true count).
    pub fn estimate(&self, key: &[u8]) -> u64 {
        let h = hash64(key, 0xC0DE);
        (0..self.depth)
            .map(|r| u64::from(self.get(self.idx(r, h))))
            .min()
            .unwrap_or(0)
    }

    /// Adds `n` to `key` with conservative update.
    pub fn add(&mut self, key: &[u8], n: u64) {
        let h = hash64(key, 0xC0DE);
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        let current = self.estimate(key);
        let target = u32::try_from(current.saturating_add(u64::from(n32))).unwrap_or(u32::MAX);
        for r in 0..self.depth {
            let i = self.idx(r, h);
            if self.get(i) < target {
                self.set(i, target);
            }
        }
        self.mass = self.mass.saturating_add(n);
    }

    /// True when `other` has the same width and depth (and so the same hash functions).
    pub fn same_shape(&self, other: &CountMin) -> bool {
        self.width == other.width && self.depth == other.depth
    }

    /// Adds `other`'s counters into `self`, cell by cell (saturating). Both sketches must
    /// have the same shape and be consistent; otherwise nothing changes and `false` is
    /// returned.
    ///
    /// The sum of two conservative-update sketches still never under-estimates the count of a
    /// key in the combined stream (each cell is at least the true count of the key on its
    /// side), and its over-estimate stays within `e/w · (M₁ + M₂)` with the same probability.
    pub fn merge(&mut self, other: &CountMin) -> bool {
        if !self.same_shape(other) || !self.is_consistent() || !other.is_consistent() {
            return false;
        }
        for (mine, theirs) in self
            .cells
            .chunks_exact_mut(4)
            .zip(other.cells.chunks_exact(4))
        {
            let a = <[u8; 4]>::try_from(&*mine).map_or(0, u32::from_le_bytes);
            let b = <[u8; 4]>::try_from(theirs).map_or(0, u32::from_le_bytes);
            mine.copy_from_slice(&a.saturating_add(b).to_le_bytes());
        }
        self.mass = self.mass.saturating_add(other.mass);
        true
    }

    /// True when the cell buffer matches the dimensions (checked on restore).
    pub fn is_consistent(&self) -> bool {
        (16..=1 << 22).contains(&self.width)
            && (1..=8).contains(&self.depth)
            && self
                .width
                .checked_mul(self.depth)
                .and_then(|n| n.checked_mul(4))
                .is_some_and(|n| n == self.cells.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_min_rejects_crafted_dimensions() {
        assert!(CountMin::new(16, 4).is_consistent());
        let mut c = CountMin::new(16, 1);
        c.width = 0;
        c.depth = 0;
        c.cells.clear();
        assert!(!c.is_consistent());
        let mut c = CountMin::new(16, 1);
        c.width = usize::MAX;
        assert!(!c.is_consistent());
    }

    #[test]
    fn minhash_similarity() {
        let a =
            BodySketch::from_normalised(b"the quick brown fox jumps over the lazy dog", 1 << 14);
        let b =
            BodySketch::from_normalised(b"the quick brown fox jumps over the lazy cat", 1 << 14);
        let c = BodySketch::from_normalised(b"completely unrelated payload bytes here!!", 1 << 14);
        assert!(a.similarity(&a) == 1.0);
        assert!(a.similarity(&b) > 0.6, "{}", a.similarity(&b));
        assert!(a.similarity(&c) < 0.2, "{}", a.similarity(&c));
        assert_eq!(
            BodySketch::default().similarity(&BodySketch::default()),
            1.0
        );
        assert_eq!(BodySketch::default().similarity(&a), 0.0);
        let tiny = BodySketch::from_normalised(b"ab", 16);
        assert_eq!(tiny.mins.len(), MINHASH_K);
    }

    #[test]
    fn distinct_counter_error_bound() {
        let mut d = DistinctCounter::default();
        for i in 0..20u64 {
            d.insert(i);
            d.insert(i);
        }
        assert_eq!(d.estimate(), 20);
        assert_eq!(d.contains(3), Some(true));
        for n in [100u64, 1_000, 10_000, 100_000] {
            let mut d = DistinctCounter::default();
            for i in 0..n {
                d.insert(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            }
            let e = d.estimate() as f64;
            let rel = (e - n as f64).abs() / n as f64;
            // Three standard errors (3 × 6.5%).
            assert!(rel < 0.2, "n={n} est={e} rel={rel}");
        }
        let json = serde_json::to_string(&d_with(500)).unwrap();
        let back: DistinctCounter = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d_with(500));
    }

    fn d_with(n: u64) -> DistinctCounter {
        let mut d = DistinctCounter::default();
        for i in 0..n {
            d.insert(i);
        }
        d
    }

    #[test]
    fn count_min_never_underestimates() {
        let mut c = CountMin::new(256, 4);
        for i in 0..2_000u32 {
            c.add(&i.to_le_bytes(), 1);
        }
        c.add(b"heavy", 50);
        assert!(c.estimate(b"heavy") >= 50);
        // Over-estimate bounded by e/w · M with high probability.
        let bound = std::f64::consts::E / 256.0 * c.mass as f64;
        assert!((c.estimate(b"heavy") as f64) <= 50.0 + bound);
        assert!(c.is_consistent());
        let json = serde_json::to_string(&c).unwrap();
        let back: CountMin = serde_json::from_str(&json).unwrap();
        assert_eq!(back.estimate(b"heavy"), c.estimate(b"heavy"));
    }
}
