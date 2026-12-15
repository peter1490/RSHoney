//! The world's own deterministic random generator.
//!
//! Output must be byte-identical for the same seed and specification on every machine and with
//! every version of every dependency, so nothing here comes from a library's random stream:
//!
//! * a stream is keyed by `SHA-256("rsh-world/rng/v1" ‖ seed ‖ label)`, so each part of the
//!   world (people, one host, one mailbox) draws from its own stream and adding a generator
//!   never shifts the values of another;
//! * the stream itself is xoshiro256\*\* (public-domain algorithm by Blackman and Vigna),
//!   implemented here;
//! * bounded integers use rejection sampling, so there is no modulo bias and no floating point.

use rsh_core::Sha256Digest;

/// Domain-separation prefix of every stream key. Changing it changes every world.
const STREAM_DOMAIN: &[u8] = b"rsh-world/rng/v1\0";

/// A seeded source of stream generators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seed(pub u64);

impl Seed {
    /// The generator for the stream named `label`.
    pub fn stream(self, label: &str) -> Rng {
        let mut material = Vec::with_capacity(STREAM_DOMAIN.len() + 8 + label.len());
        material.extend_from_slice(STREAM_DOMAIN);
        material.extend_from_slice(&self.0.to_le_bytes());
        material.extend_from_slice(label.as_bytes());
        Rng::from_key(Sha256Digest::of(&material).0)
    }
}

/// xoshiro256\*\* generator. Not cryptographic: it only has to be reproducible.
#[derive(Clone, Debug)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// A generator whose state is the 32-byte `key` (an all-zero state is replaced).
    pub fn from_key(key: [u8; 32]) -> Self {
        let mut s = [0u64; 4];
        for (i, word) in s.iter_mut().enumerate() {
            let mut b = [0u8; 8];
            let start = i * 8;
            if let Some(chunk) = key.get(start..start + 8) {
                b.copy_from_slice(chunk);
            }
            *word = u64::from_le_bytes(b);
        }
        if s == [0; 4] {
            s = [0x9e37_79b9_7f4a_7c15, 1, 2, 3];
        }
        Self { s }
    }

    /// A child generator for `label`, derived from this generator's next output.
    pub fn fork(&mut self, label: &str) -> Rng {
        Seed(self.next_u64()).stream(label)
    }

    /// Next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform in `0..n`; `0` when `n == 0`.
    pub fn below(&mut self, n: u64) -> u64 {
        if n <= 1 {
            return 0;
        }
        // Rejection zone: the largest multiple of n that fits in u64.
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let v = self.next_u64();
            if v < zone {
                return v % n;
            }
        }
    }

    /// Uniform index in `0..len`; `0` when `len == 0`.
    pub fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.below(len as u64)).unwrap_or(0)
    }

    /// Uniform in `lo..=hi` (the bounds are swapped when inverted).
    pub fn range_i64(&mut self, lo: i64, hi: i64) -> i64 {
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        let span = (i128::from(hi) - i128::from(lo)) as u128;
        if span >= u128::from(u64::MAX) {
            return lo.wrapping_add(self.next_u64() as i64);
        }
        let offset = self.below(span as u64 + 1);
        lo.saturating_add_unsigned(offset)
    }

    /// Uniform in `lo..=hi` for `u32`.
    pub fn range_u32(&mut self, lo: u32, hi: u32) -> u32 {
        let v = self.range_i64(i64::from(lo), i64::from(hi));
        u32::try_from(v).unwrap_or(lo)
    }

    /// True with probability `permille / 1000`.
    pub fn chance(&mut self, permille: u32) -> bool {
        self.below(1000) < u64::from(permille)
    }

    /// One element, uniformly; `None` for an empty slice.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            items.get(self.index(items.len()))
        }
    }

    /// Index chosen with probability proportional to its weight; `None` if all weights are 0.
    pub fn weighted(&mut self, weights: &[u32]) -> Option<usize> {
        let total: u64 = weights.iter().map(|&w| u64::from(w)).sum();
        if total == 0 {
            return None;
        }
        let mut target = self.below(total);
        for (i, &w) in weights.iter().enumerate() {
            let w = u64::from(w);
            if target < w {
                return Some(i);
            }
            target -= w;
        }
        None
    }

    /// Fisher–Yates shuffle.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        let len = items.len();
        for i in (1..len).rev() {
            let j = self.index(i + 1);
            items.swap(i, j);
        }
    }

    /// `k` distinct indices out of `0..n`, in increasing order.
    pub fn sample_indices(&mut self, n: usize, k: usize) -> Vec<usize> {
        let k = k.min(n);
        let mut all: Vec<usize> = (0..n).collect();
        // Partial Fisher–Yates: only the first k positions are needed.
        for i in 0..k {
            let j = i + self.index(n - i);
            all.swap(i, j);
        }
        all.truncate(k);
        all.sort_unstable();
        all
    }

    /// `n` random bytes as lower-case hexadecimal.
    pub fn hex(&mut self, n: usize) -> String {
        let mut out = String::with_capacity(n * 2);
        let mut word = 0u64;
        for i in 0..n {
            if i % 8 == 0 {
                word = self.next_u64();
            }
            let byte = (word & 0xff) as u8;
            word >>= 8;
            out.push(HEX[usize::from(byte >> 4)]);
            out.push(HEX[usize::from(byte & 0x0f)]);
        }
        out
    }

    /// A value from a skewed distribution: the geometric mean of two uniform draws in
    /// `lo..=hi` biased towards `lo` by `skew` extra draws (0 = uniform). Used for sizes,
    /// delays and counts that real systems show with a long tail.
    pub fn skewed(&mut self, lo: i64, hi: i64, skew: u32) -> i64 {
        let mut v = self.range_i64(lo, hi);
        for _ in 0..skew {
            v = v.min(self.range_i64(lo, hi));
        }
        v
    }

    /// Approximately log-normal size around `median` with multiplicative `spread` (≥ 1).
    /// Implemented with integer steps: `median * spread^(x)` for x in about −2..2.
    pub fn log_spread(&mut self, median: u64, spread_permille: u32) -> u64 {
        // Sum of four uniform draws gives an approximately normal value in −2..=2 (scaled).
        let mut acc: i64 = 0;
        for _ in 0..4 {
            acc += self.range_i64(-500, 500);
        }
        // acc in −2000..=2000, i.e. x in −2.0..=2.0 with resolution 1/1000.
        let factor = u64::from(spread_permille.max(1000));
        let mut value = u128::from(median.max(1));
        let steps = acc.unsigned_abs() / 250; // quarter-steps
        let quarter = quarter_root(factor);
        for _ in 0..steps {
            if acc >= 0 {
                value = value.saturating_mul(u128::from(quarter)) / 1000;
            } else {
                value = value.saturating_mul(1000) / u128::from(quarter.max(1));
            }
        }
        // Fine jitter of ±quarter step so sizes are not quantised.
        let jitter = self.range_i64(-120, 120);
        let jittered = (value as i128).saturating_mul(1000 + i128::from(jitter)) / 1000;
        u64::try_from(jittered.max(1)).unwrap_or(u64::MAX)
    }
}

/// Fourth root of a per-mille factor, in per-mille (integer Newton iteration).
fn quarter_root(factor_permille: u64) -> u64 {
    // Find r with (r/1000)^4 ≈ factor/1000 by bisection over 1000..=factor.
    let target = u128::from(factor_permille) * 1_000_000_000; // factor/1000 * 1000^4
    let (mut lo, mut hi) = (1000u128, u128::from(factor_permille.max(1000)));
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if mid.saturating_pow(4) <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    u64::try_from(lo).unwrap_or(1000)
}

const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_are_stable_and_distinct() {
        let a: Vec<u64> = (0..4)
            .map(|_| Seed(7).stream("people").next_u64())
            .collect();
        assert!(a.windows(2).all(|w| w[0] == w[1]));
        let mut p = Seed(7).stream("people");
        let mut h = Seed(7).stream("hosts");
        assert_ne!(p.next_u64(), h.next_u64());
        let mut other = Seed(8).stream("people");
        assert_ne!(Seed(7).stream("people").next_u64(), other.next_u64());
    }

    #[test]
    fn bounded_draws_stay_in_range() {
        let mut r = Seed(1).stream("t");
        for _ in 0..10_000 {
            assert!(r.below(7) < 7);
            let v = r.range_i64(-3, 3);
            assert!((-3..=3).contains(&v));
        }
        assert_eq!(r.below(0), 0);
        assert_eq!(r.weighted(&[0, 0]), None);
        assert_eq!(r.weighted(&[0, 5]), Some(1));
        let s = r.sample_indices(10, 4);
        assert_eq!(s.len(), 4);
        assert!(s.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(r.hex(5).len(), 10);
        let full = r.range_i64(i64::MIN, i64::MAX);
        let _ = full;
    }

    #[test]
    fn log_spread_is_centred() {
        let mut r = Seed(3).stream("sizes");
        let mut values: Vec<u64> = (0..2001).map(|_| r.log_spread(100_000, 4000)).collect();
        values.sort_unstable();
        let median = values[1000];
        assert!((50_000..200_000).contains(&median), "median {median}");
        assert!(values[0] < values[2000]);
    }

    #[test]
    fn quarter_root_of_sixteen() {
        assert_eq!(quarter_root(16_000), 2000);
        assert_eq!(quarter_root(1000), 1000);
    }
}
