//! Behaviour sketches: an ordered sequence reduced to a MinHash signature over k-shingles,
//! plus a log-scale histogram of inter-arrival times.
//!
//! Similar sequences have similar signatures (the share of equal signature rows estimates the
//! Jaccard similarity of their shingle sets). Signatures are cut into bands; two sources that
//! share a band are candidate pairs (locality-sensitive hashing), and the number of sources
//! sharing a band is the population used to discount common behaviour.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::evidence::Value;
use crate::ids::{ValueDigest, mix64};

/// Number of timing buckets: bucket `i` holds gaps in `[2^(i-1), 2^i)` ms; the last bucket
/// holds everything longer.
pub const TIMING_BUCKETS: usize = 24;

/// Parameters of a sketch. Two sketches are comparable only when their parameters match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SketchParams {
    /// Signature length.
    pub num_hashes: u16,
    /// Shingle length (elements per shingle).
    pub shingle: u8,
    /// Longest sequence considered; later elements are ignored.
    pub max_sequence_len: u32,
    /// Shortest sequence worth sketching (short sequences are generic).
    pub min_sequence_len: u32,
    /// Fewest inter-arrival samples for a timing shape.
    pub min_timing_samples: u32,
}

/// A behaviour sketch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviourSketch {
    /// MinHash signature.
    pub hashes: Vec<u64>,
    /// Inter-arrival histogram in thousandths (sums to about 1000), if enough samples.
    pub timing: Option<Vec<u16>>,
    /// Number of sequence elements that were sketched.
    pub length: u32,
    /// Shingle length used.
    pub shingle: u8,
}

fn element_hash(v: &Value) -> u64 {
    let full: [u8; 32] = Sha256::digest(v.as_bytes()).into();
    let mut b = [0u8; 8];
    b.copy_from_slice(&full[..8]);
    u64::from_le_bytes(b)
}

fn timing_bucket(ms: u64) -> usize {
    if ms == 0 {
        return 0;
    }
    let bits = 64usize.saturating_sub(ms.leading_zeros() as usize);
    bits.min(TIMING_BUCKETS - 1)
}

impl BehaviourSketch {
    /// Builds a sketch, or `None` when the sequence is shorter than `min_sequence_len`.
    /// Work is bounded by `max_sequence_len` and `num_hashes`.
    pub fn build(sequence: &[Value], inter_arrival_ms: &[u64], p: &SketchParams) -> Option<Self> {
        let max_len = usize::try_from(p.max_sequence_len).unwrap_or(usize::MAX);
        let seq = sequence
            .get(..sequence.len().min(max_len))
            .unwrap_or(sequence);
        let min_len = usize::try_from(p.min_sequence_len).unwrap_or(usize::MAX);
        if seq.len() < min_len.max(1) || p.num_hashes == 0 {
            return None;
        }
        let elems: Vec<u64> = seq.iter().map(element_hash).collect();
        let k = usize::from(p.shingle.max(1)).min(elems.len());
        let mut shingles: Vec<u64> = elems
            .windows(k)
            .map(|w| {
                w.iter().fold(0x5348_494E_474C_4553u64, |h, &e| {
                    mix64(h.wrapping_mul(0x100_0000_01B3) ^ e)
                })
            })
            .collect();
        shingles.sort_unstable();
        shingles.dedup();
        let hashes = (0..u64::from(p.num_hashes))
            .map(|i| {
                let seed = mix64(i ^ 0xB5AD_4ECE_DA1C_E2A9);
                shingles
                    .iter()
                    .map(|&s| mix64(s ^ seed))
                    .min()
                    .unwrap_or(u64::MAX)
            })
            .collect();
        let samples = inter_arrival_ms
            .get(..inter_arrival_ms.len().min(max_len))
            .unwrap_or(&[]);
        let min_samples = usize::try_from(p.min_timing_samples).unwrap_or(usize::MAX);
        let timing = if samples.len() >= min_samples.max(1) {
            let mut counts = [0u64; TIMING_BUCKETS];
            for &ms in samples {
                if let Some(c) = counts.get_mut(timing_bucket(ms)) {
                    *c = c.saturating_add(1);
                }
            }
            let total = samples.len() as u64;
            Some(
                counts
                    .iter()
                    .map(|&c| u16::try_from(c.saturating_mul(1000) / total.max(1)).unwrap_or(1000))
                    .collect(),
            )
        } else {
            None
        };
        Some(Self {
            hashes,
            timing,
            length: u32::try_from(seq.len()).unwrap_or(u32::MAX),
            shingle: p.shingle.max(1),
        })
    }

    /// Estimated Jaccard similarity of the shingle sets, 0–1. Sketches with different
    /// parameters are not comparable and score 0.
    pub fn similarity(&self, other: &Self) -> f64 {
        if self.hashes.len() != other.hashes.len()
            || self.shingle != other.shingle
            || self.hashes.is_empty()
        {
            return 0.0;
        }
        let equal = self
            .hashes
            .iter()
            .zip(&other.hashes)
            .filter(|(a, b)| a == b)
            .count();
        equal as f64 / self.hashes.len() as f64
    }

    /// Histogram intersection of the timing shapes, 0–1, when both have one.
    pub fn timing_similarity(&self, other: &Self) -> Option<f64> {
        let (a, b) = (self.timing.as_ref()?, other.timing.as_ref()?);
        if a.len() != b.len() {
            return None;
        }
        let inter: u32 = a.iter().zip(b).map(|(&x, &y)| u32::from(x.min(y))).sum();
        Some((f64::from(inter) / 1000.0).clamp(0.0, 1.0))
    }

    /// Band digests: the signature cut into `bands` bands of equal width. Empty when the
    /// signature length is not a multiple of `bands`.
    pub fn bands(&self, bands: u16) -> Vec<ValueDigest> {
        let bands = usize::from(bands);
        if bands == 0 || self.hashes.is_empty() || !self.hashes.len().is_multiple_of(bands) {
            return Vec::new();
        }
        let rows = self.hashes.len() / bands;
        self.hashes
            .chunks(rows)
            .enumerate()
            .map(|(i, chunk)| {
                let mut buf = Vec::with_capacity(chunk.len().saturating_mul(8));
                for h in chunk {
                    buf.extend_from_slice(&h.to_le_bytes());
                }
                let idx = (i as u64).to_le_bytes();
                let shape = [self.shingle, 0, 0, 0];
                ValueDigest::of("behaviour_band", &[&idx, &shape, &buf])
            })
            .collect()
    }

    /// Per-position keys, one for each signature position (position and minimum). Their
    /// populations estimate how common each part of the behaviour is.
    pub fn hash_keys(&self) -> Vec<ValueDigest> {
        self.hashes
            .iter()
            .enumerate()
            .map(|(i, h)| hash_key(i, self.shingle, *h))
            .collect()
    }

    /// Digest identifying this sketch (signature and shingle length).
    pub fn digest(&self) -> ValueDigest {
        let mut buf = Vec::with_capacity(self.hashes.len().saturating_mul(8));
        for h in &self.hashes {
            buf.extend_from_slice(&h.to_le_bytes());
        }
        ValueDigest::of("behaviour", &[&[self.shingle], &buf])
    }
}

/// Key of signature position `i` holding minimum `h`. The minimum is already a uniform
/// 64-bit hash, so no further hashing is needed; the index key's kind separates domains.
pub(crate) fn hash_key(i: usize, shingle: u8, h: u64) -> ValueDigest {
    let pos = mix64(((i as u64) << 8) | u64::from(shingle));
    let mut b = [0u8; 16];
    let (lo, hi) = b.split_at_mut(8);
    lo.copy_from_slice(&h.to_le_bytes());
    hi.copy_from_slice(&pos.to_le_bytes());
    ValueDigest(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> SketchParams {
        SketchParams {
            num_hashes: 64,
            shingle: 2,
            max_sequence_len: 512,
            min_sequence_len: 3,
            min_timing_samples: 3,
        }
    }

    fn seq(items: &[&str]) -> Vec<Value> {
        items.iter().map(|s| Value::from(*s)).collect()
    }

    #[test]
    fn identical_sequences_match_and_order_matters() {
        let a = seq(&[
            "GET /",
            "GET /login",
            "POST /login",
            "GET /admin",
            "GET /cfg",
        ]);
        let mut b = a.clone();
        let s1 = BehaviourSketch::build(&a, &[], &params()).unwrap();
        let s2 = BehaviourSketch::build(&b, &[], &params()).unwrap();
        assert!((s1.similarity(&s2) - 1.0).abs() < f64::EPSILON);
        assert_eq!(s1.bands(8), s2.bands(8));
        b.reverse();
        let s3 = BehaviourSketch::build(&b, &[], &params()).unwrap();
        assert!(s1.similarity(&s3) < 0.3);
    }

    #[test]
    fn near_sequences_are_similar() {
        let base: Vec<String> = (0..40).map(|i| format!("GET /p{i}")).collect();
        let a: Vec<Value> = base.iter().map(|s| Value::from(s.as_str())).collect();
        let mut b = a.clone();
        b[20] = Value::from("GET /different");
        let s1 = BehaviourSketch::build(&a, &[], &params()).unwrap();
        let s2 = BehaviourSketch::build(&b, &[], &params()).unwrap();
        assert!(s1.similarity(&s2) > 0.8, "{}", s1.similarity(&s2));
    }

    #[test]
    fn short_sequences_are_not_sketched() {
        assert!(BehaviourSketch::build(&seq(&["a", "b"]), &[], &params()).is_none());
        assert!(BehaviourSketch::build(&[], &[], &params()).is_none());
    }

    #[test]
    fn timing_shapes() {
        let s = seq(&["a", "b", "c", "d"]);
        let fast = BehaviourSketch::build(&s, &[1, 2, 3], &params()).unwrap();
        let fast2 = BehaviourSketch::build(&s, &[1, 2, 3], &params()).unwrap();
        let slow = BehaviourSketch::build(&s, &[60_000, 90_000, 4_000_000], &params()).unwrap();
        let none = BehaviourSketch::build(&s, &[1], &params()).unwrap();
        assert!(fast.timing_similarity(&fast2).unwrap() > 0.99);
        assert!(fast.timing_similarity(&slow).unwrap() < 0.01);
        assert!(fast.timing_similarity(&none).is_none());
        assert_eq!(timing_bucket(u64::MAX), TIMING_BUCKETS - 1);
    }
}
