//! Stable, deterministic hashing.
//!
//! * Identifiers (templates, families, routes) use SHA-256: they are stable across platforms
//!   and Rust versions, and an attacker cannot craft a request whose template collides with a
//!   scanner's to hide in its candidate.
//! * Sketches (MinHash, HyperLogLog, Count-Min) use a fast non-cryptographic hash (FNV-1a
//!   followed by the SplitMix64 finaliser) with fixed seeds, so they are reproducible.

use sha2::{Digest, Sha256};

/// `prefix` followed by 16 hex digits of SHA-256 over the length-prefixed `parts`.
pub fn stable_id(prefix: &str, parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    let d: [u8; 32] = h.finalize().into();
    let mut out = String::with_capacity(prefix.len() + 16);
    out.push_str(prefix);
    for b in d.iter().take(8) {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

const HEX: [u8; 16] = *b"0123456789abcdef";

/// SplitMix64 finaliser: a bijective 64-bit mixer.
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// FNV-1a over `bytes`, seeded, then mixed.
pub fn hash64(bytes: &[u8], seed: u64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ mix64(seed);
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix64(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_stable_and_length_prefixed() {
        let a = stable_id("t1-", &[b"ab", b"c"]);
        let b = stable_id("t1-", &[b"a", b"bc"]);
        assert_ne!(a, b);
        assert_eq!(a.len(), 3 + 16);
        // Pinned value: changing the hashing scheme changes every template id.
        assert_eq!(stable_id("x-", &[]), "x-e3b0c44298fc1c14");
    }

    #[test]
    fn hash64_is_deterministic_and_seeded() {
        assert_eq!(hash64(b"abc", 1), hash64(b"abc", 1));
        assert_ne!(hash64(b"abc", 1), hash64(b"abc", 2));
        assert_ne!(hash64(b"abc", 1), hash64(b"abd", 1));
    }
}
