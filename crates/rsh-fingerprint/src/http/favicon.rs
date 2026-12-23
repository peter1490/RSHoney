//! Favicon hash as used by internet search engines (Shodan `http.favicon.hash`, FOFA
//! `icon_hash`).
//!
//! Convention implemented, exactly: `mmh3.hash(codecs.encode(favicon_bytes, "base64"))` in
//! Python 3, i.e.
//!
//! 1. standard Base64 (RFC 4648 alphabet, `=` padding) of the raw response body bytes;
//! 2. MIME-style line wrapping as done by Python's `base64.encodebytes`: the input is cut
//!    into 57-byte chunks, each encoded to at most 76 characters **followed by `\n`**
//!    (so the output always ends with `\n`, except for empty input which encodes to nothing);
//! 3. MurmurHash3 x86 32-bit, seed 0, over those Base64 bytes (newlines included);
//! 4. the result read as a **signed** 32-bit integer, written in decimal.

use base64::Engine as _;

use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::{md5_hex, sha256_hex};

/// MurmurHash3 x86 32-bit.
pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h1 = seed;
    let mut chunks = data.chunks_exact(4);
    for block in &mut chunks {
        let mut k1 = match block {
            [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => 0,
        };
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    let mut k1: u32 = 0;
    for (i, b) in tail.iter().enumerate().rev() {
        k1 ^= u32::from(*b) << (8 * (i as u32 & 3));
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h1 ^= k1;
    }
    // Length mod 2^32, as the reference C implementation's `int len`.
    h1 ^= (data.len() as u64 & 0xffff_ffff) as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

/// Python `base64.encodebytes`: Base64 in lines of at most 76 characters, each ending `\n`.
pub fn base64_encodebytes(data: &[u8]) -> Vec<u8> {
    let engine = &base64::engine::general_purpose::STANDARD;
    let mut out = Vec::with_capacity(data.len().saturating_mul(4) / 3 + data.len() / 57 + 4);
    for chunk in data.chunks(57) {
        out.extend_from_slice(engine.encode(chunk).as_bytes());
        out.push(b'\n');
    }
    out
}

/// The search-engine favicon hash (signed decimal convention, see module docs).
pub fn favicon_mmh3(favicon: &[u8]) -> i32 {
    murmur3_32(&base64_encodebytes(favicon), 0) as i32
}

/// Favicon fingerprint (details: `md5`, `sha256` of the raw bytes, `size`).
pub fn favicon_fingerprint(favicon: &[u8]) -> Fingerprint {
    Fingerprint::new(
        FingerprintKind::FaviconMmh3,
        favicon_mmh3(favicon).to_string(),
        None,
    )
    .with_detail("md5", md5_hex(favicon))
    .with_detail("sha256", sha256_hex(favicon))
    .with_detail("size", favicon.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur3_vectors() {
        // Values cross-checked against the Python `mmh3` package (`mmh3.hash`, which is
        // MurmurHash3 x86 32-bit); "foo" is also the example in the mmh3 README.
        assert_eq!(murmur3_32(b"foo", 0) as i32, -156_908_512);
        assert_eq!(murmur3_32(b"foo", 42) as i32, -1_322_301_282);
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"", 1), 1_364_076_727);
        assert_eq!(murmur3_32(b"Hello, world!", 0x9747_b28c), 612_912_314);
        assert_eq!(
            murmur3_32(b"The quick brown fox jumps over the lazy dog", 0x9747_b28c),
            799_549_133
        );
        assert_eq!(murmur3_32(b"aaaa", 0x9747_b28c), 1_519_878_282);
        assert_eq!(murmur3_32(&[0, 0, 0, 0], 0), 593_689_054);
        assert_eq!(murmur3_32(b"abc", 0), 3_017_643_002);
        assert_eq!(murmur3_32(b"abcd", 0), 1_139_631_978);
        assert_eq!(murmur3_32(b"abcde", 0), 3_902_511_862);
    }

    /// SMHasher's verification of MurmurHash3 x86_32, the reference author's own check:
    /// the keys `0..n` hashed with seed `256 - n`, then those hashes hashed together.
    #[test]
    fn murmur3_smhasher_verification_value() {
        let key: Vec<u8> = (0..=255).collect();
        let hashes: Vec<u8> = (0..256usize)
            .flat_map(|n| murmur3_32(&key[..n], 256 - n as u32).to_le_bytes())
            .collect();
        assert_eq!(murmur3_32(&hashes, 0), 0xb0f5_7ee3);
    }

    #[test]
    fn favicon_convention() {
        // Expected values computed with Python 3: mmh3.hash(codecs.encode(data, "base64")).
        let data: Vec<u8> = (0..200u32).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        let enc = base64_encodebytes(&data);
        assert_eq!(enc.len(), 272);
        assert_eq!(enc.iter().filter(|b| **b == b'\n').count(), 4);
        assert_eq!(favicon_mmh3(&data), 2_016_240_133);
        let data57: Vec<u8> = (0..57u8).collect();
        assert!(base64_encodebytes(&data57).ends_with(b"c4\n"));
        assert_eq!(favicon_mmh3(&data57), 459_585_070);
        assert_eq!(favicon_mmh3(b""), 0);
        assert!(base64_encodebytes(b"").is_empty());
    }
}
