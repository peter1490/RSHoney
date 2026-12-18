//! UMAC (RFC 4418) as OpenSSH runs it for `umac-64@openssh.com` and `umac-128@openssh.com`
//! and their `-etm@openssh.com` forms: a 16-byte AES-128 key, the packet sequence number as an
//! 8-byte big-endian nonce, an 8- or 16-byte tag. Written here because no pure-Rust crate
//! offers it.
//!
//! Only the 64-bit polynomial of the second hash layer is implemented. It covers messages up
//! to 16 MiB, far above the largest packet the engine accepts; longer messages get no tag.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use zeroize::Zeroizing;

/// Bytes of message per first-layer (NH) chunk, and bytes of NH key per stream.
const L1_KEY_LEN: usize = 1024;
/// 2^36 - 5.
const P36: u64 = (1 << 36) - 5;
/// 2^64 - 59.
const P64: u64 = u64::MAX - 58;
/// Words at or above 2^64 - 2^32 are split by the polynomial hash.
const MAX_WORD_RANGE: u64 = 0xFFFF_FFFF_0000_0000;
/// 2^17 bytes of first-layer output: the limit of the 64-bit polynomial.
const MAX_MESSAGE: usize = (1 << 14) * L1_KEY_LEN;

/// A UMAC key schedule for one tag length.
pub(crate) struct Umac {
    tag_len: usize,
    /// NH key words, `256 + 4 × (streams − 1)`; stream `i` uses words `4i ..`.
    l1_key: Zeroizing<Vec<u32>>,
    /// Second-layer key per stream, masked to its domain.
    l2_key: Zeroizing<Vec<u64>>,
    /// Third-layer keys per stream (the last four of eight, reduced mod 2^36 − 5; the first
    /// four multiply the zero high half of the second layer's output).
    l3_key1: Zeroizing<Vec<[u64; 4]>>,
    /// Third-layer translation per stream.
    l3_key2: Zeroizing<Vec<u32>>,
    /// The pad generator, keyed with `KDF(K, 0, 16)`.
    pdf: aes::Aes128,
}

/// `KDF(K, index, len)`: AES-128 in counter mode on `index (8 bytes) ‖ counter (8 bytes)`.
fn kdf(cipher: &aes::Aes128, index: u8, len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len.saturating_add(16)));
    let mut counter: u64 = 1;
    while out.len() < len {
        let mut block = [0u8; 16];
        block[7] = index;
        block[8..].copy_from_slice(&counter.to_be_bytes());
        let mut b = aes::Block::from(block);
        cipher.encrypt_block(&mut b);
        out.extend_from_slice(b.as_slice());
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn be_u32(b: &[u8]) -> u32 {
    b.try_into().map(u32::from_be_bytes).unwrap_or(0)
}

fn be_u64(b: &[u8]) -> u64 {
    b.try_into().map(u64::from_be_bytes).unwrap_or(0)
}

impl Umac {
    /// A key schedule for tags of `tag_len` bytes (4, 8, 12 or 16), from a 16-byte key.
    pub(crate) fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        if !matches!(tag_len, 4 | 8 | 12 | 16) {
            return None;
        }
        let streams = tag_len / 4;
        let k = aes::Aes128::new_from_slice(key).ok()?;
        let l1 = kdf(&k, 1, L1_KEY_LEN + 16 * (streams - 1));
        let l1_key = Zeroizing::new(l1.chunks_exact(4).map(be_u32).collect());
        let l2 = kdf(&k, 2, 24 * streams);
        let l2_key = Zeroizing::new(
            l2.chunks_exact(24)
                .map(|c| be_u64(c.get(..8).unwrap_or_default()) & 0x01FF_FFFF_01FF_FFFF)
                .collect(),
        );
        let l3 = kdf(&k, 3, 64 * streams);
        let l3_key1 = Zeroizing::new(
            l3.chunks_exact(64)
                .map(|c| {
                    let mut keys = [0u64; 4];
                    for (j, k) in keys.iter_mut().enumerate() {
                        let at = 32 + 8 * j;
                        *k = be_u64(c.get(at..at + 8).unwrap_or_default()) % P36;
                    }
                    keys
                })
                .collect(),
        );
        let l3_key2 = Zeroizing::new(
            kdf(&k, 4, 4 * streams)
                .chunks_exact(4)
                .map(be_u32)
                .collect(),
        );
        let pdf = aes::Aes128::new_from_slice(&kdf(&k, 0, 16)).ok()?;
        Some(Self {
            tag_len,
            l1_key,
            l2_key,
            l3_key1,
            l3_key2,
            pdf,
        })
    }

    /// The tag of the concatenation of `parts` under `nonce` (`None` above 16 MiB).
    pub(crate) fn tag(&self, nonce: u64, parts: &[&[u8]]) -> Option<Vec<u8>> {
        let message = Zeroizing::new(parts.concat());
        if message.len() > MAX_MESSAGE {
            return None;
        }
        let mut tag = self.uhash(&message);
        let pad = self.pad(nonce);
        for (t, p) in tag.iter_mut().zip(pad.iter()) {
            *t ^= p;
        }
        Some(tag)
    }

    /// `PDF(K, nonce, tag_len)`: for 4- and 8-byte tags the nonce's low bits select a part
    /// of the enciphered block and are cleared before enciphering.
    fn pad(&self, nonce: u64) -> Vec<u8> {
        let parts = (16 / self.tag_len) as u64;
        let (index, nonce) = if self.tag_len <= 8 {
            (nonce % parts, nonce - nonce % parts)
        } else {
            (0, nonce)
        };
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&nonce.to_be_bytes());
        let mut b = aes::Block::from(block);
        self.pdf.encrypt_block(&mut b);
        let start = (index as usize) * self.tag_len;
        b.as_slice()
            .get(start..start + self.tag_len)
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }

    /// `UHASH`: per stream, NH chunks, then the polynomial (messages over 1024 bytes), then
    /// the inner product.
    fn uhash(&self, m: &[u8]) -> Vec<u8> {
        let streams = self.tag_len / 4;
        let mut out = Vec::with_capacity(self.tag_len);
        for i in 0..streams {
            let key = self.l1_key.get(4 * i..4 * i + 256).unwrap_or_default();
            let chunks = l1_hash(key, m);
            let b = if m.len() <= L1_KEY_LEN {
                chunks.first().copied().unwrap_or(0)
            } else {
                poly64(self.l2_key.get(i).copied().unwrap_or(0), &chunks)
            };
            let k1 = self.l3_key1.get(i).copied().unwrap_or_default();
            let k2 = self.l3_key2.get(i).copied().unwrap_or(0);
            out.extend_from_slice(&l3_hash(&k1, k2, b).to_be_bytes());
        }
        out
    }
}

/// `L1-HASH`: one NH value plus the chunk's bit length per 1024-byte chunk (at least one).
fn l1_hash(key: &[u32], m: &[u8]) -> Vec<u64> {
    let mut out = Vec::with_capacity(m.len() / L1_KEY_LEN + 1);
    let mut chunks: Vec<&[u8]> = m.chunks(L1_KEY_LEN).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    for chunk in chunks {
        let bits = (chunk.len() as u64) * 8;
        // Zero padding to a positive multiple of 32 bytes; words are little-endian.
        let padded_len = chunk.len().div_ceil(32).max(1) * 32;
        let mut words = Vec::with_capacity(padded_len / 4);
        let mut buf = [0u8; 4];
        for w in 0..padded_len / 4 {
            for (j, b) in buf.iter_mut().enumerate() {
                *b = chunk.get(4 * w + j).copied().unwrap_or(0);
            }
            words.push(u32::from_le_bytes(buf));
        }
        out.push(nh(key, &words).wrapping_add(bits));
    }
    out
}

/// `NH`: sum of products of word pairs four apart, words and key added mod 2^32.
fn nh(key: &[u32], words: &[u32]) -> u64 {
    let mut y: u64 = 0;
    for (block, w) in words.chunks_exact(8).enumerate() {
        let Some(k) = key.get(8 * block..8 * block + 8) else {
            break;
        };
        for l in 0..4 {
            let (Some(a), Some(b), Some(ka), Some(kb)) =
                (w.get(l), w.get(l + 4), k.get(l), k.get(l + 4))
            else {
                continue;
            };
            let x = u64::from(a.wrapping_add(*ka));
            let z = u64::from(b.wrapping_add(*kb));
            y = y.wrapping_add(x.wrapping_mul(z));
        }
    }
    y
}

/// `POLY(64, 2^64 − 2^32, k, M)` modulo 2^64 − 59.
fn poly64(k: u64, words: &[u64]) -> u64 {
    let p = u128::from(P64);
    let k = u128::from(k);
    let mut y: u128 = 1;
    for &m in words {
        if m >= MAX_WORD_RANGE {
            y = (k * y + u128::from(P64 - 1)) % p;
            y = (k * y + u128::from(m - 59)) % p;
        } else {
            y = (k * y + u128::from(m)) % p;
        }
    }
    u64::try_from(y).unwrap_or(0)
}

/// `L3-HASH` of `0^64 ‖ b`: inner product of its 16-bit pieces mod 2^36 − 5, low 32 bits,
/// translated.
fn l3_hash(k1: &[u64; 4], k2: u32, b: u64) -> u32 {
    let mut y: u64 = 0;
    for (j, k) in k1.iter().enumerate() {
        let m = (b >> (48 - 16 * j)) & 0xFFFF;
        y += m * k;
    }
    ((y % P36) as u32) ^ k2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02X}")).collect()
    }

    /// RFC 4418 section 5: key "abcdefghijklmnop", nonce "bcdefghi". The 2^25-byte message
    /// needs the 128-bit polynomial, which is not implemented.
    #[test]
    fn rfc4418_test_vectors() {
        let key = b"abcdefghijklmnop";
        let nonce = u64::from_be_bytes(*b"bcdefghi");
        let a = |n: usize| vec![b'a'; n];
        let abc = |n: usize| b"abc".repeat(n);
        let cases: [(Vec<u8>, &str, &str, &str); 7] = [
            (
                Vec::new(),
                "113145FB",
                "6E155FAD26900BE1",
                "32FEDB100C79AD58F07FF764",
            ),
            (
                a(3),
                "3B91D102",
                "44B5CB542F220104",
                "185E4FE905CBA7BD85E4C2DC",
            ),
            (
                a(1 << 10),
                "599B350B",
                "26BF2F5D60118BD9",
                "7A54ABE04AF82D60FB298C3C",
            ),
            (
                a(1 << 15),
                "58DCF532",
                "27F8EF643B0D118D",
                "7B136BD911E4B734286EF2BE",
            ),
            (
                a(1 << 20),
                "DB6364D1",
                "A4477E87E9F55853",
                "F8ACFA3AC31CFEEA047F7B11",
            ),
            (
                abc(1),
                "ABF3A3A0",
                "D4D7B9F6BD4FBFCF",
                "883C3D4B97A61976FFCF2323",
            ),
            (
                abc(500),
                "ABEB3C8B",
                "D4CF26DDEFD5C01A",
                "8824A260C53C66A36C9260A6",
            ),
        ];
        let u32_ = Umac::new(key, 4).expect("umac-32");
        let u64_ = Umac::new(key, 8).expect("umac-64");
        let u96 = Umac::new(key, 12).expect("umac-96");
        for (m, t32, t64, t96) in &cases {
            let len = m.len();
            assert_eq!(
                hex(&u32_.tag(nonce, &[m]).expect("tag")),
                *t32,
                "UMAC-32, {len} bytes"
            );
            assert_eq!(
                hex(&u64_.tag(nonce, &[m]).expect("tag")),
                *t64,
                "UMAC-64, {len} bytes"
            );
            assert_eq!(
                hex(&u96.tag(nonce, &[m]).expect("tag")),
                *t96,
                "UMAC-96, {len} bytes"
            );
        }
    }

    #[test]
    fn parts_are_concatenated() {
        let u = Umac::new(&[7u8; 16], 16).expect("umac-128");
        let m: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let whole = u.tag(42, &[&m]).expect("tag");
        let (x, y) = m.split_at(1234);
        assert_eq!(u.tag(42, &[x, y]), Some(whole.clone()));
        assert_ne!(u.tag(43, &[&m]), Some(whole));
    }

    #[test]
    fn bad_parameters_are_refused() {
        assert!(Umac::new(&[0u8; 15], 8).is_none());
        assert!(Umac::new(&[0u8; 16], 10).is_none());
    }
}
