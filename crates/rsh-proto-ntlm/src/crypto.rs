//! Cryptographic primitives of MS-NLMP §3.3–3.4 and §6: NTOWF/LMOWF, DESL, HMAC-MD5, RC4,
//! CRC-32 and FILETIME conversion.

use std::time::{SystemTime, UNIX_EPOCH};

use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use md4::{Digest, Md4};
use md5::Md5;

use crate::wire::{to_oem, to_utf16le};

/// MD4 of `data`.
pub fn md4(data: &[u8]) -> [u8; 16] {
    Md4::digest(data).into()
}

/// MD5 of the concatenation of `parts`.
pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HMAC-MD5 keyed with `key` over the concatenation of `parts`.
pub fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    // HMAC accepts keys of any length; the error branch is unreachable but handled without
    // panicking.
    let Ok(mut mac) = <Hmac<Md5> as KeyInit>::new_from_slice(key) else {
        return [0u8; 16];
    };
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Expands a 56-bit key to the 64-bit DES key layout (parity bits left clear; DES ignores
/// them).
fn des_key_from_7(k: &[u8; 7]) -> [u8; 8] {
    [
        k[0] & 0xfe,
        (k[0] << 7) | (k[1] >> 1),
        (k[1] << 6) | (k[2] >> 2),
        (k[2] << 5) | (k[3] >> 3),
        (k[3] << 4) | (k[4] >> 4),
        (k[4] << 3) | (k[5] >> 5),
        (k[5] << 2) | (k[6] >> 6),
        k[6] << 1,
    ]
}

/// DES-ECB encryption of one block with a 7-byte key.
pub fn des7(key: &[u8; 7], block: &[u8; 8]) -> [u8; 8] {
    let k8 = des_key_from_7(key);
    let Ok(cipher) = Des::new_from_slice(&k8) else {
        return [0u8; 8];
    };
    let mut b = des::cipher::Block::<Des>::from(*block);
    cipher.encrypt_block(&mut b);
    b.into()
}

/// `DESL(K, D)` of MS-NLMP §6: three DES encryptions of `data` under a 16-byte key.
pub fn desl(key: &[u8; 16], data: &[u8; 8]) -> [u8; 24] {
    let mut k1 = [0u8; 7];
    let mut k2 = [0u8; 7];
    let mut k3 = [0u8; 7];
    k1.copy_from_slice(&key[0..7]);
    k2.copy_from_slice(&key[7..14]);
    k3[0..2].copy_from_slice(&key[14..16]);
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&des7(&k1, data));
    out[8..16].copy_from_slice(&des7(&k2, data));
    out[16..24].copy_from_slice(&des7(&k3, data));
    out
}

/// `NTOWFv1(Passwd)`: MD4 of the UTF-16LE password (the "NT hash").
pub fn nt_hash(password: &str) -> [u8; 16] {
    md4(&to_utf16le(password))
}

/// `LMOWFv1(Passwd)`: the LAN Manager hash (upper-cased OEM password, 14 bytes, DES of
/// `KGS!@#$%`).
pub fn lm_hash(password: &str) -> [u8; 16] {
    const MAGIC: &[u8; 8] = b"KGS!@#$%";
    let upper = to_oem(&password.to_uppercase());
    let mut p = [0u8; 14];
    for (dst, src) in p.iter_mut().zip(upper.iter()) {
        *dst = *src;
    }
    let mut k1 = [0u8; 7];
    let mut k2 = [0u8; 7];
    k1.copy_from_slice(&p[0..7]);
    k2.copy_from_slice(&p[7..14]);
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&des7(&k1, MAGIC));
    out[8..16].copy_from_slice(&des7(&k2, MAGIC));
    out
}

/// Upper-cases a user name the way Windows does for NTOWFv2: one-to-one character mapping,
/// characters whose upper case expands to several characters are kept as is.
pub fn upcase_user(user: &str) -> String {
    user.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// `NTOWFv2(Passwd, User, UserDom)` from an NT hash.
pub fn ntowf_v2(nt_hash: &[u8; 16], user: &str, domain: &str) -> [u8; 16] {
    let mut identity = upcase_user(user);
    identity.push_str(domain);
    hmac_md5(nt_hash, &[&to_utf16le(&identity)])
}

/// RC4 stream cipher with persistent state (`RC4Init` / `RC4` of MS-NLMP).
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl std::fmt::Debug for Rc4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rc4(..)")
    }
}

impl Rc4 {
    /// Initialises the key schedule. An empty key is treated as a single zero byte.
    pub fn new(key: &[u8]) -> Self {
        let key: &[u8] = if key.is_empty() { &[0] } else { key };
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256usize {
            let k = key.get(i % key.len()).copied().unwrap_or(0);
            j = j.wrapping_add(s[i]).wrapping_add(k);
            s.swap(i, usize::from(j));
        }
        Self { s, i: 0, j: 0 }
    }

    /// Encrypts or decrypts `data` in place, advancing the stream.
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let idx = self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]);
            *byte ^= self.s[usize::from(idx)];
        }
    }
}

/// `RC4K(K, D)`: one-shot RC4.
pub fn rc4k(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    Rc4::new(key).apply(&mut out);
    out
}

/// CRC-32 (IEEE 802.3, reflected, as used by NTLMv1 message signatures).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// 100-nanosecond intervals between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// Windows FILETIME of `t` (saturating; times before 1970 map to the Unix epoch).
pub fn filetime(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let ticks = d
        .as_secs()
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(d.subsec_nanos() / 100));
    ticks.saturating_add(FILETIME_UNIX_EPOCH)
}

/// Unix seconds of a FILETIME (`None` before 1970).
pub fn filetime_to_unix(ft: u64) -> Option<u64> {
    ft.checked_sub(FILETIME_UNIX_EPOCH).map(|t| t / 10_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{hex, unhex};

    #[test]
    fn rc4_known_answer() {
        // RFC 6229 keystream for the 40-bit key 0102030405, first 16 bytes.
        let ks = rc4k(&[1, 2, 3, 4, 5], &[0u8; 16]);
        assert_eq!(hex(&ks), "b2396305f03dc027ccc3524a0a1118a8");
    }

    #[test]
    fn crc32_known_answer() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn md4_and_hmac_known_answers() {
        // RFC 1320 and RFC 2202.
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(&hmac_md5(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn des_known_answer() {
        // Classic DES test: key 133457799BBCDFF1, plaintext 0123456789ABCDEF.
        // The 56 significant bits of that key, packed: 7 bytes.
        let k8 = unhex("133457799BBCDFF1").unwrap();
        let mut bits = 0u64;
        for b in &k8 {
            bits = (bits << 7) | u64::from(b >> 1);
        }
        let k7: [u8; 7] = bits.to_be_bytes()[1..8].try_into().unwrap();
        let pt: [u8; 8] = unhex("0123456789ABCDEF").unwrap().try_into().unwrap();
        assert_eq!(hex(&des7(&k7, &pt)), "85e813540f0ab405");
    }

    #[test]
    fn filetime_roundtrip() {
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_767_225_600);
        assert_eq!(filetime_to_unix(filetime(t)), Some(1_767_225_600));
        assert_eq!(filetime(UNIX_EPOCH), FILETIME_UNIX_EPOCH);
    }

    #[test]
    fn upcase_keeps_expanding_chars() {
        assert_eq!(upcase_user("user\u{df}é"), "USER\u{df}É");
    }
}
