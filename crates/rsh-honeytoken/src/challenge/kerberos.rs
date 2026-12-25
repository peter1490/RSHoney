//! Kerberos encrypted-timestamp pre-authentication: the client proves a password by sending
//! a timestamp encrypted under the key derived from it, so the integrity check of that
//! message verifies a candidate. Supported: `aes128-cts-hmac-sha1-96` and
//! `aes256-cts-hmac-sha1-96` (RFC 3961, RFC 3962), `aes128-cts-hmac-sha256-128` and
//! `aes256-cts-hmac-sha384-192` (RFC 8009), and `rc4-hmac` (RFC 4757).
//!
//! The capture holds the salt and the cipher text, not the string-to-key parameters: an AES
//! type is computed with its default iteration count and with the counts the caller adds (a
//! decoy KDC that announces its own). FAST encrypted challenges also involve the armor key
//! and cannot be verified from the capture.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use md4::Md4;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

use super::{ct_eq, utf16le};

/// Largest iteration count computed.
const MAX_ITERATIONS: u32 = 1_000_000;
/// Most iteration counts added to the default one.
const MAX_EXTRA_COUNTS: usize = 4;
/// Longest cipher text examined: an encrypted timestamp is well under this.
const MAX_CIPHER: usize = 4096;
/// Key usage of the AS-REQ encrypted timestamp.
const USAGE: u32 = 1;
const BLOCK: usize = 16;

enum Aes {
    Small(Box<Aes128>),
    Large(Box<Aes256>),
}

impl Aes {
    fn new(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .ok()
                .map(|c| Self::Small(Box::new(c))),
            32 => Aes256::new_from_slice(key)
                .ok()
                .map(|c| Self::Large(Box::new(c))),
            _ => None,
        }
    }

    fn encrypt(&self, block: [u8; BLOCK]) -> [u8; BLOCK] {
        let mut b = block.into();
        match self {
            Self::Small(c) => c.encrypt_block(&mut b),
            Self::Large(c) => c.encrypt_block(&mut b),
        }
        b.into()
    }

    fn decrypt(&self, block: [u8; BLOCK]) -> [u8; BLOCK] {
        let mut b = block.into();
        match self {
            Self::Small(c) => c.decrypt_block(&mut b),
            Self::Large(c) => c.decrypt_block(&mut b),
        }
        b.into()
    }
}

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// The n-fold of RFC 3961 section 5.1: copies of the input, each rotated 13 bits further,
/// added in output-sized pieces with end-around carry.
fn nfold(input: &[u8]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    let (len, bits) = (input.len(), input.len() * 8);
    if len == 0 {
        return out;
    }
    let total = len * BLOCK / gcd(len, BLOCK);
    let at = |i: usize| u32::from(input.get(i % len).copied().unwrap_or(0));
    let mut carry = 0u32;
    for i in (0..total).rev() {
        let top = (bits - 1 + (bits + 13) * (i / len) + ((len - i % len) << 3)) % bits;
        let pair = (at(len - 1 - (top >> 3)) << 8) | at(len - (top >> 3));
        carry += (pair >> ((top & 7) + 1)) & 0xff;
        if let Some(slot) = out.get_mut(i % BLOCK) {
            carry += u32::from(*slot);
            *slot = (carry & 0xff) as u8;
        }
        carry >>= 8;
    }
    while carry > 0 {
        for slot in out.iter_mut().rev() {
            carry += u32::from(*slot);
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
        }
    }
    out
}

/// `DK(key, constant)` of RFC 3961, for AES (where the random bits are the key).
fn derive(key: &[u8], constant: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes::new(key)?;
    let mut block = nfold(constant);
    let mut out = Vec::with_capacity(key.len() + BLOCK);
    while out.len() < key.len() {
        block = cipher.encrypt(block);
        out.extend_from_slice(&block);
    }
    out.truncate(key.len());
    Some(out)
}

fn whole(bytes: &[u8]) -> Option<[u8; BLOCK]> {
    bytes.try_into().ok()
}

/// CBC with ciphertext stealing (the CS3 ordering of RFC 3962), initial vector zero.
fn cts_decrypt(cipher: &Aes, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < BLOCK {
        return None;
    }
    if data.len() == BLOCK {
        return Some(cipher.decrypt(whole(data)?).to_vec());
    }
    // Everything before the last two blocks is plain CBC.
    let blocks = data.len().div_ceil(BLOCK);
    let plain_cbc = (blocks - 2) * BLOCK;
    let (head, tail) = data.split_at(plain_cbc);
    let mut previous = [0u8; BLOCK];
    let mut out = Vec::with_capacity(data.len());
    for block in head.chunks_exact(BLOCK) {
        let block = whole(block)?;
        out.extend(
            cipher
                .decrypt(block)
                .iter()
                .zip(previous)
                .map(|(a, b)| a ^ b),
        );
        previous = block;
    }
    let (swapped, stolen) = tail.split_at_checked(BLOCK)?;
    let mixed = cipher.decrypt(whole(swapped)?);
    let mut second_last = mixed;
    second_last.get_mut(..stolen.len())?.copy_from_slice(stolen);
    out.extend(
        cipher
            .decrypt(second_last)
            .iter()
            .zip(previous)
            .map(|(a, b)| a ^ b),
    );
    out.extend(mixed.iter().zip(stolen).map(|(a, b)| a ^ b));
    Some(out)
}

/// The default iteration count of an AES encryption type (RFC 3962 section 4, RFC 8009
/// section 4).
fn default_iterations(etype: &str) -> Option<u32> {
    match etype {
        "aes128-cts-hmac-sha1-96" | "aes256-cts-hmac-sha1-96" => Some(4096),
        "aes128-cts-hmac-sha256-128" | "aes256-cts-hmac-sha384-192" => Some(32_768),
        _ => None,
    }
}

/// The iteration counts one candidate is derived with: the default of `etype`, then the
/// usable ones of `extra`. Empty for a type without a derivation.
pub(super) fn counts(etype: &str, extra: &[u32]) -> Vec<u32> {
    let Some(default) = default_iterations(etype) else {
        return Vec::new();
    };
    let mut out = vec![default];
    for n in extra {
        if out.len() <= MAX_EXTRA_COUNTS && (1..=MAX_ITERATIONS).contains(n) && !out.contains(n) {
            out.push(*n);
        }
    }
    out
}

/// `KDF-HMAC-SHA2(key, label, k)` of RFC 8009 section 3, without context.
fn kdf<M: Mac + hmac::KeyInit>(key: &[u8], label: &[u8], size: usize) -> Option<Vec<u8>> {
    let bits = u32::try_from(size.checked_mul(8)?).ok()?;
    let mut m = <M as hmac::KeyInit>::new_from_slice(key).ok()?;
    m.update(&1u32.to_be_bytes());
    m.update(label);
    m.update(&[0]);
    m.update(&bits.to_be_bytes());
    m.finalize().into_bytes().get(..size).map(<[u8]>::to_vec)
}

/// Whether an RFC 8009 message passes its integrity check under the key of `password`. The
/// check covers the cipher text: nothing needs decrypting.
fn aes_sha2(
    etype: &str,
    password: &str,
    salt: &[u8],
    iterations: u32,
    cipher_text: &[u8],
) -> Option<bool> {
    let large = etype == "aes256-cts-hmac-sha384-192";
    let (key_size, mac_size) = if large { (32, 24) } else { (16, 16) };
    let split = cipher_text.len().checked_sub(mac_size)?;
    let (encrypted, mac) = cipher_text.split_at_checked(split)?;
    // The salt of the derivation names the encryption type.
    let salted = [etype.as_bytes(), &[0], salt].concat();
    let mut seed = vec![0u8; key_size];
    if large {
        pbkdf2::pbkdf2::<Hmac<Sha384>>(password.as_bytes(), &salted, iterations, &mut seed).ok()?;
    } else {
        pbkdf2::pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salted, iterations, &mut seed).ok()?;
    }
    let mut label = USAGE.to_be_bytes().to_vec();
    label.push(0x55);
    let computed = if large {
        let base = kdf::<Hmac<Sha384>>(&seed, b"kerberos", key_size)?;
        let integrity = kdf::<Hmac<Sha384>>(&base, &label, mac_size)?;
        let mut h = <Hmac<Sha384> as KeyInit>::new_from_slice(&integrity).ok()?;
        h.update(&[0; BLOCK]);
        h.update(encrypted);
        h.finalize().into_bytes().to_vec()
    } else {
        let base = kdf::<Hmac<Sha256>>(&seed, b"kerberos", key_size)?;
        let integrity = kdf::<Hmac<Sha256>>(&base, &label, mac_size)?;
        let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(&integrity).ok()?;
        h.update(&[0; BLOCK]);
        h.update(encrypted);
        h.finalize().into_bytes().to_vec()
    };
    Some(ct_eq(computed.get(..mac_size)?, mac))
}

fn aes(
    size: usize,
    password: &str,
    salt: &[u8],
    iterations: u32,
    cipher_text: &[u8],
) -> Option<bool> {
    let split = cipher_text.len().checked_sub(12)?;
    let (encrypted, mac) = cipher_text.split_at_checked(split)?;
    let mut seed = vec![0u8; size];
    pbkdf2::pbkdf2::<Hmac<Sha1>>(password.as_bytes(), salt, iterations, &mut seed).ok()?;
    let base = derive(&seed, b"kerberos")?;
    let usage = |kind: u8| {
        let mut c = USAGE.to_be_bytes().to_vec();
        c.push(kind);
        c
    };
    let encryption = derive(&base, &usage(0xAA))?;
    let integrity = derive(&base, &usage(0x55))?;
    let plain = cts_decrypt(&Aes::new(&encryption)?, encrypted)?;
    let mut h = <Hmac<Sha1> as KeyInit>::new_from_slice(&integrity).ok()?;
    h.update(&plain);
    Some(ct_eq(h.finalize().into_bytes().get(..12)?, mac))
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (i, v) in (0u8..=255).zip(s.iter_mut()) {
        *v = i;
    }
    let mut j = 0u8;
    for i in 0..256usize {
        let k = key.get(i % key.len().max(1)).copied().unwrap_or(0);
        let v = s.get(i).copied().unwrap_or(0);
        j = j.wrapping_add(v).wrapping_add(k);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|d| {
            i = i.wrapping_add(1);
            let a = s.get(usize::from(i)).copied().unwrap_or(0);
            j = j.wrapping_add(a);
            s.swap(usize::from(i), usize::from(j));
            // After the swap `a` sits at `j`; the other term is what moved to `i`.
            let b = s.get(usize::from(i)).copied().unwrap_or(0);
            d ^ s.get(usize::from(a.wrapping_add(b))).copied().unwrap_or(0)
        })
        .collect()
}

fn hmac_md5(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut m = <Hmac<Md5> as KeyInit>::new_from_slice(key).ok()?;
    m.update(data);
    Some(m.finalize().into_bytes().to_vec())
}

fn arcfour(password: &str, cipher_text: &[u8]) -> Option<bool> {
    let (checksum, encrypted) = cipher_text.split_at_checked(16)?;
    let key = Md4::digest(utf16le(password));
    let usage_key = hmac_md5(&key, &USAGE.to_le_bytes())?;
    let stream_key = hmac_md5(&usage_key, checksum)?;
    let plain = rc4(&stream_key, encrypted);
    Some(ct_eq(&hmac_md5(&usage_key, &plain)?, checksum))
}

/// Whether `cipher_text` opens under the key of `password`. `etype` is the encryption type
/// name; `iterations` are the counts of [`counts`] an AES type is tried with.
pub(super) fn verify(
    etype: &str,
    password: &str,
    salt: &[u8],
    cipher_text: &[u8],
    iterations: &[u32],
) -> bool {
    if cipher_text.len() > MAX_CIPHER {
        return false;
    }
    let sha1 = |size| {
        iterations
            .iter()
            .any(|n| aes(size, password, salt, *n, cipher_text) == Some(true))
    };
    match etype {
        "aes128-cts-hmac-sha1-96" => sha1(16),
        "aes256-cts-hmac-sha1-96" => sha1(32),
        "aes128-cts-hmac-sha256-128" | "aes256-cts-hmac-sha384-192" => iterations
            .iter()
            .any(|n| aes_sha2(etype, password, salt, *n, cipher_text) == Some(true)),
        "rc4-hmac" => arcfour(password, cipher_text) == Some(true),
        _ => false,
    }
}
