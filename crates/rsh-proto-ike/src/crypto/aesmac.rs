//! AES-128 based MACs and PRFs of IKEv2: AES-XCBC-MAC (RFC 3566), AES-XCBC-PRF-128
//! (RFC 4434), AES-CMAC (RFC 4493) and AES-CMAC-PRF-128 (RFC 4615), and the AES-CTR keystream
//! of RFC 3686 / RFC 5930.

use aes::cipher::{BlockCipherEncrypt, KeyInit};

use super::CryptoError;

const BLOCK: usize = 16;

fn encrypt_with(cipher: &aes::Aes128, block: [u8; BLOCK]) -> [u8; BLOCK] {
    let mut b = aes::Block::from(block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; BLOCK];
    out.copy_from_slice(b.as_slice());
    out
}

fn xor(a: &[u8; BLOCK], b: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    for ((o, x), y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *o = x ^ y;
    }
    out
}

/// The `i`-th complete block of `m` (`None` past the end).
fn block_at(m: &[u8], i: usize) -> Option<[u8; BLOCK]> {
    let start = i.checked_mul(BLOCK)?;
    let s = m.get(start..start.checked_add(BLOCK)?)?;
    let mut out = [0u8; BLOCK];
    out.copy_from_slice(s);
    Some(out)
}

/// `m`'s last block, complete or not, and whether it is complete; with the number of blocks.
fn last_block(m: &[u8]) -> (usize, [u8; BLOCK], bool) {
    let n = m.len().div_ceil(BLOCK).max(1);
    let start = (n - 1).saturating_mul(BLOCK);
    let tail = m.get(start..).unwrap_or(&[]);
    let mut out = [0u8; BLOCK];
    let complete = tail.len() == BLOCK;
    for (o, b) in out.iter_mut().zip(tail.iter()) {
        *o = *b;
    }
    if !complete && let Some(p) = out.get_mut(tail.len()) {
        *p = 0x80;
    }
    (n, out, complete)
}

/// AES-XCBC-MAC-128 of `m` under the 16-byte key `k` (RFC 3566 §4).
pub fn xcbc_mac(k: &[u8; BLOCK], m: &[u8]) -> [u8; BLOCK] {
    let c = aes::Aes128::new(&(*k).into());
    let k1 = encrypt_with(&c, [0x01; BLOCK]);
    let k2 = encrypt_with(&c, [0x02; BLOCK]);
    let k3 = encrypt_with(&c, [0x03; BLOCK]);
    let c1 = aes::Aes128::new(&k1.into());
    let (n, last, complete) = last_block(m);
    let mut e = [0u8; BLOCK];
    for i in 0..n.saturating_sub(1) {
        if let Some(b) = block_at(m, i) {
            e = encrypt_with(&c1, xor(&b, &e));
        }
    }
    let tweak = if complete { k2 } else { k3 };
    encrypt_with(&c1, xor(&xor(&last, &e), &tweak))
}

/// AES-XCBC-PRF-128 with a key of any length (RFC 4434 §2): a shorter key is padded with
/// zeros, a longer one is first reduced with AES-XCBC-MAC under the zero key.
pub fn xcbc_prf(key: &[u8], m: &[u8]) -> [u8; BLOCK] {
    let mut k = [0u8; BLOCK];
    if key.len() <= BLOCK {
        for (o, b) in k.iter_mut().zip(key.iter()) {
            *o = *b;
        }
    } else {
        k = xcbc_mac(&[0u8; BLOCK], key);
    }
    xcbc_mac(&k, m)
}

fn double(x: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    let mut carry = 0u8;
    for (o, b) in out.iter_mut().zip(x.iter()).rev() {
        *o = (b << 1) | carry;
        carry = b >> 7;
    }
    if carry != 0
        && let Some(last) = out.last_mut()
    {
        *last ^= 0x87;
    }
    out
}

/// AES-CMAC-128 of `m` under the 16-byte key `k` (RFC 4493 §2.4).
pub fn cmac(k: &[u8; BLOCK], m: &[u8]) -> [u8; BLOCK] {
    let c = aes::Aes128::new(&(*k).into());
    let l = encrypt_with(&c, [0u8; BLOCK]);
    let k1 = double(&l);
    let k2 = double(&k1);
    let (n, last, complete) = last_block(m);
    let complete = complete && !m.is_empty();
    let m_last = xor(&last, if complete { &k1 } else { &k2 });
    let mut x = [0u8; BLOCK];
    for i in 0..n.saturating_sub(1) {
        if let Some(b) = block_at(m, i) {
            x = encrypt_with(&c, xor(&x, &b));
        }
    }
    encrypt_with(&c, xor(&x, &m_last))
}

/// AES-CMAC-PRF-128 with a key of any length (RFC 4615 §3): a key that is not 16 bytes long is
/// first reduced with AES-CMAC under the zero key.
pub fn cmac_prf(key: &[u8], m: &[u8]) -> [u8; BLOCK] {
    let k = match <[u8; BLOCK]>::try_from(key) {
        Ok(k) => k,
        Err(_) => cmac(&[0u8; BLOCK], key),
    };
    cmac(&k, m)
}

/// XORs `data` with the AES-CTR keystream of RFC 3686: counter blocks
/// `nonce (4) | iv (8) | counter (4, from 1)`. `key` is the AES key followed by the four-byte
/// nonce (the IKEv2 keying material of RFC 5930 §2).
pub fn ctr_apply(key_bits: u16, key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), CryptoError> {
    let kb = usize::from(key_bits / 8);
    let aes_key = key.get(..kb).ok_or(CryptoError::Invalid("CTR key"))?;
    let nonce = key
        .get(kb..kb.saturating_add(4))
        .ok_or(CryptoError::Invalid("CTR nonce"))?;
    if iv.len() != 8 {
        return Err(CryptoError::Invalid("CTR IV"));
    }
    let mut counter = [0u8; BLOCK];
    counter
        .get_mut(..4)
        .ok_or(CryptoError::Invalid("CTR"))?
        .copy_from_slice(nonce);
    counter
        .get_mut(4..12)
        .ok_or(CryptoError::Invalid("CTR"))?
        .copy_from_slice(iv);
    let blocks = data.len().div_ceil(BLOCK);
    if u32::try_from(blocks).is_err() {
        return Err(CryptoError::Invalid("CTR length"));
    }
    macro_rules! run {
        ($c:ty) => {{
            let c = <$c>::new_from_slice(aes_key).map_err(|_| CryptoError::Invalid("CTR key"))?;
            for (i, chunk) in data.chunks_mut(BLOCK).enumerate() {
                let n = u32::try_from(i)
                    .ok()
                    .and_then(|i| i.checked_add(1))
                    .ok_or(CryptoError::Invalid("CTR length"))?;
                counter
                    .get_mut(12..)
                    .ok_or(CryptoError::Invalid("CTR"))?
                    .copy_from_slice(&n.to_be_bytes());
                let mut b = aes::Block::from(counter);
                c.encrypt_block(&mut b);
                for (d, k) in chunk.iter_mut().zip(b.iter()) {
                    *d ^= k;
                }
            }
            Ok(())
        }};
    }
    match key_bits {
        128 => run!(aes::Aes128),
        192 => run!(aes::Aes192),
        256 => run!(aes::Aes256),
        _ => Err(CryptoError::Unsupported("AES-CTR key length")),
    }
}
