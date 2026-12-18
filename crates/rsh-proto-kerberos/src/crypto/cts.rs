//! AES in CBC mode with ciphertext stealing, as used by Kerberos (RFC 3962 §5, CBC-CS3).

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

use super::CryptoError;

enum Aes {
    A128(Box<aes::Aes128>),
    A256(Box<aes::Aes256>),
}

impl Aes {
    fn new(key: &[u8]) -> Result<Self, CryptoError> {
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .map(|c| Self::A128(Box::new(c)))
                .map_err(|_| CryptoError::BadKey),
            32 => aes::Aes256::new_from_slice(key)
                .map(|c| Self::A256(Box::new(c)))
                .map_err(|_| CryptoError::BadKey),
            _ => Err(CryptoError::BadKey),
        }
    }

    fn enc(&self, block: &mut [u8; 16]) {
        match self {
            Self::A128(c) => c.encrypt_block(block.into()),
            Self::A256(c) => c.encrypt_block(block.into()),
        }
    }

    fn dec(&self, block: &mut [u8; 16]) {
        match self {
            Self::A128(c) => c.decrypt_block(block.into()),
            Self::A256(c) => c.decrypt_block(block.into()),
        }
    }
}

fn xor(a: &mut [u8; 16], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn block_at(data: &[u8], index: usize) -> [u8; 16] {
    let mut b = [0u8; 16];
    let start = index.saturating_mul(16);
    if let Some(src) = data.get(start..) {
        let n = src.len().min(16);
        if let (Some(dst), Some(src)) = (b.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(src);
        }
    }
    b
}

/// Single AES block encryption (ECB), used by key derivation.
pub(crate) fn aes_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], CryptoError> {
    let c = Aes::new(key)?;
    let mut b = *block;
    c.enc(&mut b);
    Ok(b)
}

/// Encrypts `data` (at least one block) with AES-CBC-CTS under `key` and `iv`.
pub fn cts_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let c = Aes::new(key)?;
    let len = data.len();
    if len < 16 {
        return Err(CryptoError::Length);
    }
    let n = len.div_ceil(16);
    // Plain CBC over the zero-padded input.
    let mut blocks: Vec<[u8; 16]> = Vec::with_capacity(n);
    let mut prev = *iv;
    for i in 0..n {
        let mut b = block_at(data, i);
        xor(&mut b, &prev);
        c.enc(&mut b);
        blocks.push(b);
        prev = b;
    }
    if n == 1 {
        return Ok(blocks.first().map(|b| b.to_vec()).unwrap_or_default());
    }
    let r = len - 16 * (n - 1);
    let mut out = Vec::with_capacity(len);
    for b in blocks.iter().take(n - 2) {
        out.extend_from_slice(b);
    }
    if let (Some(last), Some(second_last)) = (blocks.get(n - 1), blocks.get(n - 2)) {
        out.extend_from_slice(last);
        out.extend_from_slice(second_last.get(..r).unwrap_or_default());
    }
    Ok(out)
}

/// Decrypts AES-CBC-CTS.
pub fn cts_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let c = Aes::new(key)?;
    let len = data.len();
    if len < 16 {
        return Err(CryptoError::Length);
    }
    let n = len.div_ceil(16);
    if n == 1 {
        let mut b = block_at(data, 0);
        c.dec(&mut b);
        xor(&mut b, iv);
        return Ok(b.to_vec());
    }
    let r = len - 16 * (n - 1);
    let mut out = Vec::with_capacity(len);
    let mut prev = *iv;
    for i in 0..n - 2 {
        let cb = block_at(data, i);
        let mut b = cb;
        c.dec(&mut b);
        xor(&mut b, &prev);
        out.extend_from_slice(&b);
        prev = cb;
    }
    // X: the full last CBC block (sent in position n-1); Y: the stolen head of block n-1.
    let x = block_at(data, n - 2);
    let y = data.get(16 * (n - 1)..).unwrap_or_default();
    let mut dn = x;
    c.dec(&mut dn);
    // C(n-1) = Y | Dn[r..]
    let mut cn1 = [0u8; 16];
    for (i, slot) in cn1.iter_mut().enumerate() {
        *slot = if i < r {
            y.get(i).copied().unwrap_or(0)
        } else {
            dn.get(i).copied().unwrap_or(0)
        };
    }
    // Pn = Dn[..r] xor Y
    let mut pn = [0u8; 16];
    for i in 0..r {
        if let (Some(p), Some(d), Some(yy)) = (pn.get_mut(i), dn.get(i), y.get(i)) {
            *p = d ^ yy;
        }
    }
    let mut pn1 = cn1;
    c.dec(&mut pn1);
    xor(&mut pn1, &prev);
    out.extend_from_slice(&pn1);
    out.extend_from_slice(pn.get(..r).unwrap_or_default());
    Ok(out)
}
