//! rc4-hmac (RFC 4757), not the export variant.

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use rc4::{Rc4, StreamCipher};

use super::{CryptoError, ct_eq};

/// RFC 4757 §3: message types used in key derivation differ from RFC 4120 key usages for
/// the two KDC reply encrypted parts.
fn translate(usage: u32) -> u32 {
    match usage {
        3 => 8,
        23 => 13,
        u => u,
    }
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match <Hmac<Md5> as KeyInit>::new_from_slice(key) {
        Ok(mut m) => {
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }
        // HMAC accepts keys of any length.
        Err(_) => Vec::new(),
    }
}

fn rc4(key: &[u8], data: &mut [u8]) -> Result<(), CryptoError> {
    let mut c = Rc4::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
    c.apply_keystream(data);
    Ok(())
}

/// K = MD4(UTF-16LE(password)). Invalid UTF-8 is replaced before conversion.
pub(super) fn string_to_key(password: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(password);
    let mut utf16 = zeroize::Zeroizing::new(Vec::with_capacity(text.len().saturating_mul(2)));
    for u in text.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    md4::Md4::digest(utf16.as_slice()).to_vec()
}

pub(super) fn encrypt(
    key: &[u8],
    usage: u32,
    plaintext: &[u8],
    confounder: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let t = translate(usage).to_le_bytes();
    let k1 = zeroize::Zeroizing::new(hmac_md5(key, &[&t]));
    let mut data = Vec::with_capacity(confounder.len().saturating_add(plaintext.len()));
    data.extend_from_slice(confounder);
    data.extend_from_slice(plaintext);
    let chk = hmac_md5(&k1, &[&data]);
    let k3 = zeroize::Zeroizing::new(hmac_md5(&k1, &[&chk]));
    rc4(&k3, &mut data)?;
    let mut out = chk;
    out.extend_from_slice(&data);
    Ok(out)
}

pub(super) fn decrypt(key: &[u8], usage: u32, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < 24 {
        return Err(CryptoError::Length);
    }
    let (chk, body) = ciphertext.split_at(16);
    let t = translate(usage).to_le_bytes();
    let k1 = zeroize::Zeroizing::new(hmac_md5(key, &[&t]));
    let k3 = zeroize::Zeroizing::new(hmac_md5(&k1, &[chk]));
    let mut data = body.to_vec();
    rc4(&k3, &mut data)?;
    if !ct_eq(&hmac_md5(&k1, &[&data]), chk) {
        return Err(CryptoError::Integrity);
    }
    Ok(data.get(8..).unwrap_or_default().to_vec())
}

/// The rc4-hmac PRF as MIT implements it: HMAC-SHA1(key, input).
pub(super) fn prf(key: &[u8], input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut m =
        <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
    m.update(input);
    Ok(m.finalize().into_bytes().to_vec())
}

/// KERB_CHECKSUM_HMAC_MD5 (-138).
pub(super) fn checksum(key: &[u8], usage: u32, data: &[u8]) -> Vec<u8> {
    let ksign = zeroize::Zeroizing::new(hmac_md5(key, &[b"signaturekey\0"]));
    let mut h = Md5::new();
    h.update(translate(usage).to_le_bytes());
    h.update(data);
    let tmp = h.finalize();
    hmac_md5(&ksign, &[&tmp])
}
