//! aes128-cts-hmac-sha1-96 and aes256-cts-hmac-sha1-96 (RFC 3962, simplified profile of
//! RFC 3961).

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use super::{CryptoError, ct_eq, cts, nfold};

const H: usize = 12;

/// DK(key, constant) = random-to-key(DR(key, constant)); random-to-key is the identity.
pub(super) fn dk(key: &[u8], constant: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let folded = nfold(constant, 16);
    let mut block = [0u8; 16];
    block.copy_from_slice(folded.get(..16).ok_or(CryptoError::BadKey)?);
    let mut out = Vec::with_capacity(key.len());
    while out.len() < key.len() {
        block = cts::aes_block(key, &block)?;
        out.extend_from_slice(&block);
    }
    out.truncate(key.len());
    Ok(out)
}

fn usage_key(key: &[u8], usage: u32, suffix: u8) -> Result<Vec<u8>, CryptoError> {
    let mut c = usage.to_be_bytes().to_vec();
    c.push(suffix);
    dk(key, &c)
}

fn hmac(key: &[u8], data: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
    for d in data {
        m.update(d);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

/// tkey = PBKDF2-HMAC-SHA1(password, salt, iterations, keylen); key = DK(tkey, "kerberos").
pub(super) fn string_to_key(
    key_len: usize,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, CryptoError> {
    let mut tkey = zeroize::Zeroizing::new(vec![0u8; key_len]);
    pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, iterations, &mut tkey);
    dk(&tkey, b"kerberos")
}

pub(super) fn encrypt(
    key: &[u8],
    usage: u32,
    plaintext: &[u8],
    confounder: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let ke = zeroize::Zeroizing::new(usage_key(key, usage, 0xAA)?);
    let ki = zeroize::Zeroizing::new(usage_key(key, usage, 0x55)?);
    let mut p = Vec::with_capacity(confounder.len().saturating_add(plaintext.len()));
    p.extend_from_slice(confounder);
    p.extend_from_slice(plaintext);
    let mut out = cts::cts_encrypt(&ke, &[0u8; 16], &p)?;
    let mac = hmac(&ki, &[&p])?;
    out.extend_from_slice(mac.get(..H).ok_or(CryptoError::BadKey)?);
    Ok(out)
}

pub(super) fn decrypt(key: &[u8], usage: u32, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < 16 + H {
        return Err(CryptoError::Length);
    }
    let (c, tag) = ciphertext.split_at(ciphertext.len() - H);
    let ke = zeroize::Zeroizing::new(usage_key(key, usage, 0xAA)?);
    let ki = zeroize::Zeroizing::new(usage_key(key, usage, 0x55)?);
    let p = cts::cts_decrypt(&ke, &[0u8; 16], c)?;
    let mac = hmac(&ki, &[&p])?;
    if !ct_eq(mac.get(..H).unwrap_or_default(), tag) {
        return Err(CryptoError::Integrity);
    }
    Ok(p.get(16..).unwrap_or_default().to_vec())
}

/// PRF of the simplified profile: E(DK(key, "prf"), SHA-1(input) cut to one block).
pub(super) fn prf(key: &[u8], input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use sha1::Digest;
    let h = Sha1::digest(input);
    let mut block = [0u8; 16];
    block.copy_from_slice(h.get(..16).ok_or(CryptoError::Length)?);
    let kp = zeroize::Zeroizing::new(dk(key, b"prf")?);
    Ok(cts::aes_block(&kp, &block)?.to_vec())
}

pub(super) fn checksum(key: &[u8], usage: u32, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let kc = zeroize::Zeroizing::new(usage_key(key, usage, 0x99)?);
    let mac = hmac(&kc, &[data])?;
    Ok(mac.get(..H).unwrap_or_default().to_vec())
}
