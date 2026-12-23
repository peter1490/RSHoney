//! aes128-cts-hmac-sha256-128 and aes256-cts-hmac-sha384-192 (RFC 8009).

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384};

use super::{CryptoError, Etype, ct_eq, cts};

fn h_len(etype: Etype) -> usize {
    match etype {
        Etype::Aes256Sha384 => 24,
        _ => 16,
    }
}

fn hmac_sha(etype: Etype, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    match etype {
        Etype::Aes256Sha384 => {
            let mut m =
                <Hmac<Sha384> as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
            for p in parts {
                m.update(p);
            }
            Ok(m.finalize().into_bytes().to_vec())
        }
        _ => {
            let mut m =
                <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
            for p in parts {
                m.update(p);
            }
            Ok(m.finalize().into_bytes().to_vec())
        }
    }
}

/// KDF-HMAC-SHA2(key, label, k) of RFC 8009 §3, without context.
pub(super) fn kdf(
    etype: Etype,
    key: &[u8],
    label: &[u8],
    bits: usize,
) -> Result<Vec<u8>, CryptoError> {
    let k = u32::try_from(bits).map_err(|_| CryptoError::BadKey)?;
    let out = hmac_sha(
        etype,
        key,
        &[&1u32.to_be_bytes(), label, &[0u8], &k.to_be_bytes()],
    )?;
    out.get(..bits / 8)
        .map(<[u8]>::to_vec)
        .ok_or(CryptoError::BadKey)
}

/// PRF of RFC 8009 §5: KDF-HMAC-SHA2(key, "prf", input, 256 or 384).
pub(super) fn prf(etype: Etype, key: &[u8], input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let bits: u32 = match etype {
        Etype::Aes256Sha384 => 384,
        _ => 256,
    };
    let mut out = hmac_sha(
        etype,
        key,
        &[
            &1u32.to_be_bytes(),
            b"prf",
            &[0u8],
            input,
            &bits.to_be_bytes(),
        ],
    )?;
    out.truncate(bits as usize / 8);
    Ok(out)
}

pub(super) fn string_to_key(
    etype: Etype,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, CryptoError> {
    let mut saltp = etype.name().as_bytes().to_vec();
    saltp.push(0);
    saltp.extend_from_slice(salt);
    let mut tkey = zeroize::Zeroizing::new(vec![0u8; etype.key_len()]);
    match etype {
        Etype::Aes256Sha384 => {
            pbkdf2::pbkdf2_hmac::<Sha384>(password, &saltp, iterations, &mut tkey)
        }
        _ => pbkdf2::pbkdf2_hmac::<Sha256>(password, &saltp, iterations, &mut tkey),
    }
    kdf(etype, &tkey, b"kerberos", etype.key_len() * 8)
}

fn derived(
    etype: Etype,
    key: &[u8],
    usage: u32,
    suffix: u8,
    bits: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    let mut label = usage.to_be_bytes().to_vec();
    label.push(suffix);
    kdf(etype, key, &label, bits).map(zeroize::Zeroizing::new)
}

type KeyPair = (zeroize::Zeroizing<Vec<u8>>, zeroize::Zeroizing<Vec<u8>>);

fn ke_ki(etype: Etype, key: &[u8], usage: u32) -> Result<KeyPair, CryptoError> {
    let ke = derived(etype, key, usage, 0xAA, etype.key_len() * 8)?;
    let ki = derived(etype, key, usage, 0x55, h_len(etype) * 8)?;
    Ok((ke, ki))
}

pub(super) fn encrypt_with_keys(
    etype: Etype,
    ke: &[u8],
    ki: &[u8],
    plaintext: &[u8],
    confounder: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let iv = [0u8; 16];
    let mut p = Vec::with_capacity(confounder.len().saturating_add(plaintext.len()));
    p.extend_from_slice(confounder);
    p.extend_from_slice(plaintext);
    let mut c = cts::cts_encrypt(ke, &iv, &p)?;
    let h = hmac_sha(etype, ki, &[&iv, &c])?;
    c.extend_from_slice(h.get(..h_len(etype)).ok_or(CryptoError::BadKey)?);
    Ok(c)
}

pub(super) fn encrypt(
    etype: Etype,
    key: &[u8],
    usage: u32,
    plaintext: &[u8],
    confounder: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (ke, ki) = ke_ki(etype, key, usage)?;
    encrypt_with_keys(etype, &ke, &ki, plaintext, confounder)
}

pub(super) fn decrypt(
    etype: Etype,
    key: &[u8],
    usage: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let hl = h_len(etype);
    if ciphertext.len() < 16 + hl {
        return Err(CryptoError::Length);
    }
    let (c, tag) = ciphertext.split_at(ciphertext.len() - hl);
    let (ke, ki) = ke_ki(etype, key, usage)?;
    let iv = [0u8; 16];
    let h = hmac_sha(etype, &ki, &[&iv, c])?;
    if !ct_eq(h.get(..hl).unwrap_or_default(), tag) {
        return Err(CryptoError::Integrity);
    }
    let p = cts::cts_decrypt(&ke, &iv, c)?;
    Ok(p.get(16..).unwrap_or_default().to_vec())
}

/// HMAC(Kc, data) truncated to h.
pub(super) fn mac(etype: Etype, kc: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_sha(etype, kc, &[data])
        .map(|h| h.get(..h_len(etype)).unwrap_or_default().to_vec())
        .unwrap_or_default()
}

pub(super) fn checksum(
    etype: Etype,
    key: &[u8],
    usage: u32,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let kc = derived(etype, key, usage, 0x99, h_len(etype) * 8)?;
    Ok(mac(etype, &kc, data))
}
