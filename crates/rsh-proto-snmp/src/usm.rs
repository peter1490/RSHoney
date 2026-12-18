//! User-based Security Model cryptography (RFC 3414, RFC 3826, RFC 7860 and the two widely
//! deployed key-extension drafts for AES-192/256 and 3DES).
//!
//! * Key derivation: password-to-key (RFC 3414 §A.2) and key localisation with the
//!   authoritative engine identifier.
//! * Authentication: HMAC-MD5-96, HMAC-SHA-96 (RFC 3414), HMAC-SHA-2 truncated
//!   (RFC 7860: SHA-224/128, SHA-256/192, SHA-384/256, SHA-512/384).
//! * Privacy: CBC-DES (RFC 3414 §8), CFB128-AES-128 (RFC 3826), CFB128-AES-192/256 with the
//!   Blumenthal key extension (draft-blumenthal-aes-usm-04) or the Reeder key extension
//!   (draft-reeder-snmpv3-usm-3desede, as used by some vendors), and 3DES-EDE in CBC mode
//!   (draft-reeder-snmpv3-usm-3desede).
//!
//! All primitives are RustCrypto crates (pure Rust).

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::Mac;
use hmac::digest::{Digest, KeyInit};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Authentication protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthProtocol {
    /// usmHMACMD5AuthProtocol.
    HmacMd5,
    /// usmHMACSHAAuthProtocol.
    HmacSha1,
    /// usmHMAC128SHA224AuthProtocol.
    HmacSha224,
    /// usmHMAC192SHA256AuthProtocol.
    HmacSha256,
    /// usmHMAC256SHA384AuthProtocol.
    HmacSha384,
    /// usmHMAC384SHA512AuthProtocol.
    HmacSha512,
}

impl AuthProtocol {
    /// Length of the hash output (and of a localised key).
    pub fn hash_len(self) -> usize {
        match self {
            AuthProtocol::HmacMd5 => 16,
            AuthProtocol::HmacSha1 => 20,
            AuthProtocol::HmacSha224 => 28,
            AuthProtocol::HmacSha256 => 32,
            AuthProtocol::HmacSha384 => 48,
            AuthProtocol::HmacSha512 => 64,
        }
    }

    /// Length of msgAuthenticationParameters (the truncated MAC).
    pub fn mac_len(self) -> usize {
        match self {
            AuthProtocol::HmacMd5 | AuthProtocol::HmacSha1 => 12,
            AuthProtocol::HmacSha224 => 16,
            AuthProtocol::HmacSha256 => 24,
            AuthProtocol::HmacSha384 => 32,
            AuthProtocol::HmacSha512 => 48,
        }
    }

    /// Short scheme name used in captured credentials.
    pub fn scheme(self) -> &'static str {
        match self {
            AuthProtocol::HmacMd5 => "snmpv3-hmac-md5-96",
            AuthProtocol::HmacSha1 => "snmpv3-hmac-sha-96",
            AuthProtocol::HmacSha224 => "snmpv3-hmac-sha224-128",
            AuthProtocol::HmacSha256 => "snmpv3-hmac-sha256-192",
            AuthProtocol::HmacSha384 => "snmpv3-hmac-sha384-256",
            AuthProtocol::HmacSha512 => "snmpv3-hmac-sha512-384",
        }
    }

    /// The protocols whose MAC has `len` octets.
    pub fn candidates_for_mac_len(len: usize) -> &'static [AuthProtocol] {
        match len {
            12 => &[AuthProtocol::HmacMd5, AuthProtocol::HmacSha1],
            16 => &[AuthProtocol::HmacSha224],
            24 => &[AuthProtocol::HmacSha256],
            32 => &[AuthProtocol::HmacSha384],
            48 => &[AuthProtocol::HmacSha512],
            _ => &[],
        }
    }
}

/// Privacy protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivProtocol {
    /// usmDESPrivProtocol (CBC-DES).
    Des,
    /// usmAesCfb128Protocol.
    Aes128,
    /// CFB128-AES-192, Blumenthal key extension.
    Aes192,
    /// CFB128-AES-256, Blumenthal key extension.
    Aes256,
    /// CFB128-AES-192, Reeder key extension.
    Aes192Reeder,
    /// CFB128-AES-256, Reeder key extension.
    Aes256Reeder,
    /// CBC-3DES-EDE, Reeder key extension.
    TripleDes,
}

impl PrivProtocol {
    /// Octets of localised key material the protocol consumes (key and pre-IV).
    pub fn key_material_len(self) -> usize {
        match self {
            PrivProtocol::Des | PrivProtocol::Aes128 => 16,
            PrivProtocol::Aes192 | PrivProtocol::Aes192Reeder => 24,
            PrivProtocol::Aes256 | PrivProtocol::Aes256Reeder | PrivProtocol::TripleDes => 32,
        }
    }

    /// True for the protocols whose msgPrivacyParameters is boots ‖ counter (DES family).
    pub fn is_cbc(self) -> bool {
        matches!(self, PrivProtocol::Des | PrivProtocol::TripleDes)
    }

    fn reeder(self) -> bool {
        matches!(
            self,
            PrivProtocol::Aes192Reeder | PrivProtocol::Aes256Reeder | PrivProtocol::TripleDes
        )
    }
}

/// USM cryptographic failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UsmError {
    /// A password must not be empty (RFC 3414 §A.2 loops over it).
    #[error("empty password")]
    EmptyPassword,
    /// Key material of the wrong size.
    #[error("bad key length")]
    BadKey,
    /// msgPrivacyParameters of the wrong size.
    #[error("bad privacy parameters")]
    BadPrivParams,
    /// Ciphertext not a whole number of blocks (CBC modes).
    #[error("ciphertext length not a multiple of the block size")]
    BadCiphertextLength,
}

macro_rules! with_hash {
    ($proto:expr, $h:ident => $body:expr) => {
        match $proto {
            AuthProtocol::HmacMd5 => {
                type $h = md5::Md5;
                $body
            }
            AuthProtocol::HmacSha1 => {
                type $h = sha1::Sha1;
                $body
            }
            AuthProtocol::HmacSha224 => {
                type $h = sha2::Sha224;
                $body
            }
            AuthProtocol::HmacSha256 => {
                type $h = sha2::Sha256;
                $body
            }
            AuthProtocol::HmacSha384 => {
                type $h = sha2::Sha384;
                $body
            }
            AuthProtocol::HmacSha512 => {
                type $h = sha2::Sha512;
                $body
            }
        }
    };
}

/// Hash of `parts` concatenated, with the protocol's hash function.
pub fn hash(proto: AuthProtocol, parts: &[&[u8]]) -> Vec<u8> {
    with_hash!(proto, H => {
        let mut h = H::new();
        for p in parts {
            Digest::update(&mut h, p);
        }
        h.finalize().to_vec()
    })
}

/// RFC 3414 §A.2: password-to-key (the 1 MiB expansion), giving the master key Ku.
pub fn password_to_key(proto: AuthProtocol, password: &[u8]) -> Result<Vec<u8>, UsmError> {
    if password.is_empty() {
        return Err(UsmError::EmptyPassword);
    }
    const TOTAL: usize = 1_048_576;
    Ok(with_hash!(proto, H => {
        let mut h = H::new();
        let mut buf = [0u8; 64];
        let mut idx = 0usize;
        let mut count = 0usize;
        while count < TOTAL {
            for b in buf.iter_mut() {
                *b = password[idx % password.len()];
                idx += 1;
            }
            Digest::update(&mut h, buf);
            count += 64;
        }
        h.finalize().to_vec()
    }))
}

/// RFC 3414 §A.2: localised key Kul = H(Ku ‖ engineID ‖ Ku).
pub fn localize_key(proto: AuthProtocol, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    hash(proto, &[ku, engine_id, ku])
}

/// Full HMAC of `msg` under `key`.
pub fn hmac(proto: AuthProtocol, key: &[u8], msg: &[u8]) -> Vec<u8> {
    with_hash!(proto, H => {
        match <hmac::Hmac<H> as KeyInit>::new_from_slice(key) {
            Ok(mut m) => {
                Mac::update(&mut m, msg);
                m.finalize().into_bytes().to_vec()
            }
            Err(_) => Vec::new(),
        }
    })
}

/// msgAuthenticationParameters for `whole_msg` (which must carry zeros in that field).
pub fn auth_digest(proto: AuthProtocol, key: &[u8], whole_msg: &[u8]) -> Vec<u8> {
    let mut full = hmac(proto, key, whole_msg);
    full.truncate(proto.mac_len());
    full
}

/// Constant-time check of a received digest against `whole_msg_zeroed`.
pub fn verify_digest(
    proto: AuthProtocol,
    key: &[u8],
    whole_msg_zeroed: &[u8],
    received: &[u8],
) -> bool {
    if received.len() != proto.mac_len() {
        return false;
    }
    let expected = auth_digest(proto, key, whole_msg_zeroed);
    bool::from(expected.as_slice().ct_eq(received))
}

/// Extends (or truncates) a localised key to the privacy protocol's key material length.
///
/// * Blumenthal (AES-192/256): `K ‖ H(K) ‖ H(K ‖ H(K)) …`, hashing the whole key so far.
/// * Reeder (AES-192/256 "Reeder" variants and 3DES): `K ‖ localize(password_to_key(K))`,
///   repeated over the last block until long enough.
pub fn priv_key(
    auth: AuthProtocol,
    privacy: PrivProtocol,
    localized: &[u8],
    engine_id: &[u8],
) -> Result<Vec<u8>, UsmError> {
    let need = privacy.key_material_len();
    let mut key = localized.to_vec();
    if key.is_empty() {
        return Err(UsmError::BadKey);
    }
    let mut last = key.clone();
    while key.len() < need {
        let ext = if privacy.reeder() {
            let ku = password_to_key(auth, &last)?;
            localize_key(auth, &ku, engine_id)
        } else {
            hash(auth, &[&key])
        };
        last = ext.clone();
        key.extend_from_slice(&ext);
    }
    key.truncate(need);
    Ok(key)
}

/// Encrypts a ScopedPDU. `salt` is msgPrivacyParameters (8 octets): for the CBC family the
/// caller builds it from boots ‖ a local counter; for AES it is a 64-bit local counter.
/// `boots`/`time` are the authoritative engine's (used by the AES IV).
pub fn encrypt(
    privacy: PrivProtocol,
    key: &[u8],
    boots: u32,
    time: u32,
    salt: &[u8; 8],
    plaintext: &[u8],
) -> Result<Vec<u8>, UsmError> {
    if key.len() < privacy.key_material_len() {
        return Err(UsmError::BadKey);
    }
    match privacy {
        PrivProtocol::Des | PrivProtocol::TripleDes => {
            let (k, pre_iv) = if privacy == PrivProtocol::Des {
                (key.get(..8), key.get(8..16))
            } else {
                (key.get(..24), key.get(24..32))
            };
            let (k, pre_iv) = (k.ok_or(UsmError::BadKey)?, pre_iv.ok_or(UsmError::BadKey)?);
            let mut iv = [0u8; 8];
            for (i, b) in iv.iter_mut().enumerate() {
                *b = pre_iv.get(i).copied().unwrap_or(0) ^ salt[i];
            }
            let mut buf = plaintext.to_vec();
            let pad = (8 - buf.len() % 8) % 8;
            buf.resize(buf.len() + pad, 0);
            if privacy == PrivProtocol::Des {
                let mut c = cbc::Encryptor::<des::Des>::new_from_slices(k, &iv)
                    .map_err(|_| UsmError::BadKey)?;
                for chunk in buf.chunks_exact_mut(8) {
                    let block: &mut [u8; 8] = chunk
                        .try_into()
                        .map_err(|_| UsmError::BadCiphertextLength)?;
                    c.encrypt_block(block.into());
                }
            } else {
                let mut c = cbc::Encryptor::<des::TdesEde3>::new_from_slices(k, &iv)
                    .map_err(|_| UsmError::BadKey)?;
                for chunk in buf.chunks_exact_mut(8) {
                    let block: &mut [u8; 8] = chunk
                        .try_into()
                        .map_err(|_| UsmError::BadCiphertextLength)?;
                    c.encrypt_block(block.into());
                }
            }
            Ok(buf)
        }
        _ => {
            let iv = aes_iv(boots, time, salt);
            let mut buf = plaintext.to_vec();
            aes_cfb(privacy, key, &iv, &mut buf, true)?;
            Ok(buf)
        }
    }
}

/// Decrypts an encryptedPDU. `priv_params` is the received msgPrivacyParameters.
pub fn decrypt(
    privacy: PrivProtocol,
    key: &[u8],
    boots: u32,
    time: u32,
    priv_params: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, UsmError> {
    let salt: [u8; 8] = priv_params
        .try_into()
        .map_err(|_| UsmError::BadPrivParams)?;
    if key.len() < privacy.key_material_len() {
        return Err(UsmError::BadKey);
    }
    match privacy {
        PrivProtocol::Des | PrivProtocol::TripleDes => {
            if !ciphertext.len().is_multiple_of(8) {
                return Err(UsmError::BadCiphertextLength);
            }
            let (k, pre_iv) = if privacy == PrivProtocol::Des {
                (key.get(..8), key.get(8..16))
            } else {
                (key.get(..24), key.get(24..32))
            };
            let (k, pre_iv) = (k.ok_or(UsmError::BadKey)?, pre_iv.ok_or(UsmError::BadKey)?);
            let mut iv = [0u8; 8];
            for (i, b) in iv.iter_mut().enumerate() {
                *b = pre_iv.get(i).copied().unwrap_or(0) ^ salt[i];
            }
            let mut buf = ciphertext.to_vec();
            if privacy == PrivProtocol::Des {
                let mut c = cbc::Decryptor::<des::Des>::new_from_slices(k, &iv)
                    .map_err(|_| UsmError::BadKey)?;
                for chunk in buf.chunks_exact_mut(8) {
                    let block: &mut [u8; 8] = chunk
                        .try_into()
                        .map_err(|_| UsmError::BadCiphertextLength)?;
                    c.decrypt_block(block.into());
                }
            } else {
                let mut c = cbc::Decryptor::<des::TdesEde3>::new_from_slices(k, &iv)
                    .map_err(|_| UsmError::BadKey)?;
                for chunk in buf.chunks_exact_mut(8) {
                    let block: &mut [u8; 8] = chunk
                        .try_into()
                        .map_err(|_| UsmError::BadCiphertextLength)?;
                    c.decrypt_block(block.into());
                }
            }
            Ok(buf)
        }
        _ => {
            let iv = aes_iv(boots, time, &salt);
            let mut buf = ciphertext.to_vec();
            aes_cfb(privacy, key, &iv, &mut buf, false)?;
            Ok(buf)
        }
    }
}

/// RFC 3826 §3.1.2.1: IV = boots ‖ time ‖ salt.
fn aes_iv(boots: u32, time: u32, salt: &[u8; 8]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    iv
}

/// CFB128 with the AES variant of `privacy`, in place.
pub fn aes_cfb(
    privacy: PrivProtocol,
    key: &[u8],
    iv: &[u8; 16],
    buf: &mut [u8],
    encrypt: bool,
) -> Result<(), UsmError> {
    macro_rules! run {
        ($c:ty, $n:expr) => {{
            let k = key.get(..$n).ok_or(UsmError::BadKey)?;
            if encrypt {
                cfb_mode::Encryptor::<$c>::new_from_slices(k, iv)
                    .map_err(|_| UsmError::BadKey)?
                    .encrypt(buf);
            } else {
                cfb_mode::Decryptor::<$c>::new_from_slices(k, iv)
                    .map_err(|_| UsmError::BadKey)?
                    .decrypt(buf);
            }
        }};
    }
    match privacy {
        PrivProtocol::Aes128 => run!(aes::Aes128, 16),
        PrivProtocol::Aes192 | PrivProtocol::Aes192Reeder => run!(aes::Aes192, 24),
        PrivProtocol::Aes256 | PrivProtocol::Aes256Reeder => run!(aes::Aes256, 32),
        PrivProtocol::Des | PrivProtocol::TripleDes => return Err(UsmError::BadKey),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_lengths() {
        for p in [
            AuthProtocol::HmacMd5,
            AuthProtocol::HmacSha1,
            AuthProtocol::HmacSha224,
            AuthProtocol::HmacSha256,
            AuthProtocol::HmacSha384,
            AuthProtocol::HmacSha512,
        ] {
            assert_eq!(hmac(p, b"k", b"m").len(), p.hash_len());
            assert_eq!(auth_digest(p, b"k", b"m").len(), p.mac_len());
            assert!(AuthProtocol::candidates_for_mac_len(p.mac_len()).contains(&p));
        }
    }

    #[test]
    fn cbc_round_trip_and_bad_length() {
        let key = [7u8; 32];
        let salt = [1u8; 8];
        for p in [PrivProtocol::Des, PrivProtocol::TripleDes] {
            let ct = encrypt(p, &key, 1, 2, &salt, b"hello world").unwrap();
            assert_eq!(ct.len(), 16);
            let pt = decrypt(p, &key, 1, 2, &salt, &ct).unwrap();
            assert_eq!(&pt[..11], b"hello world");
            assert_eq!(
                decrypt(p, &key, 1, 2, &salt, &ct[..15]),
                Err(UsmError::BadCiphertextLength)
            );
        }
    }

    #[test]
    fn cfb_round_trip() {
        let key = [9u8; 32];
        let salt = [3u8; 8];
        for p in [
            PrivProtocol::Aes128,
            PrivProtocol::Aes192,
            PrivProtocol::Aes256,
            PrivProtocol::Aes256Reeder,
        ] {
            let ct = encrypt(p, &key, 5, 6, &salt, b"odd length text").unwrap();
            assert_eq!(ct.len(), 15);
            assert_eq!(
                decrypt(p, &key, 5, 6, &salt, &ct).unwrap(),
                b"odd length text"
            );
        }
    }
}
