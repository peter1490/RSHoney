//! Encryption (CBC modes and AES-GCM) and integrity transforms.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes_gcm::aead::{AeadInOut, KeyInit};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::CryptoError;
use super::prf::HashAlg;

/// An encryption algorithm with its key length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncrAlg {
    /// DES-CBC (IKEv1 only).
    DesCbc,
    /// 3DES-CBC.
    TdesCbc,
    /// AES-CBC with a key of `key_bits` (128, 192, 256).
    AesCbc { key_bits: u16 },
    /// AES-GCM with a 16-byte ICV (IKEv2, RFC 5282), key of `key_bits`.
    AesGcm16 { key_bits: u16 },
}

impl EncrAlg {
    /// IKEv2 "Transform Type 1" identifier with its key-length attribute.
    pub fn from_ikev2(id: u16, key_bits: Option<u64>) -> Option<Self> {
        let aes_bits = |k: Option<u64>| match k {
            Some(128) => Some(128u16),
            Some(192) => Some(192),
            Some(256) => Some(256),
            _ => None,
        };
        match id {
            3 if key_bits.is_none() => Some(Self::TdesCbc),
            12 => aes_bits(key_bits).map(|key_bits| Self::AesCbc { key_bits }),
            20 => aes_bits(key_bits).map(|key_bits| Self::AesGcm16 { key_bits }),
            _ => None,
        }
    }

    /// IKEv1 "Encryption Algorithm" attribute value with its "Key Length" attribute.
    pub fn from_ikev1(id: u64, key_bits: Option<u64>) -> Option<Self> {
        match (id, key_bits) {
            (1, None) => Some(Self::DesCbc),
            (5, None) => Some(Self::TdesCbc),
            (7, Some(k @ (128 | 192 | 256))) => u16::try_from(k)
                .ok()
                .map(|key_bits| Self::AesCbc { key_bits }),
            _ => None,
        }
    }

    /// Key bytes to derive (AES-GCM includes the four-byte salt, RFC 5282 §7.1).
    pub fn key_len(self) -> usize {
        match self {
            Self::DesCbc => 8,
            Self::TdesCbc => 24,
            Self::AesCbc { key_bits } => usize::from(key_bits / 8),
            Self::AesGcm16 { key_bits } => usize::from(key_bits / 8).saturating_add(4),
        }
    }

    /// Cipher block length (the plaintext alignment for CBC modes).
    pub fn block_len(self) -> usize {
        match self {
            Self::DesCbc | Self::TdesCbc => 8,
            Self::AesCbc { .. } | Self::AesGcm16 { .. } => 16,
        }
    }

    /// Length of the explicit IV in an IKEv2 encrypted payload.
    pub fn iv_len(self) -> usize {
        match self {
            Self::AesGcm16 { .. } => 8,
            other => other.block_len(),
        }
    }

    /// Whether this is a combined-mode (AEAD) algorithm.
    pub fn is_aead(self) -> bool {
        matches!(self, Self::AesGcm16 { .. })
    }
}

macro_rules! cbc_run {
    ($cipher:ty, $mode:ident, $method:ident, $key:expr, $iv:expr, $data:expr, $bs:expr) => {{
        let mut c = cbc::$mode::<$cipher>::new_from_slices($key, $iv)
            .map_err(|_| CryptoError::Invalid("key or IV length"))?;
        for chunk in $data.chunks_exact_mut($bs) {
            match chunk.try_into() {
                Ok(block) => c.$method(block),
                Err(_) => return Err(CryptoError::Invalid("block")),
            }
        }
        Ok(())
    }};
}

/// CBC-encrypts `data` in place; its length must be a multiple of the block length.
pub fn cbc_encrypt(
    alg: EncrAlg,
    key: &[u8],
    iv: &[u8],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let bs = alg.block_len();
    if !data.len().is_multiple_of(bs) {
        return Err(CryptoError::Invalid("plaintext alignment"));
    }
    match alg {
        EncrAlg::DesCbc => cbc_run!(des::Des, Encryptor, encrypt_block, key, iv, data, bs),
        EncrAlg::TdesCbc => cbc_run!(des::TdesEde3, Encryptor, encrypt_block, key, iv, data, bs),
        EncrAlg::AesCbc { key_bits: 128 } => {
            cbc_run!(aes::Aes128, Encryptor, encrypt_block, key, iv, data, bs)
        }
        EncrAlg::AesCbc { key_bits: 192 } => {
            cbc_run!(aes::Aes192, Encryptor, encrypt_block, key, iv, data, bs)
        }
        EncrAlg::AesCbc { key_bits: 256 } => {
            cbc_run!(aes::Aes256, Encryptor, encrypt_block, key, iv, data, bs)
        }
        _ => Err(CryptoError::Unsupported("CBC algorithm")),
    }
}

/// CBC-decrypts `data` in place; its length must be a multiple of the block length.
pub fn cbc_decrypt(
    alg: EncrAlg,
    key: &[u8],
    iv: &[u8],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let bs = alg.block_len();
    if !data.len().is_multiple_of(bs) {
        return Err(CryptoError::Invalid("ciphertext alignment"));
    }
    match alg {
        EncrAlg::DesCbc => cbc_run!(des::Des, Decryptor, decrypt_block, key, iv, data, bs),
        EncrAlg::TdesCbc => cbc_run!(des::TdesEde3, Decryptor, decrypt_block, key, iv, data, bs),
        EncrAlg::AesCbc { key_bits: 128 } => {
            cbc_run!(aes::Aes128, Decryptor, decrypt_block, key, iv, data, bs)
        }
        EncrAlg::AesCbc { key_bits: 192 } => {
            cbc_run!(aes::Aes192, Decryptor, decrypt_block, key, iv, data, bs)
        }
        EncrAlg::AesCbc { key_bits: 256 } => {
            cbc_run!(aes::Aes256, Decryptor, decrypt_block, key, iv, data, bs)
        }
        _ => Err(CryptoError::Unsupported("CBC algorithm")),
    }
}

fn gcm_nonce(key: &[u8], key_bytes: usize, iv: &[u8]) -> Result<[u8; 12], CryptoError> {
    let salt = key
        .get(key_bytes..key_bytes.saturating_add(4))
        .ok_or(CryptoError::Invalid("GCM salt"))?;
    if iv.len() != 8 {
        return Err(CryptoError::Invalid("GCM IV"));
    }
    let mut nonce = [0u8; 12];
    nonce
        .get_mut(..4)
        .ok_or(CryptoError::Invalid("nonce"))?
        .copy_from_slice(salt);
    nonce
        .get_mut(4..)
        .ok_or(CryptoError::Invalid("nonce"))?
        .copy_from_slice(iv);
    Ok(nonce)
}

macro_rules! gcm_with {
    ($c:ty, $k:expr, $nonce:expr, $aad:expr, $data:expr, seal) => {{
        let c = <$c>::new_from_slice($k).map_err(|_| CryptoError::Invalid("GCM key"))?;
        let tag = c
            .encrypt_inout_detached(&$nonce.into(), $aad, $data.into())
            .map_err(|_| CryptoError::Invalid("GCM"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }};
    ($c:ty, $k:expr, $nonce:expr, $aad:expr, $data:expr, $tag:expr) => {{
        let c = <$c>::new_from_slice($k).map_err(|_| CryptoError::Invalid("GCM key"))?;
        c.decrypt_inout_detached(&$nonce.into(), $aad, $data.into(), &(*$tag).into())
            .map_err(|_| CryptoError::Integrity)
    }};
}

/// AES-GCM-16 seal in place; `key` includes the trailing salt. Returns the 16-byte tag.
pub fn gcm_seal(
    alg: EncrAlg,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; 16], CryptoError> {
    let EncrAlg::AesGcm16 { key_bits } = alg else {
        return Err(CryptoError::Unsupported("AEAD algorithm"));
    };
    let kb = usize::from(key_bits / 8);
    let nonce = gcm_nonce(key, kb, iv)?;
    let k = key.get(..kb).ok_or(CryptoError::Invalid("GCM key"))?;
    match key_bits {
        128 => gcm_with!(aes_gcm::Aes128Gcm, k, nonce, aad, data, seal),
        256 => gcm_with!(aes_gcm::Aes256Gcm, k, nonce, aad, data, seal),
        _ => Err(CryptoError::Unsupported("AES-GCM key length")),
    }
}

/// AES-GCM-16 open in place; `key` includes the trailing salt.
pub fn gcm_open(
    alg: EncrAlg,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), CryptoError> {
    let EncrAlg::AesGcm16 { key_bits } = alg else {
        return Err(CryptoError::Unsupported("AEAD algorithm"));
    };
    let tag: &[u8; 16] = tag.try_into().map_err(|_| CryptoError::Integrity)?;
    let kb = usize::from(key_bits / 8);
    let nonce = gcm_nonce(key, kb, iv)?;
    let k = key.get(..kb).ok_or(CryptoError::Invalid("GCM key"))?;
    match key_bits {
        128 => gcm_with!(aes_gcm::Aes128Gcm, k, nonce, aad, data, tag),
        256 => gcm_with!(aes_gcm::Aes256Gcm, k, nonce, aad, data, tag),
        _ => Err(CryptoError::Unsupported("AES-GCM key length")),
    }
}

/// An IKEv2 integrity transform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Integ {
    HmacMd5_96,
    HmacSha1_96,
    HmacSha2_256_128,
    HmacSha2_384_192,
    HmacSha2_512_256,
}

impl Integ {
    /// IKEv2 "Transform Type 3" identifier.
    pub fn from_id(id: u16) -> Option<Self> {
        Some(match id {
            1 => Self::HmacMd5_96,
            2 => Self::HmacSha1_96,
            12 => Self::HmacSha2_256_128,
            13 => Self::HmacSha2_384_192,
            14 => Self::HmacSha2_512_256,
            _ => return None,
        })
    }

    fn hash(self) -> HashAlg {
        match self {
            Self::HmacMd5_96 => HashAlg::Md5,
            Self::HmacSha1_96 => HashAlg::Sha1,
            Self::HmacSha2_256_128 => HashAlg::Sha256,
            Self::HmacSha2_384_192 => HashAlg::Sha384,
            Self::HmacSha2_512_256 => HashAlg::Sha512,
        }
    }

    /// Key length in bytes.
    pub fn key_len(self) -> usize {
        self.hash().output_len()
    }

    /// Truncated checksum length in bytes.
    pub fn icv_len(self) -> usize {
        match self {
            Self::HmacMd5_96 | Self::HmacSha1_96 => 12,
            Self::HmacSha2_256_128 => 16,
            Self::HmacSha2_384_192 => 24,
            Self::HmacSha2_512_256 => 32,
        }
    }

    /// Truncated HMAC of `data`.
    pub fn compute(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = self.hash().hmac(key, &[data]);
        out.truncate(self.icv_len());
        out
    }

    /// Constant-time comparison of a received checksum.
    pub fn verify(self, key: &[u8], data: &[u8], icv: &[u8]) -> bool {
        let expect = self.compute(key, data);
        expect.len() == icv.len() && bool::from(expect.ct_eq(icv))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbc_round_trip() {
        for alg in [
            EncrAlg::DesCbc,
            EncrAlg::TdesCbc,
            EncrAlg::AesCbc { key_bits: 128 },
            EncrAlg::AesCbc { key_bits: 192 },
            EncrAlg::AesCbc { key_bits: 256 },
        ] {
            let key = vec![7u8; alg.key_len()];
            let iv = vec![9u8; alg.block_len()];
            let plain = vec![0x41u8; alg.block_len() * 3];
            let mut data = plain.clone();
            cbc_encrypt(alg, &key, &iv, &mut data).unwrap();
            assert_ne!(data, plain);
            cbc_decrypt(alg, &key, &iv, &mut data).unwrap();
            assert_eq!(data, plain);
        }
    }

    // FIPS-197 Appendix C.1 (AES-128), used through CBC with a zero IV on one block.
    #[test]
    fn aes128_known_answer() {
        let key = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let mut block = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        cbc_encrypt(
            EncrAlg::AesCbc { key_bits: 128 },
            &key,
            &[0; 16],
            &mut block,
        )
        .unwrap();
        assert_eq!(hex::encode(block), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }

    #[test]
    fn gcm_round_trip_and_tamper() {
        let alg = EncrAlg::AesGcm16 { key_bits: 128 };
        let key = vec![3u8; alg.key_len()];
        let iv = [1u8; 8];
        let mut data = b"inner payloads".to_vec();
        let tag = gcm_seal(alg, &key, &iv, b"aad", &mut data).unwrap();
        let mut copy = data.clone();
        gcm_open(alg, &key, &iv, b"aad", &mut copy, &tag).unwrap();
        assert_eq!(copy, b"inner payloads");
        let mut copy = data.clone();
        assert_eq!(
            gcm_open(alg, &key, &iv, b"AAD", &mut copy, &tag),
            Err(CryptoError::Integrity)
        );
    }

    #[test]
    fn misaligned_cbc_is_an_error() {
        let alg = EncrAlg::AesCbc { key_bits: 128 };
        let mut d = [0u8; 15];
        assert!(cbc_decrypt(alg, &[0; 16], &[0; 16], &mut d).is_err());
    }
}
