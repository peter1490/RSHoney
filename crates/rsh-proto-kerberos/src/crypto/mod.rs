//! Kerberos cryptosystems: string-to-key, encryption, checksums.
//!
//! Implemented on maintained RustCrypto primitives (`aes`, `hmac`, `sha1`, `sha2`, `md-5`,
//! `md4`, `rc4`, `pbkdf2`):
//!
//! | etype | name | specification | published vectors used in tests |
//! |---|---|---|---|
//! | 17 | aes128-cts-hmac-sha1-96 | RFC 3962 on RFC 3961 | RFC 3961 A.1 (n-fold), RFC 3962 B (string-to-key, CBC-CTS) |
//! | 18 | aes256-cts-hmac-sha1-96 | RFC 3962 on RFC 3961 | same |
//! | 19 | aes128-cts-hmac-sha256-128 | RFC 8009 | RFC 8009 A (string-to-key, key derivation, encryption, checksum) |
//! | 20 | aes256-cts-hmac-sha384-192 | RFC 8009 | same |
//! | 23 | rc4-hmac | RFC 4757 | RFC 4757 §2 (string-to-key "foo"), RFC 6229 (RC4), RFC 2202 (HMAC-MD5) |
//!
//! Keys are wiped on drop and never printed. There is deliberately no function that turns
//! externally supplied key bytes into key material the KDC uses for issuing: see
//! [`crate::principal::PlantedKeys`] and [`crate::state::DecoySecrets`].

mod aes_sha1;
mod aes_sha2;
mod cts;
mod nfold;
mod rc4hmac;

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use cts::{cts_decrypt, cts_encrypt};
pub use nfold::nfold;

/// Number of string-to-key derivations performed by this process. Used by tests to prove
/// that requests never trigger a derivation from attacker-supplied data.
static DERIVATIONS: AtomicU64 = AtomicU64::new(0);

/// How many string-to-key derivations this process has run.
pub fn derivation_count() -> u64 {
    DERIVATIONS.load(Ordering::SeqCst)
}

/// A supported encryption type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "i32", into = "i32")]
pub enum Etype {
    /// aes128-cts-hmac-sha1-96 (17).
    Aes128Sha1,
    /// aes256-cts-hmac-sha1-96 (18).
    Aes256Sha1,
    /// aes128-cts-hmac-sha256-128 (19).
    Aes128Sha256,
    /// aes256-cts-hmac-sha384-192 (20).
    Aes256Sha384,
    /// rc4-hmac (23).
    Rc4Hmac,
}

impl TryFrom<i32> for Etype {
    type Error = String;
    fn try_from(v: i32) -> Result<Self, String> {
        Etype::from_id(v).ok_or_else(|| format!("encryption type {v} is not implemented"))
    }
}

impl From<Etype> for i32 {
    fn from(e: Etype) -> i32 {
        e.id()
    }
}

impl Etype {
    /// Every implemented type.
    pub const ALL: [Etype; 5] = [
        Etype::Aes256Sha1,
        Etype::Aes128Sha1,
        Etype::Aes256Sha384,
        Etype::Aes128Sha256,
        Etype::Rc4Hmac,
    ];

    /// The type with IANA number `id`, if implemented.
    pub fn from_id(id: i32) -> Option<Self> {
        match id {
            17 => Some(Self::Aes128Sha1),
            18 => Some(Self::Aes256Sha1),
            19 => Some(Self::Aes128Sha256),
            20 => Some(Self::Aes256Sha384),
            23 => Some(Self::Rc4Hmac),
            _ => None,
        }
    }

    /// IANA number.
    pub fn id(self) -> i32 {
        match self {
            Self::Aes128Sha1 => 17,
            Self::Aes256Sha1 => 18,
            Self::Aes128Sha256 => 19,
            Self::Aes256Sha384 => 20,
            Self::Rc4Hmac => 23,
        }
    }

    /// Registered name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Sha1 => "aes128-cts-hmac-sha1-96",
            Self::Aes256Sha1 => "aes256-cts-hmac-sha1-96",
            Self::Aes128Sha256 => "aes128-cts-hmac-sha256-128",
            Self::Aes256Sha384 => "aes256-cts-hmac-sha384-192",
            Self::Rc4Hmac => "rc4-hmac",
        }
    }

    /// Protocol key length in octets.
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Sha1 | Self::Aes128Sha256 | Self::Rc4Hmac => 16,
            Self::Aes256Sha1 | Self::Aes256Sha384 => 32,
        }
    }

    /// The mandatory checksum type of this encryption type.
    pub fn checksum_type(self) -> i32 {
        match self {
            Self::Aes128Sha1 => 15,
            Self::Aes256Sha1 => 16,
            Self::Aes128Sha256 => 19,
            Self::Aes256Sha384 => 20,
            Self::Rc4Hmac => -138,
        }
    }

    /// Default string-to-key iteration count (`None`: the type takes no parameters).
    pub fn default_iterations(self) -> Option<u32> {
        match self {
            Self::Aes128Sha1 | Self::Aes256Sha1 => Some(4096),
            Self::Aes128Sha256 | Self::Aes256Sha384 => Some(32_768),
            Self::Rc4Hmac => None,
        }
    }

    /// Whether the type uses a salt in string-to-key.
    pub fn uses_salt(self) -> bool {
        !matches!(self, Self::Rc4Hmac)
    }

    /// Confounder length in octets.
    pub fn confounder_len(self) -> usize {
        match self {
            Self::Rc4Hmac => 8,
            _ => 16,
        }
    }

    /// Length of the integrity tag appended (AES) or prepended (RC4) to ciphertexts.
    pub fn mac_len(self) -> usize {
        match self {
            Self::Aes128Sha1 | Self::Aes256Sha1 => 12,
            Self::Aes128Sha256 => 16,
            Self::Aes256Sha384 => 24,
            Self::Rc4Hmac => 16,
        }
    }

    /// Smallest valid ciphertext.
    pub fn min_ciphertext(self) -> usize {
        match self {
            Self::Rc4Hmac => 24,
            _ => 16usize.saturating_add(self.mac_len()),
        }
    }
}

/// Failure of a cryptographic operation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Integrity check failed (wrong key or tampered data).
    #[error("integrity check failed")]
    Integrity,
    /// Ciphertext too short or of the wrong shape.
    #[error("bad ciphertext length")]
    Length,
    /// Key of the wrong length or type.
    #[error("bad key")]
    BadKey,
    /// The checksum type is not implemented or not compatible with the key.
    #[error("unsupported checksum type {0}")]
    UnsupportedChecksum(i32),
    /// String-to-key parameters out of range.
    #[error("bad string-to-key parameters")]
    BadParams,
}

/// A protocol key. Wiped on drop; its bytes are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    etype: Etype,
    bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({}, <redacted>)", self.etype.name())
    }
}

impl Key {
    /// A key from raw bytes. Used for session keys received inside messages this decoy
    /// decrypted, and for published test vectors. The KDC never accepts long-term keys this
    /// way: see the module documentation.
    pub fn from_bytes(etype: Etype, bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != etype.key_len() {
            return Err(CryptoError::BadKey);
        }
        Ok(Self {
            etype,
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    /// A random key of type `etype` from `env`.
    pub fn random(etype: Etype, env: &dyn rsh_base::Env) -> Self {
        let mut bytes = Zeroizing::new(vec![0u8; etype.key_len()]);
        env.fill_random(&mut bytes);
        Self { etype, bytes }
    }

    /// The encryption type.
    pub fn etype(&self) -> Etype {
        self.etype
    }

    /// The raw key bytes (for encoding an EncryptionKey inside an encrypted part).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// String-to-key. `params` is the RFC 3961 string-to-key parameter string (`None`: the type's
/// default). The password is the UTF-8 encoding of the pass phrase.
pub fn string_to_key(
    etype: Etype,
    password: &[u8],
    salt: &[u8],
    params: Option<&[u8]>,
) -> Result<Key, CryptoError> {
    DERIVATIONS.fetch_add(1, Ordering::SeqCst);
    let iterations = match (etype.default_iterations(), params) {
        (None, None) => 0,
        (None, Some(_)) => return Err(CryptoError::BadParams),
        (Some(d), None) => d,
        (Some(_), Some(p)) => {
            let arr: [u8; 4] = p.try_into().map_err(|_| CryptoError::BadParams)?;
            let n = u32::from_be_bytes(arr);
            // 0 means 2^32 iterations: refuse rather than spend hours.
            if n == 0 || n > MAX_ITERATIONS {
                return Err(CryptoError::BadParams);
            }
            n
        }
    };
    let bytes = match etype {
        Etype::Aes128Sha1 | Etype::Aes256Sha1 => {
            aes_sha1::string_to_key(etype.key_len(), password, salt, iterations)?
        }
        Etype::Aes128Sha256 | Etype::Aes256Sha384 => {
            aes_sha2::string_to_key(etype, password, salt, iterations)?
        }
        Etype::Rc4Hmac => rc4hmac::string_to_key(password),
    };
    Key::from_bytes(etype, &bytes)
}

/// Highest iteration count accepted in string-to-key parameters.
pub const MAX_ITERATIONS: u32 = 10_000_000;

/// Encrypts `plaintext` for key usage `usage`. `confounder` must be
/// [`Etype::confounder_len`] random octets (from `Env`).
pub fn encrypt(
    key: &Key,
    usage: u32,
    plaintext: &[u8],
    confounder: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if confounder.len() != key.etype.confounder_len() {
        return Err(CryptoError::Length);
    }
    match key.etype {
        Etype::Aes128Sha1 | Etype::Aes256Sha1 => {
            aes_sha1::encrypt(key.bytes(), usage, plaintext, confounder)
        }
        Etype::Aes128Sha256 | Etype::Aes256Sha384 => {
            aes_sha2::encrypt(key.etype, key.bytes(), usage, plaintext, confounder)
        }
        Etype::Rc4Hmac => rc4hmac::encrypt(key.bytes(), usage, plaintext, confounder),
    }
}

/// Encrypts with a fresh confounder drawn from `env`.
pub fn encrypt_with_env(
    key: &Key,
    usage: u32,
    plaintext: &[u8],
    env: &dyn rsh_base::Env,
) -> Result<Vec<u8>, CryptoError> {
    let mut conf = vec![0u8; key.etype.confounder_len()];
    env.fill_random(&mut conf);
    encrypt(key, usage, plaintext, &conf)
}

/// Decrypts and verifies a ciphertext for key usage `usage`.
pub fn decrypt(key: &Key, usage: u32, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < key.etype.min_ciphertext() {
        return Err(CryptoError::Length);
    }
    match key.etype {
        Etype::Aes128Sha1 | Etype::Aes256Sha1 => aes_sha1::decrypt(key.bytes(), usage, ciphertext),
        Etype::Aes128Sha256 | Etype::Aes256Sha384 => {
            aes_sha2::decrypt(key.etype, key.bytes(), usage, ciphertext)
        }
        Etype::Rc4Hmac => rc4hmac::decrypt(key.bytes(), usage, ciphertext),
    }
}

/// The checksum of `data` of type `cksumtype` with `key` for `usage`. The unkeyed types
/// rsa-md4 (2), rsa-md5 (7) and sha1 (14) ignore the key; hmac-md5 (-138, RFC 4757) takes the
/// octets of any key; every other type must be the one of the key's encryption type.
pub fn checksum(
    cksumtype: i32,
    key: &Key,
    usage: u32,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match cksumtype {
        RSA_MD4 => {
            use md4::Digest;
            return Ok(md4::Md4::digest(data).to_vec());
        }
        RSA_MD5 => {
            use md5::Digest;
            return Ok(md5::Md5::digest(data).to_vec());
        }
        SHA1 => {
            use sha1::Digest;
            return Ok(sha1::Sha1::digest(data).to_vec());
        }
        HMAC_MD5 => return Ok(rc4hmac::checksum(key.bytes(), usage, data)),
        _ => {}
    }
    if cksumtype != key.etype.checksum_type() {
        return Err(CryptoError::UnsupportedChecksum(cksumtype));
    }
    Ok(match key.etype {
        Etype::Aes128Sha1 | Etype::Aes256Sha1 => aes_sha1::checksum(key.bytes(), usage, data)?,
        Etype::Aes128Sha256 | Etype::Aes256Sha384 => {
            aes_sha2::checksum(key.etype, key.bytes(), usage, data)?
        }
        Etype::Rc4Hmac => rc4hmac::checksum(key.bytes(), usage, data),
    })
}

/// Verifies a checksum in constant time.
pub fn verify_checksum(
    cksumtype: i32,
    key: &Key,
    usage: u32,
    data: &[u8],
    expected: &[u8],
) -> Result<bool, CryptoError> {
    let got = checksum(cksumtype, key, usage, data)?;
    Ok(ct_eq(&got, expected))
}

/// The pseudo-random function of the key's encryption type (RFC 3961 §5.3 and RFC 3962 for
/// the SHA-1 types, RFC 8009 §5 for the SHA-2 types; HMAC-SHA1 for rc4-hmac, as MIT does).
pub fn prf(key: &Key, input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match key.etype {
        Etype::Aes128Sha1 | Etype::Aes256Sha1 => aes_sha1::prf(key.bytes(), input),
        Etype::Aes128Sha256 | Etype::Aes256Sha384 => aes_sha2::prf(key.etype, key.bytes(), input),
        Etype::Rc4Hmac => rc4hmac::prf(key.bytes(), input),
    }
}

/// PRF+ of RFC 6113 §5.1: `len` octets of PRF(key, n || pepper) for n = 1, 2, …
fn prf_plus(key: &Key, pepper: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(Vec::with_capacity(len.saturating_add(64)));
    let mut input = Vec::with_capacity(pepper.len().saturating_add(1));
    input.push(1u8);
    input.extend_from_slice(pepper);
    while out.len() < len {
        out.extend_from_slice(&prf(key, &input)?);
        match input.first_mut() {
            Some(n) if *n < u8::MAX => *n += 1,
            _ => return Err(CryptoError::Length),
        }
    }
    out.truncate(len);
    Ok(out)
}

/// KRB-FX-CF2 (RFC 6113 §5.1): the key of `first`'s type combining both keys, each bound to its
/// pepper. FAST derives its armor, challenge and strengthened reply keys with it.
pub fn fx_cf2(
    first: &Key,
    second: &Key,
    pepper1: &[u8],
    pepper2: &[u8],
) -> Result<Key, CryptoError> {
    let n = first.etype.key_len();
    let mut a = prf_plus(first, pepper1, n)?;
    let b = prf_plus(second, pepper2, n)?;
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= y;
    }
    Key::from_bytes(first.etype, &a)
}

/// The unkeyed rsa-md4 checksum type.
pub const RSA_MD4: i32 = 2;
/// The unkeyed rsa-md5 checksum type.
pub const RSA_MD5: i32 = 7;
/// The unkeyed sha1 checksum type.
pub const SHA1: i32 = 14;
/// The hmac-md5 checksum type of RFC 4757.
pub const HMAC_MD5: i32 = -138;

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Exposes internal building blocks to the crate's tests (known-answer vectors).
#[doc(hidden)]
pub mod vectors {
    /// RFC 3961 DK for aes-sha1 types.
    pub fn dk_aes(key: &[u8], constant: &[u8]) -> Option<Vec<u8>> {
        super::aes_sha1::dk(key, constant).ok()
    }
    /// RFC 8009 KDF-HMAC-SHA2.
    pub fn kdf_sha2(etype: super::Etype, key: &[u8], label: &[u8], bits: usize) -> Option<Vec<u8>> {
        super::aes_sha2::kdf(etype, key, label, bits).ok()
    }
    /// RFC 3962 PBKDF2 intermediate (tkey).
    pub fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, salt, iterations, &mut out);
        out
    }
    /// RFC 8009 encryption with explicit derived keys (Ke, Ki) and confounder.
    pub fn sha2_encrypt_raw(
        etype: super::Etype,
        ke: &[u8],
        ki: &[u8],
        plaintext: &[u8],
        confounder: &[u8],
    ) -> Option<Vec<u8>> {
        super::aes_sha2::encrypt_with_keys(etype, ke, ki, plaintext, confounder).ok()
    }
    /// RFC 8009 checksum with an explicit Kc.
    pub fn sha2_checksum_raw(etype: super::Etype, kc: &[u8], data: &[u8]) -> Vec<u8> {
        super::aes_sha2::mac(etype, kc, data)
    }
}
