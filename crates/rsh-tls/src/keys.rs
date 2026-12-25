//! Server private keys: generation, PKCS#8 import and export, TLS signatures and static-RSA
//! decryption.

use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, Pkcs1v15Sign};
use rsh_base::Env;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use crate::crypto::{EnvRng, HashAlg};

/// Algorithm family of a [`PrivateKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// RSA (any size).
    Rsa,
    /// ECDSA on P-256.
    EcdsaP256,
    /// ECDSA on P-384.
    EcdsaP384,
}

/// Errors creating, loading or using a key.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// Key generation failed.
    #[error("RSA key generation failed: {0}")]
    Generate(String),
    /// The PKCS#8 document is malformed or holds another algorithm.
    #[error("unsupported or malformed PKCS#8 private key")]
    Pkcs8,
    /// Encoding failed.
    #[error("key encoding failed: {0}")]
    Encode(String),
    /// Signing failed.
    #[error("signature failed: {0}")]
    Sign(String),
    /// The signature scheme does not fit this key.
    #[error("signature scheme {0:#06x} does not match this key")]
    SchemeMismatch(u16),
}

/// A server private key.
#[derive(Clone)]
pub enum PrivateKey {
    /// An RSA key.
    Rsa(Box<rsa::PrivateKey>),
    /// An ECDSA P-256 key.
    EcdsaP256(Box<p256::ecdsa::SigningKey>),
    /// An ECDSA P-384 key.
    EcdsaP384(Box<p384::ecdsa::SigningKey>),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({:?}, {} bits)", self.kind(), self.bits())
    }
}

/// Smallest RSA modulus accepted (some product defaults are this weak; the engine does not
/// impose a policy here, the certificate template does).
const MIN_RSA_BITS: usize = 512;
const MAX_RSA_BITS: usize = 8192;

impl PrivateKey {
    /// Generates an RSA key with public exponent `exponent` (normally 65537).
    pub fn generate_rsa(bits: usize, exponent: u64, env: &dyn Env) -> Result<Self, KeyError> {
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
            return Err(KeyError::Generate(format!(
                "unsupported modulus size {bits}"
            )));
        }
        let key = rsa::PrivateKey::new_with_exp_unchecked(
            &mut EnvRng(env),
            bits,
            rsa::BoxedUint::from(exponent),
        )
        .map_err(|e| KeyError::Generate(e.to_string()))?;
        Ok(PrivateKey::Rsa(Box::new(key)))
    }

    /// Generates a P-256 ECDSA key.
    pub fn generate_p256(env: &dyn Env) -> Self {
        use p256::elliptic_curve::Generate;
        PrivateKey::EcdsaP256(Box::new(p256::ecdsa::SigningKey::generate_from_rng(
            &mut EnvRng(env),
        )))
    }

    /// Generates a P-384 ECDSA key.
    pub fn generate_p384(env: &dyn Env) -> Self {
        use p384::elliptic_curve::Generate;
        PrivateKey::EcdsaP384(Box::new(p384::ecdsa::SigningKey::generate_from_rng(
            &mut EnvRng(env),
        )))
    }

    /// Loads an unencrypted PKCS#8 private key (RSA, P-256 or P-384).
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, KeyError> {
        if let Ok(k) = rsa::PrivateKey::from_pkcs8_der(der) {
            return Ok(PrivateKey::Rsa(Box::new(k)));
        }
        if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(PrivateKey::EcdsaP256(Box::new(k)));
        }
        if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(PrivateKey::EcdsaP384(Box::new(k)));
        }
        Err(KeyError::Pkcs8)
    }

    /// Exports the key as unencrypted PKCS#8 DER (so a generated identity can be persisted).
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, KeyError> {
        let doc = match self {
            PrivateKey::Rsa(k) => k.to_pkcs8_der(),
            PrivateKey::EcdsaP256(k) => k.to_pkcs8_der(),
            PrivateKey::EcdsaP384(k) => k.to_pkcs8_der(),
        }
        .map_err(|e| KeyError::Encode(e.to_string()))?;
        Ok(doc.as_bytes().to_vec())
    }

    /// 32 bytes that only the holder of this key can compute, the same for the same key and
    /// `label`. For values that look public but must not be predictable from the certificate
    /// and must survive a restart (ticket key names).
    pub(crate) fn derived(&self, label: &[u8]) -> Vec<u8> {
        let secret = self.to_pkcs8_der().unwrap_or_default();
        crate::crypto::hmac(HashAlg::Sha256, &secret, &[label])
    }

    /// The `SubjectPublicKeyInfo` DER of the public key.
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>, KeyError> {
        let doc = match self {
            PrivateKey::Rsa(k) => k.to_public_key().to_public_key_der(),
            PrivateKey::EcdsaP256(k) => k.verifying_key().to_public_key_der(),
            PrivateKey::EcdsaP384(k) => k.verifying_key().to_public_key_der(),
        }
        .map_err(|e| KeyError::Encode(e.to_string()))?;
        Ok(doc.as_bytes().to_vec())
    }

    /// The content of the `subjectPublicKey` BIT STRING (PKCS#1 `RSAPublicKey` or the
    /// uncompressed point). Its SHA-1 is the usual subject key identifier.
    pub fn public_key_bits(&self) -> Result<Vec<u8>, KeyError> {
        match self {
            PrivateKey::Rsa(k) => k
                .to_public_key()
                .to_pkcs1_der()
                .map(|d| d.as_bytes().to_vec())
                .map_err(|e| KeyError::Encode(e.to_string())),
            PrivateKey::EcdsaP256(k) => {
                Ok(k.verifying_key().to_sec1_point(false).as_bytes().to_vec())
            }
            PrivateKey::EcdsaP384(k) => {
                Ok(k.verifying_key().to_sec1_point(false).as_bytes().to_vec())
            }
        }
    }

    /// Algorithm family.
    pub fn kind(&self) -> KeyKind {
        match self {
            PrivateKey::Rsa(_) => KeyKind::Rsa,
            PrivateKey::EcdsaP256(_) => KeyKind::EcdsaP256,
            PrivateKey::EcdsaP384(_) => KeyKind::EcdsaP384,
        }
    }

    /// Modulus or field size in bits.
    pub fn bits(&self) -> usize {
        match self {
            PrivateKey::Rsa(k) => k.size().saturating_mul(8),
            PrivateKey::EcdsaP256(_) => 256,
            PrivateKey::EcdsaP384(_) => 384,
        }
    }

    /// The named group an ECDSA key lies on.
    pub(crate) fn curve(&self) -> Option<u16> {
        match self {
            PrivateKey::Rsa(_) => None,
            PrivateKey::EcdsaP256(_) => Some(crate::kx::GROUP_P256),
            PrivateKey::EcdsaP384(_) => Some(crate::kx::GROUP_P384),
        }
    }

    pub(crate) fn is_rsa(&self) -> bool {
        matches!(self, PrivateKey::Rsa(_))
    }

    /// Whether this key can produce `scheme` signatures at `version`.
    pub(crate) fn supports_scheme(&self, scheme: u16, version: u16) -> bool {
        let tls13 = version >= 0x0304;
        match (self, scheme) {
            (PrivateKey::Rsa(_), 0x0804..=0x0806) => true,
            (PrivateKey::Rsa(_), 0x0201 | 0x0301 | 0x0401 | 0x0501 | 0x0601) => !tls13,
            (PrivateKey::EcdsaP256(_), 0x0403) => true,
            (PrivateKey::EcdsaP384(_), 0x0503) => true,
            // TLS 1.2 does not bind the ECDSA hash to the curve.
            (PrivateKey::EcdsaP256(_), 0x0203 | 0x0303 | 0x0503 | 0x0603) => !tls13,
            (PrivateKey::EcdsaP384(_), 0x0303 | 0x0403 | 0x0603) => !tls13,
            _ => false,
        }
    }

    /// Signs `message` with `scheme` (TLS 1.2 and 1.3 encodings).
    pub(crate) fn sign(
        &self,
        scheme: u16,
        message: &[u8],
        env: &dyn Env,
    ) -> Result<Vec<u8>, KeyError> {
        let digest = match scheme {
            0x0201 | 0x0203 => HashAlg::Sha1.hash(message),
            // SHA-224 signs and does nothing else here, so it is no `HashAlg`.
            0x0301 | 0x0303 => Sha224::digest(message).to_vec(),
            0x0401 | 0x0403 | 0x0804 => HashAlg::Sha256.hash(message),
            0x0501 | 0x0503 | 0x0805 => HashAlg::Sha384.hash(message),
            0x0601 | 0x0603 | 0x0806 => HashAlg::Sha512.hash(message),
            other => return Err(KeyError::SchemeMismatch(other)),
        };
        let err = |e: &dyn std::fmt::Display| KeyError::Sign(e.to_string());
        match self {
            PrivateKey::Rsa(k) => match scheme {
                0x0201 => k
                    .sign(Pkcs1v15Sign::new::<Sha1>(), &digest)
                    .map_err(|e| err(&e)),
                0x0301 => k
                    .sign(Pkcs1v15Sign::new::<Sha224>(), &digest)
                    .map_err(|e| err(&e)),
                0x0401 => k
                    .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
                    .map_err(|e| err(&e)),
                0x0501 => k
                    .sign(Pkcs1v15Sign::new::<Sha384>(), &digest)
                    .map_err(|e| err(&e)),
                0x0601 => k
                    .sign(Pkcs1v15Sign::new::<Sha512>(), &digest)
                    .map_err(|e| err(&e)),
                0x0804 => k
                    .pss_sign_prehash_with_rng::<Sha256, _>(&mut EnvRng(env), &digest)
                    .map_err(|e| err(&e)),
                0x0805 => k
                    .pss_sign_prehash_with_rng::<Sha384, _>(&mut EnvRng(env), &digest)
                    .map_err(|e| err(&e)),
                0x0806 => k
                    .pss_sign_prehash_with_rng::<Sha512, _>(&mut EnvRng(env), &digest)
                    .map_err(|e| err(&e)),
                other => Err(KeyError::SchemeMismatch(other)),
            },
            PrivateKey::EcdsaP256(k) => ecdsa_p256(k, scheme, &digest),
            PrivateKey::EcdsaP384(k) => ecdsa_p384(k, scheme, &digest),
        }
    }

    /// TLS 1.0/1.1 `ServerKeyExchange` signature: RSA over MD5‖SHA-1 without `DigestInfo`,
    /// ECDSA over SHA-1.
    pub(crate) fn sign_legacy(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        match self {
            PrivateKey::Rsa(k) => {
                let digest = HashAlg::Md5Sha1.hash(message);
                k.sign(Pkcs1v15Sign::new_unprefixed(), &digest)
                    .map_err(|e| KeyError::Sign(e.to_string()))
            }
            PrivateKey::EcdsaP256(k) => ecdsa_p256(k, 0x0203, &HashAlg::Sha1.hash(message)),
            PrivateKey::EcdsaP384(k) => ecdsa_p384(k, 0x0203, &HashAlg::Sha1.hash(message)),
        }
    }

    /// Signs a certificate's `TBSCertificate` with PKCS#1 v1.5 or ECDSA.
    pub(crate) fn sign_certificate(&self, hash: HashAlg, tbs: &[u8]) -> Result<Vec<u8>, KeyError> {
        let digest = hash.hash(tbs);
        let scheme_for = |rsa: u16, ec: u16| if self.is_rsa() { rsa } else { ec };
        let scheme = match hash {
            HashAlg::Sha1 => scheme_for(0x0201, 0x0203),
            HashAlg::Sha256 => scheme_for(0x0401, 0x0403),
            HashAlg::Sha384 => scheme_for(0x0501, 0x0503),
            HashAlg::Sha512 => scheme_for(0x0601, 0x0603),
            HashAlg::Md5Sha1 => return Err(KeyError::SchemeMismatch(0)),
        };
        match self {
            PrivateKey::Rsa(k) => {
                let pad = match hash {
                    HashAlg::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
                    HashAlg::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                    HashAlg::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                    _ => Pkcs1v15Sign::new::<Sha512>(),
                };
                k.sign(pad, &digest)
                    .map_err(|e| KeyError::Sign(e.to_string()))
            }
            PrivateKey::EcdsaP256(k) => ecdsa_p256(k, scheme, &digest),
            PrivateKey::EcdsaP384(k) => ecdsa_p384(k, scheme, &digest),
        }
    }

    /// Length in bytes of an RSA key's modulus.
    pub(crate) fn rsa_modulus_len(&self) -> Option<usize> {
        match self {
            PrivateKey::Rsa(k) => Some(k.size()),
            _ => None,
        }
    }

    /// RSAES-PKCS1-v1_5 decryption of a static-RSA `ClientKeyExchange`. `None` on any failure;
    /// the caller substitutes a random premaster secret (RFC 5246 §7.4.7.1).
    pub(crate) fn decrypt_premaster(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        match self {
            PrivateKey::Rsa(k) => k.decrypt(Pkcs1v15Encrypt, ciphertext).ok(),
            _ => None,
        }
    }
}

fn ecdsa_p256(
    k: &p256::ecdsa::SigningKey,
    scheme: u16,
    digest: &[u8],
) -> Result<Vec<u8>, KeyError> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    if !matches!(scheme, 0x0203 | 0x0303 | 0x0403 | 0x0503 | 0x0603) {
        return Err(KeyError::SchemeMismatch(scheme));
    }
    let sig: p256::ecdsa::DerSignature = k
        .sign_prehash(digest)
        .map_err(|e| KeyError::Sign(e.to_string()))?;
    Ok(sig.as_bytes().to_vec())
}

fn ecdsa_p384(
    k: &p384::ecdsa::SigningKey,
    scheme: u16,
    digest: &[u8],
) -> Result<Vec<u8>, KeyError> {
    use p384::ecdsa::signature::hazmat::PrehashSigner;
    if !matches!(scheme, 0x0203 | 0x0303 | 0x0403 | 0x0503 | 0x0603) {
        return Err(KeyError::SchemeMismatch(scheme));
    }
    let sig: p384::ecdsa::DerSignature = k
        .sign_prehash(digest)
        .map_err(|e| KeyError::Sign(e.to_string()))?;
    Ok(sig.as_bytes().to_vec())
}
