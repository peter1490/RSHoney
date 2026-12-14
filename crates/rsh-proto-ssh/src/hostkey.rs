//! Host keys: key material supplied by the caller, signing for the key exchange.
//!
//! The persona lists the host-key *algorithms* offered; the caller supplies one key per key
//! type through a [`HostKeySet`]. Keys are per decoy (the anti-detection checklist forbids
//! sharing them) and never part of the serialisable persona.

use base64::Engine as _;
use p256::elliptic_curve::Generate as _;
use rsa::traits::PublicKeyParts;
use rsh_base::Env;
use sha2::Digest;
use signature::{RandomizedSigner, SignatureEncoding, Signer};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::rng::EnvRng;
use crate::wire::{Reader, Writer, mpint_magnitude};

/// Errors loading or using a host key.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HostKeyError {
    /// The key text or bytes could not be parsed.
    #[error("invalid host key: {0}")]
    Invalid(String),
    /// The key cannot produce signatures for the requested algorithm.
    #[error("host key cannot sign with {0}")]
    WrongAlgorithm(String),
    /// The signature operation failed.
    #[error("signing failed")]
    SigningFailed,
}

#[derive(Clone)]
enum KeyMaterial {
    Ed25519(Box<ed25519_dalek::SigningKey>),
    P256(Box<p256::ecdsa::SigningKey>),
    P384(Box<p384::ecdsa::SigningKey>),
    P521(Box<p521::ecdsa::SigningKey>),
    Rsa(Box<rsa::PrivateKey>),
}

/// One host key.
#[derive(Clone)]
pub struct HostKey {
    material: KeyMaterial,
    blob: Vec<u8>,
}

impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostKey")
            .field("type", &self.key_type())
            .field("fingerprint", &self.fingerprint_sha256())
            .finish()
    }
}

fn ecdsa_blob(curve: &str, point: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(&format!("ecdsa-sha2-{curve}"))
        .str(curve)
        .string(point);
    w.into_vec()
}

impl HostKey {
    /// An Ed25519 key from its 32-byte seed.
    pub fn ed25519_from_seed(seed: &[u8; 32]) -> Self {
        let sk = ed25519_dalek::SigningKey::from_bytes(seed);
        let mut w = Writer::new();
        w.str("ssh-ed25519").string(&sk.verifying_key().to_bytes());
        Self {
            blob: w.into_vec(),
            material: KeyMaterial::Ed25519(Box::new(sk)),
        }
    }

    /// An ECDSA key on NIST P-256 from its big-endian private scalar.
    pub fn ecdsa_p256_from_scalar(scalar: &[u8]) -> Result<Self, HostKeyError> {
        let sk = p256::ecdsa::SigningKey::from_slice(scalar)
            .map_err(|_| HostKeyError::Invalid("bad P-256 scalar".into()))?;
        let point = sk.verifying_key().to_sec1_point(false);
        Ok(Self {
            blob: ecdsa_blob("nistp256", point.as_bytes()),
            material: KeyMaterial::P256(Box::new(sk)),
        })
    }

    /// An ECDSA key on NIST P-384 from its big-endian private scalar.
    pub fn ecdsa_p384_from_scalar(scalar: &[u8]) -> Result<Self, HostKeyError> {
        let sk = p384::ecdsa::SigningKey::from_slice(scalar)
            .map_err(|_| HostKeyError::Invalid("bad P-384 scalar".into()))?;
        let point = sk.verifying_key().to_sec1_point(false);
        Ok(Self {
            blob: ecdsa_blob("nistp384", point.as_bytes()),
            material: KeyMaterial::P384(Box::new(sk)),
        })
    }

    /// An ECDSA key on NIST P-521 from its big-endian private scalar.
    pub fn ecdsa_p521_from_scalar(scalar: &[u8]) -> Result<Self, HostKeyError> {
        let sk = p521::ecdsa::SigningKey::from_slice(scalar)
            .map_err(|_| HostKeyError::Invalid("bad P-521 scalar".into()))?;
        let point = sk.verifying_key().to_sec1_point(false);
        Ok(Self {
            blob: ecdsa_blob("nistp521", point.as_bytes()),
            material: KeyMaterial::P521(Box::new(sk)),
        })
    }

    /// An RSA key from its components (big-endian magnitudes).
    pub fn rsa_from_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        p: &[u8],
        q: &[u8],
    ) -> Result<Self, HostKeyError> {
        let big = |b: &[u8]| rsa::BoxedUint::from_be_slice_vartime(b);
        let key = rsa::PrivateKey::from_components(big(n), big(e), big(d), vec![big(p), big(q)])
            .map_err(|e| HostKeyError::Invalid(format!("RSA: {e}")))?;
        Ok(Self::from_rsa(key))
    }

    fn from_rsa(key: rsa::PrivateKey) -> Self {
        let mut w = Writer::new();
        w.str("ssh-rsa")
            .mpint_unsigned(&key.e_bytes())
            .mpint_unsigned(&key.n_bytes());
        Self {
            blob: w.into_vec(),
            material: KeyMaterial::Rsa(Box::new(key)),
        }
    }

    /// Generates a fresh key with environment randomness. `kind` is `ssh-ed25519`,
    /// `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` or `ssh-rsa`
    /// (3072 bits; slow in debug builds).
    pub fn generate(kind: &str, env: &dyn Env) -> Result<Self, HostKeyError> {
        match kind {
            "ssh-ed25519" => {
                let mut seed = Zeroizing::new([0u8; 32]);
                env.fill_random(seed.as_mut());
                Ok(Self::ed25519_from_seed(&seed))
            }
            "ecdsa-sha2-nistp256" => {
                let sk = p256::ecdsa::SigningKey::generate_from_rng(&mut EnvRng(env));
                Self::ecdsa_p256_from_scalar(&sk.to_bytes())
            }
            "ecdsa-sha2-nistp384" => {
                let sk = p384::ecdsa::SigningKey::generate_from_rng(&mut EnvRng(env));
                Self::ecdsa_p384_from_scalar(&sk.to_bytes())
            }
            "ecdsa-sha2-nistp521" => {
                let sk = p521::ecdsa::SigningKey::generate_from_rng(&mut EnvRng(env));
                Self::ecdsa_p521_from_scalar(&sk.to_bytes())
            }
            "ssh-rsa" => {
                let key = rsa::PrivateKey::new(&mut EnvRng(env), 3072)
                    .map_err(|e| HostKeyError::Invalid(format!("RSA generation: {e}")))?;
                Ok(Self::from_rsa(key))
            }
            other => Err(HostKeyError::Invalid(format!("unknown key type {other}"))),
        }
    }

    /// Parses an unencrypted OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`,
    /// as written by `ssh-keygen`).
    pub fn from_openssh(text: &str) -> Result<Self, HostKeyError> {
        let bad = |m: &str| HostKeyError::Invalid(m.to_owned());
        let begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
        let end = "-----END OPENSSH PRIVATE KEY-----";
        let start = text.find(begin).ok_or_else(|| bad("missing BEGIN line"))?;
        let body_start = start.saturating_add(begin.len());
        let stop = text
            .get(body_start..)
            .and_then(|t| t.find(end))
            .ok_or_else(|| bad("missing END line"))?;
        let body: String = text
            .get(body_start..body_start.saturating_add(stop))
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(body.as_bytes())
                .map_err(|_| bad("bad base64"))?,
        );
        let trunc = |_| bad("truncated key");
        let mut r = Reader::new(&raw);
        if r.bytes(15).map_err(trunc)? != b"openssh-key-v1\0" {
            return Err(bad("not an openssh-key-v1 key"));
        }
        let cipher = r.string().map_err(trunc)?;
        let kdf = r.string().map_err(trunc)?;
        let _kdf_options = r.string().map_err(trunc)?;
        if cipher != b"none" || kdf != b"none" {
            return Err(bad("encrypted keys are not supported"));
        }
        let nkeys = r.u32().map_err(trunc)?;
        if nkeys != 1 {
            return Err(bad("exactly one key expected"));
        }
        let _public = r.string().map_err(trunc)?;
        let private = r.string().map_err(trunc)?;
        let mut p = Reader::new(private);
        let check1 = p.u32().map_err(trunc)?;
        let check2 = p.u32().map_err(trunc)?;
        if check1 != check2 {
            return Err(bad("check integers differ (encrypted key?)"));
        }
        let kind = p.string().map_err(trunc)?;
        match kind {
            b"ssh-ed25519" => {
                let _pk = p.string().map_err(trunc)?;
                let sk = p.string().map_err(trunc)?;
                let seed: [u8; 32] = sk
                    .get(..32)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| bad("short Ed25519 key"))?;
                Ok(Self::ed25519_from_seed(&seed))
            }
            b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
                let _curve = p.string().map_err(trunc)?;
                let _point = p.string().map_err(trunc)?;
                let d = mpint_magnitude(p.mpint().map_err(trunc)?)
                    .ok_or_else(|| bad("negative scalar"))?;
                let width = match kind {
                    b"ecdsa-sha2-nistp256" => 32,
                    b"ecdsa-sha2-nistp384" => 48,
                    _ => 66,
                };
                let padded = left_pad(d, width).ok_or_else(|| bad("scalar too long"))?;
                match kind {
                    b"ecdsa-sha2-nistp256" => Self::ecdsa_p256_from_scalar(&padded),
                    b"ecdsa-sha2-nistp384" => Self::ecdsa_p384_from_scalar(&padded),
                    _ => Self::ecdsa_p521_from_scalar(&padded),
                }
            }
            b"ssh-rsa" => {
                let n = p.mpint().map_err(trunc)?;
                let e = p.mpint().map_err(trunc)?;
                let d = p.mpint().map_err(trunc)?;
                let _iqmp = p.mpint().map_err(trunc)?;
                let pp = p.mpint().map_err(trunc)?;
                let q = p.mpint().map_err(trunc)?;
                let m = |b| mpint_magnitude(b).ok_or_else(|| bad("negative RSA component"));
                Self::rsa_from_components(m(n)?, m(e)?, m(d)?, m(pp)?, m(q)?)
            }
            other => Err(bad(&format!(
                "unsupported key type {}",
                String::from_utf8_lossy(other)
            ))),
        }
    }

    /// Key type as it appears in the public-key blob (`ssh-ed25519`, `ecdsa-sha2-nistp256`,
    /// `ssh-rsa`…).
    pub fn key_type(&self) -> &'static str {
        match self.material {
            KeyMaterial::Ed25519(_) => "ssh-ed25519",
            KeyMaterial::P256(_) => "ecdsa-sha2-nistp256",
            KeyMaterial::P384(_) => "ecdsa-sha2-nistp384",
            KeyMaterial::P521(_) => "ecdsa-sha2-nistp521",
            KeyMaterial::Rsa(_) => "ssh-rsa",
        }
    }

    /// Whether this key signs for the host-key algorithm `alg`.
    pub fn supports(&self, alg: &str) -> bool {
        match self.material {
            KeyMaterial::Rsa(_) => matches!(alg, "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512"),
            _ => alg == self.key_type(),
        }
    }

    /// The public-key blob (`K_S`).
    pub fn public_blob(&self) -> &[u8] {
        &self.blob
    }

    /// `SHA256:` fingerprint of the public key, as `ssh-keygen -l` prints it.
    pub fn fingerprint_sha256(&self) -> String {
        fingerprint_sha256(&self.blob)
    }

    /// The public key in `authorized_keys` / `known_hosts` format.
    pub fn openssh_public(&self) -> String {
        format!(
            "{} {}",
            self.key_type(),
            base64::engine::general_purpose::STANDARD.encode(&self.blob)
        )
    }

    /// Signs `data` for the host-key algorithm `alg`; returns the signature blob
    /// (`string alg || string signature`).
    pub fn sign(&self, alg: &str, data: &[u8], env: &dyn Env) -> Result<Vec<u8>, HostKeyError> {
        if !self.supports(alg) {
            return Err(HostKeyError::WrongAlgorithm(alg.to_owned()));
        }
        let mut w = Writer::new();
        w.str(alg);
        match &self.material {
            KeyMaterial::Ed25519(sk) => {
                let sig = sk.sign(data);
                w.string(&sig.to_bytes());
            }
            KeyMaterial::P256(sk) => {
                let sig: p256::ecdsa::Signature = sk.sign(data);
                let (r, s) = sig.split_bytes();
                w.string(&ecdsa_rs(&r, &s));
            }
            KeyMaterial::P384(sk) => {
                let sig: p384::ecdsa::Signature = sk.sign(data);
                let (r, s) = sig.split_bytes();
                w.string(&ecdsa_rs(&r, &s));
            }
            KeyMaterial::P521(sk) => {
                let sig: p521::ecdsa::Signature = sk.sign(data);
                let (r, s) = sig.split_bytes();
                w.string(&ecdsa_rs(&r, &s));
            }
            KeyMaterial::Rsa(key) => {
                let mut rng = EnvRng(env);
                let sig = match alg {
                    "rsa-sha2-256" => {
                        rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new((**key).clone())
                            .try_sign_with_rng(&mut rng, data)
                            .map(|s| s.to_vec())
                    }
                    "rsa-sha2-512" => {
                        rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new((**key).clone())
                            .try_sign_with_rng(&mut rng, data)
                            .map(|s| s.to_vec())
                    }
                    _ => rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new((**key).clone())
                        .try_sign_with_rng(&mut rng, data)
                        .map(|s| s.to_vec()),
                }
                .map_err(|_| HostKeyError::SigningFailed)?;
                w.string(&sig);
            }
        }
        Ok(w.into_vec())
    }
}

fn ecdsa_rs(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.mpint_unsigned(r).mpint_unsigned(s);
    w.into_vec()
}

/// Left-pads a big-endian magnitude to `width` bytes.
pub(crate) fn left_pad(b: &[u8], width: usize) -> Option<Vec<u8>> {
    let pad = width.checked_sub(b.len())?;
    let mut out = vec![0u8; pad];
    out.extend_from_slice(b);
    Some(out)
}

/// `SHA256:<base64 without padding>` of a public-key blob.
pub fn fingerprint_sha256(blob: &[u8]) -> String {
    let digest = sha2::Sha256::digest(blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// The host keys of one decoy, at most one per key type.
#[derive(Clone, Debug, Default)]
pub struct HostKeySet {
    keys: Vec<HostKey>,
}

impl HostKeySet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a key, replacing any key of the same type.
    pub fn insert(&mut self, key: HostKey) {
        self.keys.retain(|k| k.key_type() != key.key_type());
        self.keys.push(key);
    }

    /// Builder form of [`HostKeySet::insert`].
    pub fn with(mut self, key: HostKey) -> Self {
        self.insert(key);
        self
    }

    /// The key that signs for host-key algorithm `alg`.
    pub fn for_algorithm(&self, alg: &str) -> Option<&HostKey> {
        self.keys.iter().find(|k| k.supports(alg))
    }

    /// All keys.
    pub fn keys(&self) -> &[HostKey] {
        &self.keys
    }

    /// Whether some key has exactly this public blob.
    pub fn contains_blob(&self, blob: &[u8]) -> bool {
        self.keys.iter().any(|k| k.public_blob() == blob)
    }

    /// Host-key algorithms of `offered` without key material in this set.
    pub fn missing<'a>(&self, offered: &'a [String]) -> Vec<&'a str> {
        offered
            .iter()
            .filter(|a| crate::algorithms::host_key_supported(a))
            .filter(|a| self.for_algorithm(a).is_none())
            .map(String::as_str)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn ed25519_sign_verifies() {
        let env = TestEnv::default();
        let k = HostKey::generate("ssh-ed25519", &env).expect("key");
        let sig = k.sign("ssh-ed25519", b"hello", &env).expect("sign");
        assert_eq!(
            crate::userkey::verify_signature(k.public_blob(), "ssh-ed25519", &sig, b"hello"),
            crate::userkey::SignatureCheck::Valid
        );
        assert!(k.fingerprint_sha256().starts_with("SHA256:"));
    }

    #[test]
    fn ecdsa_sign_verifies() {
        let env = TestEnv::default();
        for kind in [
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ] {
            let k = HostKey::generate(kind, &env).expect("key");
            let sig = k.sign(kind, b"data", &env).expect("sign");
            assert_eq!(
                crate::userkey::verify_signature(k.public_blob(), kind, &sig, b"data"),
                crate::userkey::SignatureCheck::Valid,
                "{kind}"
            );
            assert_eq!(
                crate::userkey::verify_signature(k.public_blob(), kind, &sig, b"other"),
                crate::userkey::SignatureCheck::Invalid,
                "{kind}"
            );
        }
    }
}
