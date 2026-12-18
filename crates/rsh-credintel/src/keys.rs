//! Keys, key providers and keyed hashes.
//!
//! Two families of keys are used, each with key identifiers so they can rotate:
//!
//! * **encryption keys** seal clear secrets with an AEAD ([`crate::seal`]);
//! * **peppers** key the HMAC-SHA-256 that turns a secret into a [`KeyedHash`], so equal
//!   secrets can be grouped and compared without anyone being able to run a dictionary
//!   against the stored hashes unless they also hold the pepper.
//!
//! Keys are held outside the events store (docs/07 §4) and reach this crate only through the
//! [`KeyProvider`] trait. [`InMemoryKeyProvider`] is for tests and single-node setups.

use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use parking_lot::RwLock;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;

use crate::secret::KeyMaterial;

/// Identifier of a key (for example `enc-2026-12` or a KMS key version).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(String);

impl KeyId {
    /// Wraps an identifier.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Failure to obtain a key.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// No key with this identifier is known (retired or never installed).
    #[error("unknown key id `{0}`")]
    UnknownKey(KeyId),
    /// No current key is configured for this purpose.
    #[error("no current {0} key configured")]
    NoCurrentKey(&'static str),
    /// The backing key service failed.
    #[error("key provider unavailable: {0}")]
    Unavailable(String),
}

/// Source of encryption keys and hashing peppers. Implemented by the deployment over its key
/// management service.
pub trait KeyProvider: Send + Sync + 'static {
    /// Identifier of the key new secrets are sealed with.
    fn current_encryption_key_id(&self) -> Result<KeyId, KeyError>;
    /// Encryption key material by identifier (current or retired-but-readable).
    fn encryption_key(&self, id: &KeyId) -> Result<KeyMaterial, KeyError>;
    /// Identifier of the pepper new keyed hashes are computed with.
    fn current_pepper_id(&self) -> Result<KeyId, KeyError>;
    /// Pepper material by identifier.
    fn pepper(&self, id: &KeyId) -> Result<KeyMaterial, KeyError>;
    /// Every pepper identifier still in use. Matchers that precompute hashes (honey
    /// credentials) compute one per pepper.
    fn pepper_ids(&self) -> Vec<KeyId>;
}

/// An HMAC-SHA-256 of a value under a named pepper. Equal values under the same pepper give
/// equal hashes; the value cannot be recovered or brute-forced without the pepper.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KeyedHash {
    /// Pepper used.
    pub key_id: KeyId,
    /// The 32-byte HMAC, hex-encoded in JSON.
    #[serde(serialize_with = "ser_hex32", deserialize_with = "de_hex32")]
    pub value: [u8; 32],
}

impl KeyedHash {
    /// The first 16 bytes, used as a compact map key inside detectors.
    pub fn short(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.value[..16]);
        out
    }

    /// Hex of the whole HMAC.
    pub fn to_hex(&self) -> String {
        hex::encode(self.value)
    }
}

impl fmt::Debug for KeyedHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KeyedHash({}:{})",
            self.key_id,
            hex::encode(&self.value[..8])
        )
    }
}

impl fmt::Display for KeyedHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hmac-sha256:{}:{}", self.key_id, self.to_hex())
    }
}

fn ser_hex32<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(v))
}

fn de_hex32<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    let s = String::deserialize(d)?;
    let v = hex::decode(s).map_err(serde::de::Error::custom)?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| serde::de::Error::custom("expected 32 bytes"))
}

/// Domain-separation labels of the keyed hashes this crate computes.
pub(crate) mod domain {
    /// The secret of an attempt.
    pub const SECRET: &[u8] = b"rsh-credintel/v1/secret";
    /// The canonical user name of an attempt.
    pub const USER: &[u8] = b"rsh-credintel/v1/user";
    /// A (canonical user name, secret) pair.
    pub const PAIR: &[u8] = b"rsh-credintel/v1/pair";
}

/// HMAC-SHA-256 over a domain label and length-prefixed parts, so that no two different
/// part lists produce the same input.
pub(crate) fn keyed_hash(
    pepper: &KeyMaterial,
    key_id: &KeyId,
    domain: &[u8],
    parts: &[&[u8]],
) -> KeyedHash {
    let mut value = [0u8; 32];
    // HMAC accepts keys of any length; the error branch cannot be taken with 32 bytes.
    if let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(pepper.expose()) {
        mac.update(&u64_len(domain.len()));
        mac.update(domain);
        for p in parts {
            mac.update(&u64_len(p.len()));
            mac.update(p);
        }
        value.copy_from_slice(&mac.finalize().into_bytes());
    }
    KeyedHash {
        key_id: key_id.clone(),
        value,
    }
}

fn u64_len(n: usize) -> [u8; 8] {
    u64::try_from(n).unwrap_or(u64::MAX).to_be_bytes()
}

/// Keyed hash of a clear secret under the pepper `key_id`. Used by callers that hold a
/// clear value they want to compare with stored hashes (honey credentials, default lists).
pub fn secret_hash_with(
    keys: &dyn KeyProvider,
    key_id: &KeyId,
    secret: &[u8],
) -> Result<KeyedHash, KeyError> {
    let pepper = keys.pepper(key_id)?;
    Ok(keyed_hash(&pepper, key_id, domain::SECRET, &[secret]))
}

#[derive(Default)]
struct Ring {
    keys: BTreeMap<KeyId, KeyMaterial>,
    current: Option<KeyId>,
    generated: u32,
}

impl Ring {
    fn current(&self, what: &'static str) -> Result<KeyId, KeyError> {
        self.current.clone().ok_or(KeyError::NoCurrentKey(what))
    }

    fn get(&self, id: &KeyId) -> Result<KeyMaterial, KeyError> {
        self.keys
            .get(id)
            .cloned()
            .ok_or_else(|| KeyError::UnknownKey(id.clone()))
    }
}

/// A [`KeyProvider`] that holds keys in process memory. For tests and single-node setups;
/// production deployments implement [`KeyProvider`] over their key management service.
#[derive(Default)]
pub struct InMemoryKeyProvider {
    enc: RwLock<Ring>,
    pep: RwLock<Ring>,
}

impl fmt::Debug for InMemoryKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryKeyProvider")
            .field("encryption_keys", &self.enc.read().keys.len())
            .field("peppers", &self.pep.read().keys.len())
            .finish()
    }
}

impl InMemoryKeyProvider {
    /// An empty provider (no keys: intake fails until keys are added).
    pub fn new() -> Self {
        Self::default()
    }

    /// A provider with one generated encryption key and one generated pepper, both current.
    pub fn generate(env: &dyn rsh_base::Env) -> Self {
        let p = Self::new();
        p.rotate_encryption_key(env);
        p.rotate_pepper(env);
        p
    }

    /// Installs an encryption key; it becomes current when `make_current`.
    pub fn add_encryption_key(&self, id: KeyId, key: [u8; 32], make_current: bool) {
        let mut r = self.enc.write();
        r.keys.insert(id.clone(), KeyMaterial::new(key));
        if make_current {
            r.current = Some(id);
        }
    }

    /// Generates a new encryption key, makes it current and returns its identifier. Older
    /// keys stay readable until [`Self::retire_encryption_key`].
    pub fn rotate_encryption_key(&self, env: &dyn rsh_base::Env) -> KeyId {
        let mut r = self.enc.write();
        r.generated = r.generated.saturating_add(1);
        let id = KeyId::new(format!("enc-{}", r.generated));
        r.keys.insert(id.clone(), KeyMaterial::generate(env));
        r.current = Some(id.clone());
        id
    }

    /// Forgets an encryption key. Secrets sealed under it become unreadable.
    pub fn retire_encryption_key(&self, id: &KeyId) {
        let mut r = self.enc.write();
        r.keys.remove(id);
        if r.current.as_ref() == Some(id) {
            r.current = None;
        }
    }

    /// Installs a pepper; it becomes current when `make_current`.
    pub fn add_pepper(&self, id: KeyId, key: [u8; 32], make_current: bool) {
        let mut r = self.pep.write();
        r.keys.insert(id.clone(), KeyMaterial::new(key));
        if make_current {
            r.current = Some(id);
        }
    }

    /// Generates a new pepper, makes it current and returns its identifier.
    pub fn rotate_pepper(&self, env: &dyn rsh_base::Env) -> KeyId {
        let mut r = self.pep.write();
        r.generated = r.generated.saturating_add(1);
        let id = KeyId::new(format!("pep-{}", r.generated));
        r.keys.insert(id.clone(), KeyMaterial::generate(env));
        r.current = Some(id.clone());
        id
    }

    /// Forgets a pepper.
    pub fn retire_pepper(&self, id: &KeyId) {
        let mut r = self.pep.write();
        r.keys.remove(id);
        if r.current.as_ref() == Some(id) {
            r.current = None;
        }
    }
}

impl KeyProvider for InMemoryKeyProvider {
    fn current_encryption_key_id(&self) -> Result<KeyId, KeyError> {
        self.enc.read().current("encryption")
    }

    fn encryption_key(&self, id: &KeyId) -> Result<KeyMaterial, KeyError> {
        self.enc.read().get(id)
    }

    fn current_pepper_id(&self) -> Result<KeyId, KeyError> {
        self.pep.read().current("pepper")
    }

    fn pepper(&self, id: &KeyId) -> Result<KeyMaterial, KeyError> {
        self.pep.read().get(id)
    }

    fn pepper_ids(&self) -> Vec<KeyId> {
        self.pep.read().keys.keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_hash_is_keyed_and_length_prefixed() {
        let a = KeyMaterial::new([1u8; 32]);
        let b = KeyMaterial::new([2u8; 32]);
        let id = KeyId::new("p");
        let h1 = keyed_hash(&a, &id, domain::SECRET, &[b"ab", b"c"]);
        let h2 = keyed_hash(&a, &id, domain::SECRET, &[b"a", b"bc"]);
        let h3 = keyed_hash(&b, &id, domain::SECRET, &[b"ab", b"c"]);
        let h4 = keyed_hash(&a, &id, domain::SECRET, &[b"ab", b"c"]);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1, h4);
        let json = serde_json::to_string(&h1).unwrap_or_default();
        let back: KeyedHash = serde_json::from_str(&json).unwrap_or_else(|_| h2.clone());
        assert_eq!(back, h1);
    }

    #[test]
    fn provider_rotation_keeps_old_keys_readable() {
        let env = rsh_base::TestEnv::default();
        let p = InMemoryKeyProvider::generate(&env);
        let first = p
            .current_encryption_key_id()
            .unwrap_or_else(|_| KeyId::new("x"));
        let second = p.rotate_encryption_key(&env);
        assert_ne!(first, second);
        assert!(p.encryption_key(&first).is_ok());
        p.retire_encryption_key(&first);
        assert_eq!(
            p.encryption_key(&first).err(),
            Some(KeyError::UnknownKey(first))
        );
    }
}
