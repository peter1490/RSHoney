//! Ed25519 signing of serialised documents (desired state, and any other control-plane
//! document that nodes must verify before acting on it; docs/02 §9).
//!
//! The signature covers the exact payload bytes, prefixed by a domain-separation string and the
//! document kind, so a signature for one kind of document is never valid for another. A
//! verifier parses the payload only after the signature checks out.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use rsh_base::{Env, random_array};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::DesiredState;
use crate::digest::Sha256Digest;

/// Kind of a signed [`DesiredState`].
pub const DESIRED_STATE_KIND: &str = "rshoney.desired-state.v1";
/// Default upper bound on a signed payload, in bytes (16 MiB).
pub const DEFAULT_MAX_PAYLOAD: usize = 16 << 20;
const DOMAIN: &[u8] = b"rshoney signed document\0";

/// Why signing or verification failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SigningError {
    /// The document is of another kind.
    #[error("expected a `{expected}` document, found `{found}`")]
    KindMismatch {
        /// Kind expected by the caller.
        expected: String,
        /// Kind in the document.
        found: String,
    },
    /// The key id is not in the trust store.
    #[error("key `{0}` is not trusted")]
    UnknownKey(String),
    /// The signature is not 64 hexadecimal-encoded bytes.
    #[error("malformed signature")]
    MalformedSignature,
    /// The signature does not verify.
    #[error("signature does not verify")]
    BadSignature,
    /// The payload exceeds the size limit.
    #[error("payload of {size} bytes exceeds the {limit}-byte limit")]
    TooLarge {
        /// Payload size.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// The payload (signed, hence authentic) does not parse.
    #[error("payload does not parse: {0}")]
    Payload(String),
    /// A key is malformed.
    #[error("malformed key: {0}")]
    MalformedKey(String),
}

/// A signed document as it travels from the control plane to nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDocument {
    /// Document kind (`rshoney.desired-state.v1`).
    pub kind: String,
    /// Signing key identifier.
    pub key_id: String,
    /// The JSON payload, exactly as signed.
    pub payload: String,
    /// Ed25519 signature, hexadecimal.
    pub signature: String,
}

/// Public keys trusted to sign documents, by key id.
#[derive(Clone, Debug, Default)]
pub struct TrustedKeys {
    keys: BTreeMap<String, VerifyingKey>,
}

impl TrustedKeys {
    /// An empty trust store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusts `key` under `key_id`.
    pub fn insert(&mut self, key_id: impl Into<String>, key: VerifyingKey) {
        self.keys.insert(key_id.into(), key);
    }

    /// Trusts the hexadecimal public key `hex_key` under `key_id`.
    pub fn insert_hex(
        &mut self,
        key_id: impl Into<String>,
        hex_key: &str,
    ) -> Result<(), SigningError> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(hex_key, &mut bytes)
            .map_err(|e| SigningError::MalformedKey(e.to_string()))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| SigningError::MalformedKey(e.to_string()))?;
        self.insert(key_id, key);
        Ok(())
    }

    /// The key trusted under `key_id`.
    pub fn get(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys.get(key_id)
    }
}

/// A new signing key from `env`'s randomness.
pub fn generate_signing_key(env: &dyn Env) -> SigningKey {
    SigningKey::from_bytes(&random_array::<32>(env))
}

/// Conventional key id: the first 16 hexadecimal characters of the SHA-256 of the public key.
pub fn key_id_for(key: &VerifyingKey) -> String {
    Sha256Digest::of(key.as_bytes()).to_hex()[..16].to_owned()
}

fn message(kind: &str, payload: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + kind.len() + 1 + payload.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(kind.as_bytes());
    m.push(0);
    m.extend_from_slice(payload.as_bytes());
    m
}

/// Serialises `value` to JSON and signs it as a `kind` document.
pub fn sign<T: Serialize>(
    value: &T,
    kind: &str,
    key: &SigningKey,
    key_id: &str,
) -> Result<SignedDocument, SigningError> {
    let payload = serde_json::to_string(value).map_err(|e| SigningError::Payload(e.to_string()))?;
    let signature = key.sign(&message(kind, &payload));
    Ok(SignedDocument {
        kind: kind.to_owned(),
        key_id: key_id.to_owned(),
        payload,
        signature: hex::encode(signature.to_bytes()),
    })
}

impl SignedDocument {
    /// Verifies the signature against `trusted`, then parses the payload as `T`.
    pub fn verify<T: DeserializeOwned>(
        &self,
        kind: &str,
        trusted: &TrustedKeys,
        max_payload: usize,
    ) -> Result<T, SigningError> {
        if self.kind != kind {
            return Err(SigningError::KindMismatch {
                expected: kind.to_owned(),
                found: self.kind.chars().take(64).collect(),
            });
        }
        if self.payload.len() > max_payload {
            return Err(SigningError::TooLarge {
                size: self.payload.len(),
                limit: max_payload,
            });
        }
        let key = trusted
            .get(&self.key_id)
            .ok_or_else(|| SigningError::UnknownKey(self.key_id.chars().take(64).collect()))?;
        let mut sig = [0u8; 64];
        hex::decode_to_slice(&self.signature, &mut sig)
            .map_err(|_| SigningError::MalformedSignature)?;
        key.verify_strict(
            &message(&self.kind, &self.payload),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| SigningError::BadSignature)?;
        serde_json::from_str(&self.payload).map_err(|e| SigningError::Payload(e.to_string()))
    }
}

impl DesiredState {
    /// Signs this desired state.
    pub fn sign(&self, key: &SigningKey, key_id: &str) -> Result<SignedDocument, SigningError> {
        sign(self, DESIRED_STATE_KIND, key, key_id)
    }

    /// Verifies and parses a signed desired state.
    pub fn verify(doc: &SignedDocument, trusted: &TrustedKeys) -> Result<Self, SigningError> {
        doc.verify(DESIRED_STATE_KIND, trusted, DEFAULT_MAX_PAYLOAD)
    }
}
