//! Ed25519 signatures over handler modules.
//!
//! The signed message is domain-separated and binds the module bytes through their SHA-256:
//!
//! ```text
//! "rshoney/handler-module/v1\0" || SHA-256(module bytes)
//! ```
//!
//! Signing happens in the profile toolchain, with any ed25519 implementation, over
//! [`signing_message`]. Verification uses the strict variant (no malleable signatures, no
//! small-order keys).

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::config::SignaturePolicy;
use crate::error::LoadError;

/// Domain-separation prefix of the signed message.
pub const SIGNING_DOMAIN: &[u8] = b"rshoney/handler-module/v1\0";

/// SHA-256 of module bytes.
pub fn module_digest(wasm: &[u8]) -> [u8; 32] {
    Sha256::digest(wasm).into()
}

/// The message a module signature covers.
pub fn signing_message(wasm: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + 32);
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(&module_digest(wasm));
    msg
}

/// Parsed trusted keys.
#[derive(Clone, Debug)]
pub(crate) struct TrustStore {
    required: bool,
    keys: Vec<VerifyingKey>,
}

impl TrustStore {
    pub(crate) fn from_policy(policy: &SignaturePolicy) -> Result<Self, LoadError> {
        let mut keys = Vec::with_capacity(policy.trusted_keys.len());
        for text in &policy.trusted_keys {
            let bad = |why: &str| LoadError::Config {
                message: format!("trusted key {text:?}: {why}"),
            };
            let raw = hex::decode(text.trim()).map_err(|_| bad("not hexadecimal"))?;
            let raw: [u8; 32] = raw.try_into().map_err(|_| bad("not 32 bytes"))?;
            keys.push(VerifyingKey::from_bytes(&raw).map_err(|_| bad("not a valid key"))?);
        }
        if policy.required && keys.is_empty() {
            return Err(LoadError::Config {
                message: "signatures are required but no trusted key is configured".into(),
            });
        }
        Ok(Self {
            required: policy.required,
            keys,
        })
    }

    /// Checks a module's signature. Returns the hex of the key that verified it, if any.
    ///
    /// A signature that is present is always checked, even when signatures are optional: a
    /// bad signature is refused rather than ignored.
    pub(crate) fn check(
        &self,
        module: &str,
        wasm: &[u8],
        signature: Option<&[u8]>,
    ) -> Result<Option<String>, LoadError> {
        let Some(sig) = signature else {
            return if self.required {
                Err(LoadError::SignatureMissing {
                    module: module.to_owned(),
                })
            } else {
                Ok(None)
            };
        };
        let invalid = || LoadError::SignatureInvalid {
            module: module.to_owned(),
        };
        let sig: [u8; 64] = sig.try_into().map_err(|_| invalid())?;
        let sig = Signature::from_bytes(&sig);
        let msg = signing_message(wasm);
        self.keys
            .iter()
            .find(|k| k.verify_strict(&msg, &sig).is_ok())
            .map(|k| Some(hex::encode(k.as_bytes())))
            .ok_or_else(invalid)
    }
}
