//! Opening the pipeline's record-bound seals.
//!
//! The workers' credentials stage seals every captured secret with `rsh-credintel`: an AEAD
//! whose associated data binds the ciphertext to the record identifier it was sealed for, under
//! a key from the stage's key file. The event keeps the sealed fields
//! (`rshoney.credential.secret`) and the record identifier
//! (`rshoney.credential.extra.credintel.record_id`). Such a seal cannot be opened with the
//! API's own secret box: [`CredintelOpener`] opens it with the same key file, after the reveal
//! route has checked the named grant and written its audit record (the opener refuses to work
//! without the audit record's identifier).
//!
//! Without an opener (`[credentials] keys_file` unset), or for an attempt without a record
//! binding, the reveal route opens with the API's secret box (attempts sealed by rsh-core's
//! `CredentialSection::protect`); [`served_secret`] decodes that plaintext as the typed
//! captured secret and answers it in the same rsh-credintel form
//! (`RevealedSecret::to_json`), so the console reads one shape.

use std::path::Path;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::event::SealedSecret;
use rsh_credintel::reveal::{
    ExternalAuthorization, OpenerConfig, RevealError, SealOpener, StoredSeal,
};
use rsh_credintel::{CryptoError, InMemoryKeyProvider, KeyId, KeyProvider};
use serde::Deserialize;
use serde_json::Value;

/// Largest key file read, bytes.
const MAX_KEY_FILE: u64 = 1 << 20;
/// Longest record identifier accepted from an event.
pub const MAX_RECORD_ID: usize = 256;

/// Who is opening, under what, and the audit record written before.
#[derive(Clone, Copy, Debug)]
pub struct OpenAuthorization<'a> {
    /// Principal the secret is revealed to.
    pub principal: &'a str,
    /// Named grant that allowed it.
    pub grant: Option<&'a str>,
    /// Identifier of the audit record written before the reveal.
    pub audit_id: &'a str,
    /// Justification (the grant's reason).
    pub reason: &'a str,
}

/// Why a seal did not open.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The authorisation is incomplete (no grant, no reason, no audit record).
    #[error("reveal refused: {0}")]
    Denied(String),
    /// The seal is malformed or uses an unknown algorithm.
    #[error("the sealed secret is malformed")]
    Malformed,
    /// Wrong key, wrong record or tampered ciphertext.
    #[error("the sealed secret failed authentication")]
    Authentication,
    /// The key is not available.
    #[error("the sealing key is not available")]
    KeyUnavailable,
}

/// Opens seals bound to a record identifier.
pub trait SealedSecretOpener: Send + Sync + 'static {
    /// Opens `sealed`, bound to `record_id`, for an authorised and audited caller; the secret
    /// as a JSON object.
    fn open<'a>(
        &'a self,
        record_id: &'a str,
        sealed: &'a SealedSecret,
        auth: OpenAuthorization<'a>,
    ) -> BoxFuture<'a, Result<Value, OpenError>>;
}

/// [`SealedSecretOpener`] over `rsh-credintel`'s [`SealOpener`]. Secrets come back in
/// `rsh-credintel`'s JSON form: `{"type":"password","text":…,"hex":…}`,
/// `{"type":"challenge_response","scheme":…,"challenge":…,"response":…,"crackable":…}` or
/// `{"type":"hash","scheme":…,"text":…,"hex":…}`.
pub struct CredintelOpener {
    opener: SealOpener,
}

impl std::fmt::Debug for CredintelOpener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredintelOpener").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyLine {
    id: String,
    key_hex: String,
    #[serde(default)]
    current: bool,
}

/// The workers' key file (`stages.credentials.keys_file`); peppers are read and ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFileDoc {
    #[serde(default)]
    encryption: Vec<KeyLine>,
    #[serde(default)]
    #[allow(dead_code)]
    peppers: Vec<serde_yaml_ng::Value>,
}

impl CredintelOpener {
    /// An opener over `keys` (named grant required, `rsh-credintel`'s ciphertext bound).
    pub fn new(keys: Arc<dyn KeyProvider>) -> Self {
        Self {
            opener: SealOpener::new(keys, OpenerConfig::default()),
        }
    }

    /// An opener over the workers' key file:
    ///
    /// ```yaml
    /// encryption:
    ///   - { id: enc-2026-12, key_hex: "<64 hex digits>", current: true }
    /// peppers: [...]
    /// ```
    ///
    /// Every encryption key is loaded (retired keys still open old seals). Errors never quote
    /// key material.
    pub fn from_key_file(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let meta = std::fs::metadata(path).map_err(|e| format!("credential keys {shown}: {e}"))?;
        if meta.len() > MAX_KEY_FILE {
            return Err(format!(
                "credential keys {shown}: larger than {MAX_KEY_FILE} bytes"
            ));
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("credential keys {shown}: {e}"))?;
        let doc: KeyFileDoc = serde_yaml_ng::from_str(&text).map_err(|e| {
            let m = e.to_string();
            let at = m.find(" at line ").and_then(|i| m.get(i..)).unwrap_or("");
            format!("credential keys {shown}: invalid key file{at}")
        })?;
        if doc.encryption.is_empty() {
            return Err(format!("credential keys {shown}: no encryption key"));
        }
        let keys = InMemoryKeyProvider::new();
        let current = doc
            .encryption
            .iter()
            .rposition(|l| l.current)
            .unwrap_or(doc.encryption.len().saturating_sub(1));
        for (i, l) in doc.encryption.iter().enumerate() {
            let bytes = hex::decode(l.key_hex.trim()).map_err(|_| {
                format!("credential keys {shown}: key `{}` is not hexadecimal", l.id)
            })?;
            let key = <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| format!("credential keys {shown}: key `{}` is not 32 bytes", l.id))?;
            keys.add_encryption_key(KeyId::new(l.id.clone()), key, i == current);
        }
        Ok(Self::new(Arc::new(keys)))
    }
}

fn open_error(e: RevealError) -> OpenError {
    match e {
        RevealError::BadReason => OpenError::Denied("a reason is required".into()),
        RevealError::Denied(m) => OpenError::Denied(m),
        RevealError::AuditFailed(_) => OpenError::Denied("the reveal was not audited".into()),
        RevealError::NothingSealed | RevealError::Crypto(CryptoError::Malformed) => {
            OpenError::Malformed
        }
        RevealError::Crypto(CryptoError::Authentication) => OpenError::Authentication,
        RevealError::Crypto(_) => OpenError::KeyUnavailable,
    }
}

/// Largest plaintext of a secret-box seal served (bytes).
pub const MAX_OPENED_SECRET: usize = 1 << 20;

/// The served form of a secret the API's secret box opened (attempts sealed by
/// `rsh_core`'s `CredentialSection::protect`, whose plaintext is the JSON of
/// [`rsh_base::CapturedSecret`]): converted to `rsh-credintel`'s [`RevealedSecret`] and
/// rendered by [`RevealedSecret::to_json`], so both reveal paths answer one form. A plaintext
/// that is not a typed secret is the password bytes themselves. A public key is not a
/// secret and has no `RevealedSecret` form: it is answered as
/// `{"type":"public_key","algorithm":…,"fingerprint_sha256":…,"blob":"<hex>"}`. `Ok(None)`:
/// nothing was presented.
pub fn served_secret(plaintext: &[u8]) -> Result<Option<Value>, OpenError> {
    use rsh_base::CapturedSecret as C;
    use rsh_credintel::SecretBytes;
    use rsh_credintel::reveal::RevealedSecret as R;
    if plaintext.len() > MAX_OPENED_SECRET {
        return Err(OpenError::Malformed);
    }
    let revealed = match serde_json::from_slice::<C>(plaintext) {
        Ok(C::None) => return Ok(None),
        Ok(C::Plaintext { password }) => R::Password(SecretBytes::from_string(password)),
        Ok(C::PlaintextBytes { password }) => R::Password(SecretBytes::new(password)),
        Ok(C::ChallengeResponse {
            scheme,
            challenge,
            response,
            crackable,
        }) => R::ChallengeResponse {
            scheme,
            challenge: SecretBytes::new(challenge),
            response: SecretBytes::new(response),
            crackable: crackable.map(SecretBytes::from_string),
        },
        Ok(C::Hash { scheme, value }) => R::Hash {
            scheme,
            value: SecretBytes::from_string(value),
        },
        Ok(C::PublicKey {
            algorithm,
            fingerprint_sha256,
            blob,
        }) => {
            return Ok(Some(serde_json::json!({
                "type": "public_key",
                "algorithm": crate::error::clip(&algorithm, 128),
                "fingerprint_sha256": crate::error::clip(&fingerprint_sha256, 256),
                "blob": hex::encode(blob),
            })));
        }
        Err(_) => R::Password(SecretBytes::copy_from(plaintext)),
    };
    let json = revealed.to_json();
    serde_json::from_slice::<Value>(json.expose())
        .map(Some)
        .map_err(|_| OpenError::Malformed)
}

impl SealedSecretOpener for CredintelOpener {
    fn open<'a>(
        &'a self,
        record_id: &'a str,
        sealed: &'a SealedSecret,
        auth: OpenAuthorization<'a>,
    ) -> BoxFuture<'a, Result<Value, OpenError>> {
        Box::pin(async move {
            if record_id.is_empty() || record_id.len() > MAX_RECORD_ID {
                return Err(OpenError::Malformed);
            }
            let seal = StoredSeal {
                record_id: record_id.to_owned(),
                key_id: sealed.key_id.clone(),
                algorithm: sealed.algorithm.clone(),
                nonce: sealed.nonce.clone(),
                ciphertext: sealed.ciphertext.clone(),
            };
            let auth = ExternalAuthorization {
                principal: auth.principal.to_owned(),
                grant: auth.grant.map(str::to_owned),
                audit_id: auth.audit_id.to_owned(),
                reason: auth.reason.to_owned(),
            };
            let revealed = self.opener.open(&seal, &auth).map_err(open_error)?;
            let json = revealed.secret.to_json();
            serde_json::from_slice::<Value>(json.expose()).map_err(|_| OpenError::Malformed)
        })
    }
}
