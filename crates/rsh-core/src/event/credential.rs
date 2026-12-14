//! Credential attempts, with the secret separable for field-level encryption (decision D7).
//!
//! An attempt is split in two:
//!
//! * the **description** — service, mechanism, user name (in ECS `user`), secret kind and scheme,
//!   public-key fingerprint, the keyed hash of the secret, and the persona's decision — which
//!   every analyst may read;
//! * the **secret** itself, in [`SecretField`]: `clear` only between the engine and the sealing
//!   step, then `sealed` (encrypted by a [`SecretBox`]) for storage, or `redacted` in
//!   projections that must not carry it.

use std::borrow::Cow;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use serde::{Deserialize, Serialize};

use crate::event::ecs::User;
use crate::macros::{closed_enum, section};
use crate::ports::{PortError, SecretBox};

/// Encryption context (associated data) for sealed credential secrets.
pub const SECRET_CONTEXT: &str = "rshoney.credential.secret";
/// Keyed-hash context for credential secrets (lets analysts match equal passwords blind).
pub const SECRET_HASH_CONTEXT: &str = "rshoney.credential.secret_hash";

closed_enum! {
    /// Form of the secret, without the secret (mirrors [`CapturedSecret`]'s variants).
    pub enum SecretKind {
        /// No secret presented.
        None => "none",
        /// Clear-text password.
        Plaintext => "plaintext",
        /// Clear-text password that is not valid UTF-8.
        PlaintextBytes => "plaintext_bytes",
        /// Challenge–response exchange.
        ChallengeResponse => "challenge_response",
        /// Password hash sent as such.
        Hash => "hash",
        /// Public key offered.
        PublicKey => "public_key",
    }
}

closed_enum! {
    /// The persona's verdict on the attempt.
    pub enum AuthResult {
        /// Let in as a honey account.
        Accepted => "accepted",
        /// Refused as the product refuses a wrong credential.
        Rejected => "rejected",
    }
}

/// A secret encrypted by a [`SecretBox`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SealedSecret {
    /// Key that sealed it.
    pub key_id: String,
    /// Algorithm identifier, as reported by the secret box.
    pub algorithm: String,
    /// Nonce, hexadecimal.
    pub nonce: String,
    /// Ciphertext including any authentication tag, hexadecimal.
    pub ciphertext: String,
}

/// The secret part of a credential attempt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SecretField {
    /// In clear. Must be sealed before the event is stored or published.
    Clear {
        /// The secret, as `rsh_base` captured it.
        #[schemars(with = "CapturedSecretSchema")]
        value: CapturedSecret,
    },
    /// Encrypted.
    Sealed(SealedSecret),
    /// Removed from this copy of the event.
    Redacted,
}

/// JSON Schema mirror of [`CapturedSecret`] (which lives in the frozen `rsh-base`).
#[derive(schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(dead_code)]
enum CapturedSecretSchema {
    None,
    Plaintext {
        password: String,
    },
    PlaintextBytes {
        password: Vec<u8>,
    },
    ChallengeResponse {
        scheme: String,
        challenge: Vec<u8>,
        response: Vec<u8>,
        crackable: Option<String>,
    },
    Hash {
        scheme: String,
        value: String,
    },
    PublicKey {
        algorithm: String,
        fingerprint_sha256: String,
        blob: Vec<u8>,
    },
}

section! {
    /// `rshoney.credential`: one authentication attempt. User name and domain are in ECS `user`.
    pub struct CredentialDetail {
        /// Engine protocol name (`ssh`, `smtp`, `http`, `smb`…).
        service: String,
        /// Protocol-level mechanism, lower case (`password`, `ntlm`, `basic`, `community`…).
        mechanism: String,
        /// Client-declared workstation or host name.
        workstation: String,
        /// Form of the secret.
        secret_kind: SecretKind,
        /// Scheme of a challenge–response or hash secret (`ntlmv2`, `mysql_native_password`…).
        secret_scheme: String,
        /// Public-key algorithm, for `public_key` secrets.
        public_key_algorithm: String,
        /// Public-key SHA-256 fingerprint, for `public_key` secrets (not secret; links actors).
        public_key_fingerprint_sha256: String,
        /// Keyed hash of the secret (equal passwords give equal hashes; no clear text).
        secret_hash: String,
        /// The secret: clear, sealed or redacted.
        secret: SecretField,
        /// The persona's decision.
        result: AuthResult,
        /// Honey account the attacker was let in as.
        principal: String,
        /// True when the user name is one of the persona's honey accounts.
        honey_account: bool,
    }
}

/// A credential attempt: ECS `user` plus `rshoney.credential`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CredentialAttempt {
    /// User name and domain.
    pub user: Option<User>,
    /// Everything else.
    pub credential: CredentialDetail,
}

impl CredentialAttempt {
    /// Builds an attempt from what an engine captured. The secret is `clear`; seal it with
    /// [`CredentialDetail::seal`] before the event leaves the trusted boundary.
    pub fn from_captured(
        service: &str,
        captured: &CapturedCredential,
        decision: Option<&AuthDecision>,
    ) -> Self {
        let user = if captured.username.is_some() || captured.domain.is_some() {
            Some(User {
                name: captured.username.clone(),
                domain: captured.domain.clone(),
                ..User::default()
            })
        } else {
            None
        };
        let mut credential = CredentialDetail {
            service: Some(service.to_owned()),
            mechanism: Some(captured.mechanism.clone()),
            workstation: captured.workstation.clone(),
            secret_kind: Some(secret_kind(&captured.secret)),
            secret: Some(SecretField::Clear {
                value: captured.secret.clone(),
            }),
            ..CredentialDetail::default()
        };
        match &captured.secret {
            CapturedSecret::ChallengeResponse { scheme, .. }
            | CapturedSecret::Hash { scheme, .. } => {
                credential.secret_scheme = Some(scheme.clone());
            }
            CapturedSecret::PublicKey {
                algorithm,
                fingerprint_sha256,
                ..
            } => {
                credential.public_key_algorithm = Some(algorithm.clone());
                credential.public_key_fingerprint_sha256 = Some(fingerprint_sha256.clone());
            }
            _ => {}
        }
        match decision {
            Some(AuthDecision::Accept { principal }) => {
                credential.result = Some(AuthResult::Accepted);
                credential.principal = Some(principal.clone());
            }
            Some(AuthDecision::Reject) => credential.result = Some(AuthResult::Rejected),
            None => {}
        }
        Self { user, credential }
    }

    /// The captured credential back, when the secret is still in clear.
    pub fn to_captured(&self) -> Option<CapturedCredential> {
        match &self.credential.secret {
            Some(SecretField::Clear { value }) => Some(self.to_captured_with(value.clone())),
            _ => None,
        }
    }

    /// The captured credential with a secret obtained elsewhere (for example after
    /// [`CredentialDetail::open_secret`]).
    pub fn to_captured_with(&self, secret: CapturedSecret) -> CapturedCredential {
        CapturedCredential {
            mechanism: self.credential.mechanism.clone().unwrap_or_default(),
            username: self.user.as_ref().and_then(|u| u.name.clone()),
            domain: self.user.as_ref().and_then(|u| u.domain.clone()),
            workstation: self.credential.workstation.clone(),
            secret,
        }
    }
}

/// The kind of a captured secret.
pub fn secret_kind(secret: &CapturedSecret) -> SecretKind {
    match secret {
        CapturedSecret::None => SecretKind::None,
        CapturedSecret::Plaintext { .. } => SecretKind::Plaintext,
        CapturedSecret::PlaintextBytes { .. } => SecretKind::PlaintextBytes,
        CapturedSecret::ChallengeResponse { .. } => SecretKind::ChallengeResponse,
        CapturedSecret::Hash { .. } => SecretKind::Hash,
        CapturedSecret::PublicKey { .. } => SecretKind::PublicKey,
    }
}

/// The bytes the keyed hash is computed over, for secrets where equality is meaningful.
fn hash_material(secret: &CapturedSecret) -> Option<Cow<'_, [u8]>> {
    match secret {
        CapturedSecret::Plaintext { password } => Some(Cow::Borrowed(password.as_bytes())),
        CapturedSecret::PlaintextBytes { password } => Some(Cow::Borrowed(password.as_slice())),
        CapturedSecret::Hash { scheme, value } => {
            Some(Cow::Owned(format!("{scheme}:{value}").into_bytes()))
        }
        // A challenge–response differs per challenge, a public key is not secret, and "none"
        // has nothing to hash.
        CapturedSecret::ChallengeResponse { .. }
        | CapturedSecret::PublicKey { .. }
        | CapturedSecret::None => None,
    }
}

impl CredentialDetail {
    /// True when the secret is in clear.
    pub fn has_clear_secret(&self) -> bool {
        matches!(self.secret, Some(SecretField::Clear { .. }))
    }

    /// Seals a clear secret: computes its keyed hash (if not already set) and replaces it with
    /// the encrypted form. Returns `false` when there was nothing to seal.
    pub async fn seal(&mut self, secret_box: &dyn SecretBox) -> Result<bool, PortError> {
        let Some(SecretField::Clear { value }) = &self.secret else {
            return Ok(false);
        };
        let plaintext = serde_json::to_vec(value).map_err(|e| PortError::Invalid(e.to_string()))?;
        let hash = match (&self.secret_hash, hash_material(value)) {
            (None, Some(material)) => Some(
                secret_box
                    .keyed_hash(SECRET_HASH_CONTEXT, &material)
                    .await?,
            ),
            _ => None,
        };
        let sealed = secret_box.seal(SECRET_CONTEXT, &plaintext).await?;
        if hash.is_some() {
            self.secret_hash = hash;
        }
        self.secret = Some(SecretField::Sealed(sealed));
        Ok(true)
    }

    /// Decrypts a sealed secret (or returns a clear one). `None` when absent or redacted.
    pub async fn open_secret(
        &self,
        secret_box: &dyn SecretBox,
    ) -> Result<Option<CapturedSecret>, PortError> {
        match &self.secret {
            Some(SecretField::Clear { value }) => Ok(Some(value.clone())),
            Some(SecretField::Sealed(sealed)) => {
                let plaintext = secret_box.open(SECRET_CONTEXT, sealed).await?;
                serde_json::from_slice(&plaintext)
                    .map(Some)
                    .map_err(|e| PortError::Integrity(format!("sealed secret is not JSON: {e}")))
            }
            Some(SecretField::Redacted) | None => Ok(None),
        }
    }

    /// Replaces a clear secret with `redacted`. Returns `true` when something was removed.
    pub fn redact_clear_secret(&mut self) -> bool {
        if self.has_clear_secret() {
            self.secret = Some(SecretField::Redacted);
            true
        } else {
            false
        }
    }
}
