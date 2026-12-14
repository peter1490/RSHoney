//! Intake: one pass from an [`Observation`] to a [`CredentialRecord`].
//!
//! In that pass, before anything is stored, the clear secret is
//! 1. hashed with HMAC-SHA-256 under the current pepper (grouping and equality),
//! 2. described by shape features (analysis without decryption),
//! 3. sealed with XChaCha20-Poly1305 under the current encryption key, with the record
//!    identifier bound in the associated data,
//!
//! and then zeroised. The resulting record holds no clear secret.

use std::sync::Arc;

use rsh_base::CapturedSecret;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::keys::{KeyError, KeyProvider, KeyedHash, domain, keyed_hash};
use crate::names;
use crate::observation::{
    CredentialRecord, Observation, ObservationContext, ProtectedSecret, RawText, RecordId,
    SecretKind, wipe_captured_secret,
};
use crate::seal::{self, CryptoError, SecretMaterial};
use crate::secret::SecretBytes;
use crate::shape::{ShapeAnalyzer, ShapeConfig};

/// Current [`CredentialRecord::schema_version`].
pub const RECORD_SCHEMA_VERSION: u16 = 1;

/// Size limits applied at intake. Values above a limit are truncated for storage; the
/// keyed hash always covers the full value and the original length is recorded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntakeLimits {
    /// User name, domain and workstation, in bytes.
    pub max_name_bytes: usize,
    /// Sealed secret material, in bytes.
    pub max_secret_bytes: usize,
    /// Scheme and algorithm names, mechanism.
    pub max_label_bytes: usize,
    /// Context strings (decoy, product, service, session).
    pub max_context_bytes: usize,
    /// Challenge and response, each, in bytes.
    pub max_exchange_bytes: usize,
}

impl Default for IntakeLimits {
    fn default() -> Self {
        Self {
            max_name_bytes: 512,
            max_secret_bytes: 4096,
            max_label_bytes: 64,
            max_context_bytes: 256,
            max_exchange_bytes: 4096,
        }
    }
}

/// Failure of the intake. Carries no secret material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntakeError {
    /// Keys unavailable.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Sealing failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Turns observations into protected records.
pub struct Protector {
    keys: Arc<dyn KeyProvider>,
    shape: ShapeAnalyzer,
    limits: IntakeLimits,
}

impl std::fmt::Debug for Protector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Protector")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn clip(s: &str, cap: usize) -> String {
    RawText::new(s.as_bytes(), cap).to_lossy().into_owned()
}

fn clip_context(mut c: ObservationContext, cap: usize) -> ObservationContext {
    c.decoy_id = clip(&c.decoy_id, cap);
    c.product = c.product.map(|p| clip(&p, cap));
    c.service = clip(&c.service, cap);
    c.session_id = clip(&c.session_id, cap);
    c
}

impl Protector {
    /// A protector using `keys`, shape configuration and limits.
    pub fn new(keys: Arc<dyn KeyProvider>, shape: ShapeConfig, limits: IntakeLimits) -> Self {
        Self {
            keys,
            shape: ShapeAnalyzer::new(shape),
            limits,
        }
    }

    /// The key provider.
    pub fn keys(&self) -> &Arc<dyn KeyProvider> {
        &self.keys
    }

    /// Intake limits.
    pub fn limits(&self) -> &IntakeLimits {
        &self.limits
    }

    /// Protects one observation. The observation (and its clear secret) is consumed and
    /// zeroised whether this succeeds or fails.
    pub fn protect(
        &self,
        mut obs: Observation,
        env: &dyn rsh_base::Env,
    ) -> Result<CredentialRecord, IntakeError> {
        let record_id = RecordId::generate(env);
        let lim = &self.limits;
        // Take the secret out; the guard zeroises it on every exit path.
        let secret = SecretGuard(std::mem::replace(
            &mut obs.credential.secret,
            CapturedSecret::None,
        ));

        let username_bytes: Option<Vec<u8>> = obs.raw_username.take().or_else(|| {
            obs.credential
                .username
                .as_ref()
                .map(|u| u.as_bytes().to_vec())
        });
        let domain_bytes = obs
            .credential
            .domain
            .as_ref()
            .map(|d| d.as_bytes().to_vec());
        let canonical = username_bytes
            .as_deref()
            .map(|u| names::canonical_key(u, domain_bytes.as_deref()));

        let pepper_id = self.keys.current_pepper_id()?;
        let pepper = self.keys.pepper(&pepper_id)?;
        let user_hash = canonical
            .as_deref()
            .map(|c| keyed_hash(&pepper, &pepper_id, domain::USER, &[c]));
        let canonical_local = canonical
            .as_deref()
            .and_then(|c| std::str::from_utf8(c).ok());

        let hash_secret = |m: &[u8]| keyed_hash(&pepper, &pepper_id, domain::SECRET, &[m]);
        let hash_pair = |m: &[u8]| -> Option<KeyedHash> {
            canonical
                .as_deref()
                .map(|c| keyed_hash(&pepper, &pepper_id, domain::PAIR, &[c, m]))
        };
        let len64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let clip_secret = |b: &[u8]| -> (SecretBytes, bool) {
            let cut = b.len().min(lim.max_secret_bytes);
            (
                SecretBytes::copy_from(b.get(..cut).unwrap_or_default()),
                cut < b.len(),
            )
        };

        let protected = match &secret.0 {
            CapturedSecret::None => ProtectedSecret {
                kind: SecretKind::None,
                scheme: None,
                secret_hash: None,
                pair_hash: None,
                shape: None,
                sealed: None,
                public_key_fingerprint: None,
                original_len: 0,
                truncated: false,
                crackable: false,
            },
            CapturedSecret::Plaintext { password } => self.protect_password(
                password.as_bytes(),
                &record_id,
                env,
                canonical_local,
                &hash_secret,
                &hash_pair,
                &clip_secret,
            )?,
            CapturedSecret::PlaintextBytes { password } => self.protect_password(
                password,
                &record_id,
                env,
                canonical_local,
                &hash_secret,
                &hash_pair,
                &clip_secret,
            )?,
            CapturedSecret::ChallengeResponse {
                scheme,
                challenge,
                response,
                crackable,
            } => {
                let scheme = clip(scheme, lim.max_label_bytes);
                let clip_ex = |b: &[u8]| {
                    b.get(..b.len().min(lim.max_exchange_bytes))
                        .unwrap_or_default()
                        .to_vec()
                };
                let crack = crackable.as_ref().map(|c| clip_secret(c.as_bytes()));
                let truncated = challenge.len() > lim.max_exchange_bytes
                    || response.len() > lim.max_exchange_bytes
                    || crack.as_ref().is_some_and(|(_, t)| *t);
                let material = SecretMaterial::ChallengeResponse {
                    scheme: scheme.clone(),
                    challenge: clip_ex(challenge),
                    response: clip_ex(response),
                    crackable: crack.map(|(c, _)| c),
                };
                let sealed = seal::seal(self.keys.as_ref(), env, &record_id, &material);
                let has_crackable = matches!(
                    &material,
                    SecretMaterial::ChallengeResponse {
                        crackable: Some(_),
                        ..
                    }
                );
                // Zeroise the challenge and response copies.
                drop_material(material);
                let sealed = sealed?;
                ProtectedSecret {
                    kind: SecretKind::ChallengeResponse,
                    scheme: Some(scheme.clone()),
                    // Unique per exchange: useful for de-duplication, not for grouping.
                    secret_hash: Some(keyed_hash(
                        &pepper,
                        &pepper_id,
                        domain::SECRET,
                        &[scheme.as_bytes(), challenge, response],
                    )),
                    pair_hash: None,
                    shape: None,
                    sealed: Some(sealed),
                    public_key_fingerprint: None,
                    original_len: len64(response.len()),
                    truncated,
                    crackable: has_crackable,
                }
            }
            CapturedSecret::Hash { scheme, value } => {
                let scheme = clip(scheme, lim.max_label_bytes);
                let (clipped, truncated) = clip_secret(value.as_bytes());
                let material = SecretMaterial::Hash {
                    scheme: scheme.clone(),
                    value: clipped,
                };
                let sealed = seal::seal(self.keys.as_ref(), env, &record_id, &material)?;
                ProtectedSecret {
                    kind: SecretKind::Hash,
                    scheme: Some(scheme.clone()),
                    secret_hash: Some(keyed_hash(
                        &pepper,
                        &pepper_id,
                        domain::SECRET,
                        &[scheme.as_bytes(), value.as_bytes()],
                    )),
                    pair_hash: None,
                    shape: None,
                    sealed: Some(sealed),
                    public_key_fingerprint: None,
                    original_len: len64(value.len()),
                    truncated,
                    crackable: false,
                }
            }
            CapturedSecret::PublicKey {
                algorithm,
                fingerprint_sha256,
                blob,
            } => {
                // Public keys are not secret: keep the fingerprint, recompute it when the
                // engine did not supply one.
                let fp = if fingerprint_sha256.is_empty() {
                    format!("SHA256:{}", hex::encode(Sha256::digest(blob)))
                } else {
                    clip(fingerprint_sha256, lim.max_label_bytes.saturating_mul(2))
                };
                ProtectedSecret {
                    kind: SecretKind::PublicKey,
                    scheme: Some(clip(algorithm, lim.max_label_bytes)),
                    secret_hash: Some(keyed_hash(
                        &pepper,
                        &pepper_id,
                        domain::SECRET,
                        &[b"publickey", blob],
                    )),
                    pair_hash: None,
                    shape: None,
                    sealed: None,
                    public_key_fingerprint: Some(fp),
                    original_len: len64(blob.len()),
                    truncated: false,
                    crackable: false,
                }
            }
        };
        drop(secret);

        let record = CredentialRecord {
            record_id,
            schema_version: RECORD_SCHEMA_VERSION,
            context: clip_context(obs.context.clone(), lim.max_context_bytes),
            mechanism: RawText::new(obs.credential.mechanism.as_bytes(), lim.max_label_bytes),
            username: username_bytes.map(|u| RawText::new(&u, lim.max_name_bytes)),
            domain: domain_bytes.map(|d| RawText::new(&d, lim.max_name_bytes)),
            workstation: obs
                .credential
                .workstation
                .as_ref()
                .map(|w| RawText::new(w.as_bytes(), lim.max_name_bytes)),
            user_hash,
            secret: protected,
        };
        tracing::debug!(
            record = %record.record_id,
            kind = ?record.secret.kind,
            service = %record.context.service,
            "credential attempt protected"
        );
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    fn protect_password(
        &self,
        password: &[u8],
        record_id: &RecordId,
        env: &dyn rsh_base::Env,
        canonical_local: Option<&str>,
        hash_secret: &dyn Fn(&[u8]) -> KeyedHash,
        hash_pair: &dyn Fn(&[u8]) -> Option<KeyedHash>,
        clip_secret: &dyn Fn(&[u8]) -> (SecretBytes, bool),
    ) -> Result<ProtectedSecret, IntakeError> {
        let shape = self.shape.analyse(password, canonical_local);
        let (clipped, truncated) = clip_secret(password);
        let material = SecretMaterial::Password(clipped);
        let sealed = seal::seal(self.keys.as_ref(), env, record_id, &material)?;
        Ok(ProtectedSecret {
            kind: SecretKind::Plaintext,
            scheme: None,
            secret_hash: Some(hash_secret(password)),
            pair_hash: hash_pair(password),
            shape: Some(shape),
            sealed: Some(sealed),
            public_key_fingerprint: None,
            original_len: u64::try_from(password.len()).unwrap_or(u64::MAX),
            truncated,
            crackable: false,
        })
    }
}

/// Owns a captured secret taken out of an observation; zeroises it when dropped.
struct SecretGuard(CapturedSecret);

impl Drop for SecretGuard {
    fn drop(&mut self) {
        wipe_captured_secret(&mut self.0);
    }
}

/// Zeroises the non-`SecretBytes` parts of a material value.
fn drop_material(m: SecretMaterial) {
    if let SecretMaterial::ChallengeResponse {
        mut challenge,
        mut response,
        ..
    } = m
    {
        crate::secret::wipe_vec(&mut challenge);
        crate::secret::wipe_vec(&mut response);
    }
}
