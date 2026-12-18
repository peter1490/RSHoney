//! The reveal path: the only way to get a clear secret back out of a record.
//!
//! [`Revealer::reveal`] asks a [`RevealPolicy`] (the caller's role check), then writes an
//! [`AuditRecord`] to the [`AuditSink`], and only then decrypts. If the policy refuses, a
//! denial is audited (best effort) and nothing is decrypted. If the audit write fails, the
//! reveal fails and nothing is decrypted.
//!
//! Challenge–response captures are exported in the line format of offline password-audit
//! tools through the same gate ([`Revealer::export_crackable`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::audit::{AuditAction, AuditOutcome, AuditRecord, AuditSink, audit_id};
use crate::keys::{KeyId, KeyProvider};
use crate::observation::{CredentialRecord, RecordId, SecretKind};
use crate::seal::{self, CryptoError, SealedSecret, SecretMaterial};
use crate::secret::SecretBytes;
use crate::timestamp::Timestamp;

/// Who asks. Roles and grants are supplied by the caller (from its identity provider).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requester {
    /// Principal (user identifier).
    pub principal: String,
    /// Roles held.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Named grant to see clear passwords (docs/05 §4: "allowed with a named grant").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
}

/// Why. A non-empty reason is mandatory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealReason {
    /// Free-text justification.
    pub text: String,
    /// Case reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
}

/// Longest accepted reason, in bytes.
pub const MAX_REASON_BYTES: usize = 2048;

/// What is being requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevealAction {
    /// One clear secret.
    RevealSecret,
    /// Crackable lines of challenge–response captures.
    ExportCrackable,
}

/// Permission granted by a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    /// Grant recorded in the audit log.
    pub grant: Option<String>,
}

/// Refusal by a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    /// Reason recorded in the audit log and returned to the caller.
    pub reason: String,
}

/// Decides whether a requester may see clear secrets. Implemented by the caller.
pub trait RevealPolicy: Send + Sync + 'static {
    /// Authorises or refuses `action` on `records` for `requester`.
    fn authorize(
        &self,
        requester: &Requester,
        action: RevealAction,
        records: &[&CredentialRecord],
    ) -> Result<Authorization, Denial>;
}

/// A stock policy: the requester must hold one of `roles` and, when `require_grant`, a
/// non-empty named grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleGrantPolicy {
    /// Roles allowed (docs/05 §4: `intel` and `admin`, with a named grant).
    pub roles: BTreeSet<String>,
    /// Whether a named grant is also required.
    pub require_grant: bool,
}

impl RevealPolicy for RoleGrantPolicy {
    fn authorize(
        &self,
        requester: &Requester,
        _action: RevealAction,
        _records: &[&CredentialRecord],
    ) -> Result<Authorization, Denial> {
        if !requester.roles.iter().any(|r| self.roles.contains(r)) {
            return Err(Denial {
                reason: "role not allowed to see attempted secrets".into(),
            });
        }
        let grant = requester.grant.clone().filter(|g| !g.trim().is_empty());
        if self.require_grant && grant.is_none() {
            return Err(Denial {
                reason: "named grant required".into(),
            });
        }
        Ok(Authorization { grant })
    }
}

/// Failure of a reveal or export. Carries no secret material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RevealError {
    /// Missing or oversized reason.
    #[error("a reason of 1 to {MAX_REASON_BYTES} bytes is required")]
    BadReason,
    /// The policy refused.
    #[error("reveal denied: {0}")]
    Denied(String),
    /// The audit record could not be written; nothing was revealed.
    #[error("audit write failed; nothing was revealed: {0}")]
    AuditFailed(String),
    /// The record holds no sealed secret.
    #[error("record holds no sealed secret")]
    NothingSealed,
    /// Decryption failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// A revealed secret. Redacted in `Debug`; zeroised on drop.
pub enum RevealedSecret {
    /// A clear-text password.
    Password(SecretBytes),
    /// A challenge–response exchange.
    ChallengeResponse {
        /// Scheme.
        scheme: String,
        /// Server challenge.
        challenge: SecretBytes,
        /// Client response.
        response: SecretBytes,
        /// Crackable line, if the engine produced one.
        crackable: Option<SecretBytes>,
    },
    /// A hash sent as such.
    Hash {
        /// Scheme.
        scheme: String,
        /// Value.
        value: SecretBytes,
    },
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::ChallengeResponse { scheme, .. } => {
                write!(f, "ChallengeResponse({scheme}, <redacted>)")
            }
            Self::Hash { scheme, .. } => write!(f, "Hash({scheme}, <redacted>)"),
        }
    }
}

impl From<SecretMaterial> for RevealedSecret {
    fn from(m: SecretMaterial) -> Self {
        match m {
            SecretMaterial::Password(p) => Self::Password(p),
            SecretMaterial::ChallengeResponse {
                scheme,
                challenge,
                response,
                crackable,
            } => Self::ChallengeResponse {
                scheme,
                challenge: SecretBytes::new(challenge),
                response: SecretBytes::new(response),
                crackable,
            },
            SecretMaterial::Hash { scheme, value } => Self::Hash { scheme, value },
        }
    }
}

/// The result of a reveal.
#[derive(Debug)]
pub struct Revealed {
    /// Record revealed.
    pub record_id: RecordId,
    /// Audit record written before the reveal.
    pub audit_id: String,
    /// The secret.
    pub secret: RevealedSecret,
}

/// Why a record was left out of an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportSkip {
    /// Not a challenge–response capture.
    NotChallengeResponse,
    /// The engine produced no crackable line for it.
    NoCrackableLine,
    /// The line contained a line break (would corrupt the file).
    MalformedLine,
    /// Decryption failed.
    DecryptionFailed,
}

/// Crackable lines grouped by scheme (one file per tool mode). Redacted in `Debug`.
pub struct CrackableExport {
    /// Audit record written before the export.
    pub audit_id: String,
    /// Newline-terminated lines per scheme.
    pub by_scheme: BTreeMap<String, SecretBytes>,
    /// Records included.
    pub included: Vec<RecordId>,
    /// Records left out, with the reason.
    pub skipped: Vec<(RecordId, ExportSkip)>,
}

impl fmt::Debug for CrackableExport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrackableExport")
            .field("audit_id", &self.audit_id)
            .field("schemes", &self.by_scheme.keys().collect::<Vec<_>>())
            .field("included", &self.included.len())
            .field("skipped", &self.skipped)
            .finish()
    }
}

/// The reveal gate.
pub struct Revealer {
    keys: Arc<dyn KeyProvider>,
    policy: Arc<dyn RevealPolicy>,
    audit: Arc<dyn AuditSink>,
}

impl fmt::Debug for Revealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Revealer")
    }
}

fn check_reason(reason: &RevealReason) -> Result<(), RevealError> {
    let t = reason.text.trim();
    if t.is_empty() || reason.text.len() > MAX_REASON_BYTES {
        return Err(RevealError::BadReason);
    }
    Ok(())
}

/// Builds an audit record for a reveal or an export.
fn audit_entry(
    env: &dyn rsh_base::Env,
    requester: &Requester,
    action: AuditAction,
    records: Vec<RecordId>,
    reason: &RevealReason,
    grant: Option<String>,
    outcome: AuditOutcome,
) -> AuditRecord {
    AuditRecord {
        audit_id: audit_id(env),
        at: Timestamp::now(env),
        principal: requester.principal.clone(),
        roles: requester.roles.clone(),
        grant,
        action,
        records,
        reason: Some(reason.text.clone()),
        case_id: reason.case_id.clone(),
        approver: None,
        outcome,
    }
}

impl Revealer {
    /// A gate over `keys`, using `policy` and writing to `audit`.
    pub fn new(
        keys: Arc<dyn KeyProvider>,
        policy: Arc<dyn RevealPolicy>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            keys,
            policy,
            audit,
        }
    }

    async fn authorize_and_audit(
        &self,
        env: &dyn rsh_base::Env,
        requester: &Requester,
        reason: &RevealReason,
        action: RevealAction,
        records: &[&CredentialRecord],
    ) -> Result<String, RevealError> {
        let ids: Vec<RecordId> = records.iter().map(|r| r.record_id.clone()).collect();
        self.authorize_ids(env, requester, reason, action, records, ids)
            .await
    }

    async fn authorize_ids(
        &self,
        env: &dyn rsh_base::Env,
        requester: &Requester,
        reason: &RevealReason,
        action: RevealAction,
        records: &[&CredentialRecord],
        ids: Vec<RecordId>,
    ) -> Result<String, RevealError> {
        check_reason(reason)?;
        let audit_action = match action {
            RevealAction::RevealSecret => AuditAction::RevealSecret,
            RevealAction::ExportCrackable => AuditAction::ExportCrackable,
        };
        match self.policy.authorize(requester, action, records) {
            Err(denial) => {
                let rec = audit_entry(
                    env,
                    requester,
                    audit_action,
                    ids,
                    reason,
                    requester.grant.clone(),
                    AuditOutcome::Denied {
                        reason: denial.reason.clone(),
                    },
                );
                // Best effort: the denial stands whether or not it could be recorded.
                if let Err(e) = self.audit.append(&rec).await {
                    tracing::warn!(error = %e, "could not audit a denied reveal");
                }
                Err(RevealError::Denied(denial.reason))
            }
            Ok(auth) => {
                let rec = audit_entry(
                    env,
                    requester,
                    audit_action,
                    ids,
                    reason,
                    auth.grant,
                    AuditOutcome::Authorized,
                );
                self.audit
                    .append(&rec)
                    .await
                    .map_err(|e| RevealError::AuditFailed(e.0))?;
                Ok(rec.audit_id)
            }
        }
    }

    /// Reveals the clear secret of `record` to `requester` for `reason`.
    pub async fn reveal(
        &self,
        record: &CredentialRecord,
        requester: &Requester,
        reason: &RevealReason,
        env: &dyn rsh_base::Env,
    ) -> Result<Revealed, RevealError> {
        let audit_id = self
            .authorize_and_audit(
                env,
                requester,
                reason,
                RevealAction::RevealSecret,
                &[record],
            )
            .await?;
        let sealed = record
            .secret
            .sealed
            .as_ref()
            .ok_or(RevealError::NothingSealed)?;
        let material = seal::open(self.keys.as_ref(), &record.record_id, sealed)?;
        tracing::info!(
            record = %record.record_id,
            principal = %requester.principal,
            audit = %audit_id,
            "attempted secret revealed"
        );
        Ok(Revealed {
            record_id: record.record_id.clone(),
            audit_id,
            secret: material.into(),
        })
    }

    /// Reveals the clear secret behind a seal stored outside this crate (for example the
    /// `rshoney.credential.secret` of an event written by the pipeline), through the same
    /// gate as [`Self::reveal`]: reason, policy (asked with no full record: the policy sees
    /// an empty record list), audit record, then decryption. The seal opens only for its own
    /// record identifier.
    pub async fn reveal_stored(
        &self,
        seal: &StoredSeal,
        requester: &Requester,
        reason: &RevealReason,
        env: &dyn rsh_base::Env,
    ) -> Result<Revealed, RevealError> {
        let (record_id, sealed) = seal.decode(DEFAULT_MAX_CIPHERTEXT)?;
        let audit_id = self
            .authorize_ids(
                env,
                requester,
                reason,
                RevealAction::RevealSecret,
                &[],
                vec![record_id.clone()],
            )
            .await?;
        let material = seal::open(self.keys.as_ref(), &record_id, &sealed)?;
        tracing::info!(
            record = %record_id,
            principal = %requester.principal,
            audit = %audit_id,
            "attempted secret revealed (stored seal)"
        );
        Ok(Revealed {
            record_id,
            audit_id,
            secret: material.into(),
        })
    }

    /// Exports the crackable lines of challenge–response `records`, grouped by scheme.
    /// One audit record covers the whole export and is written before any decryption.
    pub async fn export_crackable(
        &self,
        records: &[CredentialRecord],
        requester: &Requester,
        reason: &RevealReason,
        env: &dyn rsh_base::Env,
    ) -> Result<CrackableExport, RevealError> {
        let refs: Vec<&CredentialRecord> = records.iter().collect();
        let audit_id = self
            .authorize_and_audit(env, requester, reason, RevealAction::ExportCrackable, &refs)
            .await?;
        let mut lines: Vec<(String, SecretBytes)> = Vec::new();
        let mut included = Vec::new();
        let mut skipped = Vec::new();
        for r in records {
            let id = r.record_id.clone();
            if r.secret.kind != SecretKind::ChallengeResponse {
                skipped.push((id, ExportSkip::NotChallengeResponse));
                continue;
            }
            let Some(sealed) = &r.secret.sealed else {
                skipped.push((id, ExportSkip::NoCrackableLine));
                continue;
            };
            let Ok(material) = seal::open(self.keys.as_ref(), &r.record_id, sealed) else {
                skipped.push((id, ExportSkip::DecryptionFailed));
                continue;
            };
            let SecretMaterial::ChallengeResponse {
                scheme,
                crackable: Some(line),
                ..
            } = material
            else {
                skipped.push((id, ExportSkip::NoCrackableLine));
                continue;
            };
            if line.expose().iter().any(|b| *b == b'\n' || *b == b'\r') || line.is_empty() {
                skipped.push((id, ExportSkip::MalformedLine));
                continue;
            }
            lines.push((scheme, line));
            included.push(id);
        }
        // Size each scheme's buffer exactly so it never reallocates (a reallocation would
        // leave an un-zeroised copy of the lines behind).
        let mut sizes: BTreeMap<String, usize> = BTreeMap::new();
        for (scheme, line) in &lines {
            let e = sizes.entry(scheme.clone()).or_insert(0);
            *e = e.saturating_add(line.len()).saturating_add(1);
        }
        let mut grouped: BTreeMap<String, Vec<u8>> = sizes
            .into_iter()
            .map(|(k, n)| (k, Vec::with_capacity(n)))
            .collect();
        for (scheme, line) in &lines {
            if let Some(buf) = grouped.get_mut(scheme) {
                buf.extend_from_slice(line.expose());
                buf.push(b'\n');
            }
        }
        drop(lines);
        Ok(CrackableExport {
            audit_id,
            by_scheme: grouped
                .into_iter()
                .map(|(k, v)| (k, SecretBytes::new(v)))
                .collect(),
            included,
            skipped,
        })
    }
}

/// Largest ciphertext a [`StoredSeal`] may carry by default (bytes, after hex decoding).
pub const DEFAULT_MAX_CIPHERTEXT: usize = 1 << 20;

/// A record-bound seal as another system stores it: the record identifier and the
/// [`SealedSecret`] fields, hex-encoded. This is the form the pipeline writes into an event
/// (`rshoney.credential.secret` holds `key_id`, `algorithm`, `nonce` and `ciphertext`, and
/// `extra.credintel.record_id` the record identifier). It holds no clear text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSeal {
    /// Record identifier the seal is bound to (part of the AEAD associated data).
    pub record_id: String,
    /// Encryption key identifier.
    pub key_id: String,
    /// AEAD algorithm ([`crate::seal::AEAD_ALG`]).
    pub algorithm: String,
    /// Nonce, hexadecimal.
    pub nonce: String,
    /// Ciphertext followed by the tag, hexadecimal.
    pub ciphertext: String,
}

impl StoredSeal {
    /// The stored form of a record's seal.
    pub fn new(record_id: &RecordId, sealed: &SealedSecret) -> Self {
        Self {
            record_id: record_id.as_str().to_owned(),
            key_id: sealed.key_id.as_str().to_owned(),
            algorithm: sealed.alg.clone(),
            nonce: hex::encode(&sealed.nonce),
            ciphertext: hex::encode(&sealed.ciphertext),
        }
    }

    /// The stored form of a record's seal, if it has one.
    pub fn of_record(record: &CredentialRecord) -> Option<Self> {
        record
            .secret
            .sealed
            .as_ref()
            .map(|s| Self::new(&record.record_id, s))
    }

    /// Decodes the hex fields. Refuses an empty record identifier, a ciphertext longer than
    /// `max_ciphertext` bytes and malformed hex, before any key is fetched.
    pub fn decode(&self, max_ciphertext: usize) -> Result<(RecordId, SealedSecret), CryptoError> {
        if self.record_id.is_empty()
            || self.record_id.len() > 256
            || self.key_id.is_empty()
            || self.key_id.len() > 256
            || self.algorithm.len() > 64
            || self.nonce.len() > 128
            || self.ciphertext.len() > max_ciphertext.saturating_mul(2)
        {
            return Err(CryptoError::Malformed);
        }
        let nonce = hex::decode(&self.nonce).map_err(|_| CryptoError::Malformed)?;
        let ciphertext = hex::decode(&self.ciphertext).map_err(|_| CryptoError::Malformed)?;
        Ok((
            RecordId::from_string(self.record_id.clone()),
            SealedSecret {
                alg: self.algorithm.clone(),
                key_id: KeyId::new(self.key_id.clone()),
                nonce,
                ciphertext,
            },
        ))
    }
}

/// What a caller that authorises and audits reveals itself (for example the administration
/// API, which checks its own grants and writes its own audit log) hands to [`SealOpener`]:
/// who asked, under which grant, why, and the identifier of the audit record it wrote
/// *before* asking. The opener refuses to work without them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAuthorization {
    /// Principal the secret is revealed to.
    pub principal: String,
    /// Named grant that allowed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// Identifier of the caller's audit record, written before the reveal.
    pub audit_id: String,
    /// Justification recorded with it.
    pub reason: String,
}

/// Configuration of [`SealOpener`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenerConfig {
    /// A named grant must be present in the authorisation.
    pub require_grant: bool,
    /// Largest ciphertext accepted, in bytes.
    pub max_ciphertext_bytes: usize,
}

impl Default for OpenerConfig {
    fn default() -> Self {
        Self {
            require_grant: true,
            max_ciphertext_bytes: DEFAULT_MAX_CIPHERTEXT,
        }
    }
}

/// Opens record-bound seals for a caller that holds the encryption keys (a [`KeyProvider`]
/// over the same key ring as the pipeline's intake) and that has authorised and audited the
/// reveal itself. Use [`Revealer`] instead when this crate should run the policy and write the
/// audit record.
///
/// A seal opens only for the record identifier it was sealed for and only with the key named
/// by its key identifier; a ciphertext copied to another record, a wrong key or a tampered
/// value fails with [`CryptoError::Authentication`].
pub struct SealOpener {
    keys: Arc<dyn KeyProvider>,
    cfg: OpenerConfig,
}

impl fmt::Debug for SealOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealOpener")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

fn check_external(auth: &ExternalAuthorization, require_grant: bool) -> Result<(), RevealError> {
    let reason = auth.reason.trim();
    if reason.is_empty() || auth.reason.len() > MAX_REASON_BYTES {
        return Err(RevealError::BadReason);
    }
    if auth.principal.trim().is_empty() || auth.principal.len() > 512 {
        return Err(RevealError::Denied("a principal is required".into()));
    }
    if auth.audit_id.trim().is_empty() || auth.audit_id.len() > 256 {
        return Err(RevealError::Denied(
            "an audit record must be written before the reveal".into(),
        ));
    }
    if require_grant
        && auth
            .grant
            .as_deref()
            .is_none_or(|g| g.trim().is_empty() || g.len() > 512)
    {
        return Err(RevealError::Denied("named grant required".into()));
    }
    Ok(())
}

impl SealOpener {
    /// An opener over `keys`.
    pub fn new(keys: Arc<dyn KeyProvider>, cfg: OpenerConfig) -> Self {
        Self { keys, cfg }
    }

    /// Opens a stored seal for an authorised, audited caller.
    pub fn open(
        &self,
        seal: &StoredSeal,
        auth: &ExternalAuthorization,
    ) -> Result<Revealed, RevealError> {
        check_external(auth, self.cfg.require_grant)?;
        let (record_id, sealed) = seal.decode(self.cfg.max_ciphertext_bytes)?;
        self.open_checked(&record_id, &sealed, auth)
    }

    /// Opens the seal of `record_id` for an authorised, audited caller.
    pub fn open_sealed(
        &self,
        record_id: &RecordId,
        sealed: &SealedSecret,
        auth: &ExternalAuthorization,
    ) -> Result<Revealed, RevealError> {
        check_external(auth, self.cfg.require_grant)?;
        if sealed.ciphertext.len() > self.cfg.max_ciphertext_bytes {
            return Err(RevealError::Crypto(CryptoError::Malformed));
        }
        self.open_checked(record_id, sealed, auth)
    }

    fn open_checked(
        &self,
        record_id: &RecordId,
        sealed: &SealedSecret,
        auth: &ExternalAuthorization,
    ) -> Result<Revealed, RevealError> {
        let material = seal::open(self.keys.as_ref(), record_id, sealed)?;
        tracing::info!(
            record = %record_id,
            principal = %auth.principal,
            audit = %auth.audit_id,
            "attempted secret revealed to an externally authorised caller"
        );
        Ok(Revealed {
            record_id: record_id.clone(),
            audit_id: auth.audit_id.clone(),
            secret: material.into(),
        })
    }
}

/// Appends `s` as a JSON string (quoted, escaped). `out` must have room: callers size it so
/// it never reallocates (a reallocation would leave an un-zeroised copy behind).
fn json_str(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 0x0f)]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

fn json_hex(out: &mut Vec<u8>, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &b in s {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 0x0f)]);
    }
    out.push(b'"');
}

/// `"key":` then a text value when `v` is UTF-8, `null` otherwise.
fn json_text_field(out: &mut Vec<u8>, key: &[u8], v: &[u8]) {
    out.extend_from_slice(key);
    if std::str::from_utf8(v).is_ok() {
        json_str(out, v);
    } else {
        out.extend_from_slice(b"null");
    }
}

impl RevealedSecret {
    /// The secret as a JSON object, in a buffer that is zeroised on drop:
    ///
    /// * `{"type":"password","text":"…"|null,"hex":"…"}` (`text` is null when the password is
    ///   not UTF-8);
    /// * `{"type":"challenge_response","scheme":"…","challenge":"<hex>","response":"<hex>",
    ///   "crackable":"…"|null}`;
    /// * `{"type":"hash","scheme":"…","text":"…"|null,"hex":"…"}`.
    pub fn to_json(&self) -> SecretBytes {
        let est = |n: usize| n.saturating_mul(8).saturating_add(256);
        let mut out = match self {
            Self::Password(p) => Vec::with_capacity(est(p.len())),
            Self::ChallengeResponse {
                scheme,
                challenge,
                response,
                crackable,
            } => Vec::with_capacity(est(scheme
                .len()
                .saturating_add(challenge.len())
                .saturating_add(response.len())
                .saturating_add(crackable.as_ref().map_or(0, SecretBytes::len)))),
            Self::Hash { scheme, value } => {
                Vec::with_capacity(est(scheme.len().saturating_add(value.len())))
            }
        };
        match self {
            Self::Password(p) => {
                out.extend_from_slice(b"{\"type\":\"password\",");
                json_text_field(&mut out, b"\"text\":", p.expose());
                out.extend_from_slice(b",\"hex\":");
                json_hex(&mut out, p.expose());
                out.push(b'}');
            }
            Self::ChallengeResponse {
                scheme,
                challenge,
                response,
                crackable,
            } => {
                out.extend_from_slice(b"{\"type\":\"challenge_response\",\"scheme\":");
                json_str(&mut out, scheme.as_bytes());
                out.extend_from_slice(b",\"challenge\":");
                json_hex(&mut out, challenge.expose());
                out.extend_from_slice(b",\"response\":");
                json_hex(&mut out, response.expose());
                match crackable {
                    Some(c) => json_text_field(&mut out, b",\"crackable\":", c.expose()),
                    None => out.extend_from_slice(b",\"crackable\":null"),
                }
                out.push(b'}');
            }
            Self::Hash { scheme, value } => {
                out.extend_from_slice(b"{\"type\":\"hash\",\"scheme\":");
                json_str(&mut out, scheme.as_bytes());
                json_text_field(&mut out, b",\"text\":", value.expose());
                out.extend_from_slice(b",\"hex\":");
                json_hex(&mut out, value.expose());
                out.push(b'}');
            }
        }
        SecretBytes::new(out)
    }
}
