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
use crate::keys::KeyProvider;
use crate::observation::{CredentialRecord, RecordId, SecretKind};
use crate::seal::{self, CryptoError, SecretMaterial};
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
        check_reason(reason)?;
        let ids: Vec<RecordId> = records.iter().map(|r| r.record_id.clone()).collect();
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
