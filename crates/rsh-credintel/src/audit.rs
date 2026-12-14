//! Audit records for every sensitive read and every validity check.
//!
//! An [`AuditRecord`] names who did what to which records, why, under which grant, and the
//! outcome. It never contains a secret. Records go to an [`AuditSink`] (append-only in
//! production); a reveal or a check proceeds only after its record was accepted.

use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::observation::RecordId;
use crate::timestamp::Timestamp;

/// Audited action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// Reveal of one clear secret.
    RevealSecret,
    /// Export of challenge–response captures for offline cracking.
    ExportCrackable,
    /// Validity check of an attempted pair against the real identity provider.
    ValidityCheck,
}

/// Outcome recorded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The action was authorised and is about to happen.
    Authorized,
    /// The policy refused it.
    Denied {
        /// Policy's reason.
        reason: String,
    },
    /// A validity check returned valid.
    Valid,
    /// A validity check returned not valid.
    NotValid,
    /// The action failed after authorisation.
    Failed {
        /// Error class (no secret material).
        error: String,
    },
}

/// One audit record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Identifier (`aud_` + 32 hex digits).
    pub audit_id: String,
    /// Time of the action.
    pub at: Timestamp,
    /// Who.
    pub principal: String,
    /// Their roles, as supplied by the caller.
    pub roles: Vec<String>,
    /// Named grant used, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// What.
    pub action: AuditAction,
    /// Which records.
    pub records: Vec<RecordId>,
    /// Why (free text from the requester).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Case reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Recorded approver of a validity check (decision D7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// Outcome.
    pub outcome: AuditOutcome,
}

/// The audit sink could not record.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("audit sink failure: {0}")]
pub struct AuditError(pub String);

/// Append-only destination of audit records.
pub trait AuditSink: Send + Sync + 'static {
    /// Appends a record durably. An error means the record was not stored.
    fn append<'a>(&'a self, record: &'a AuditRecord) -> BoxFuture<'a, Result<(), AuditError>>;
}

/// Generates an audit identifier from `env`.
pub(crate) fn audit_id(env: &dyn rsh_base::Env) -> String {
    format!("aud_{}", hex::encode(rsh_base::random_array::<16>(env)))
}

/// An in-memory [`AuditSink`] for tests, with a switch to simulate failures.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    records: Mutex<Vec<AuditRecord>>,
    fail: AtomicBool,
}

impl MemoryAuditSink {
    /// An empty sink that accepts records.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes later appends fail (or succeed again).
    pub fn set_failing(&self, failing: bool) {
        self.fail.store(failing, Ordering::SeqCst);
    }

    /// Records appended so far.
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records.lock().clone()
    }
}

impl AuditSink for MemoryAuditSink {
    fn append<'a>(&'a self, record: &'a AuditRecord) -> BoxFuture<'a, Result<(), AuditError>> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err(AuditError("simulated failure".into()));
            }
            self.records.lock().push(record.clone());
            Ok(())
        })
    }
}
