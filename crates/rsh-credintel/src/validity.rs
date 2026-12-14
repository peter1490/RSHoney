//! Validity check of attempted pairs against the real identity provider (decision D7).
//!
//! **Off by default.** This module defines only the [`ValidityChecker`] trait, the
//! configuration gate and the safeguards around it. No implementation that talks to a real
//! directory or identity provider exists in this crate; [`MockValidityChecker`] is a test
//! double.
//!
//! Safeguards, all enforced by [`ValidityGate`] before the checker is called:
//!
//! 1. explicit enablement **and** a recorded approval (approver, date, reference);
//! 2. at most `max_checks_per_account` checks per account per `account_window_secs`, so
//!    checking can never lock out a real account. Accounts are keyed by the confusable
//!    skeleton of the normalised local part, so `CORP\JDoe`, `jdoe@corp.example` and
//!    look-alike spellings share one budget. A slot is consumed before the check and never
//!    refunded, even if the check fails;
//! 3. a global rate limit;
//! 4. an audit record per check, written before the checker is called (no record, no
//!    check), plus a completion record;
//! 5. the result records only valid or not valid.
//!
//! When the account table is full of live entries, new accounts are refused (fail closed):
//! evicting a live entry could let an account exceed its cap.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditAction, AuditOutcome, AuditRecord, AuditSink, audit_id};
use crate::keys::KeyProvider;
use crate::names::{self, NormalizedName};
use crate::observation::{CredentialRecord, RecordId, SecretKind};
use crate::reveal::Requester;
use crate::seal::{self, SecretMaterial};
use crate::secret::SecretBytes;
use crate::timestamp::Timestamp;

/// Recorded approval of validity checking.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Who approved (Legal, DPO, identity team lead).
    pub approver: String,
    /// When.
    pub approved_at: Timestamp,
    /// Reference of the decision (ticket, minutes).
    pub reference: String,
}

/// Configuration of the validity gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ValidityConfig {
    /// Master switch. Default `false`.
    pub enabled: bool,
    /// Required when enabled.
    pub approval: Option<Approval>,
    /// Checks per account per window. Keep below the identity provider's lockout threshold.
    pub max_checks_per_account: u32,
    /// Per-account window.
    pub account_window_secs: u64,
    /// Checks across all accounts per global window.
    pub global_max_checks: u32,
    /// Global window.
    pub global_window_secs: u64,
    /// Accounts tracked at once.
    pub max_tracked_accounts: usize,
}

impl Default for ValidityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            approval: None,
            max_checks_per_account: 1,
            account_window_secs: 86_400,
            global_max_checks: 30,
            global_window_secs: 3600,
            max_tracked_accounts: 100_000,
        }
    }
}

/// Validity of a pair. Nothing else is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Validity {
    /// The pair is a currently valid credential.
    Valid,
    /// It is not.
    NotValid,
}

/// Result of a check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidityResult {
    /// Record checked.
    pub record_id: RecordId,
    /// Valid or not.
    pub validity: Validity,
    /// When.
    pub checked_at: Timestamp,
    /// Audit record written before the check.
    pub audit_id: String,
    /// Whether the completion record was written too.
    pub completion_audited: bool,
}

/// The checker failed (unreachable, timeout). Carries no secret material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("validity checker failed: {0}")]
pub struct CheckerError(pub String);

/// Checks a pair against the real identity provider. Implemented only in a deployment that
/// has the approval of decision D7, with the identity team.
pub trait ValidityChecker: Send + Sync + 'static {
    /// Whether `secret` is the current password of `account`. Must not have any other
    /// effect visible to the account owner beyond what the identity team agreed to.
    fn check<'a>(
        &'a self,
        account: &'a NormalizedName,
        secret: &'a SecretBytes,
    ) -> BoxFuture<'a, Result<bool, CheckerError>>;
}

/// Refusal or failure of the gate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ValidityError {
    /// Checking is disabled.
    #[error("validity checking is disabled")]
    Disabled,
    /// Enabled without an approval naming an approver.
    #[error("validity checking is enabled without a recorded approval")]
    NotApproved,
    /// Configuration out of range.
    #[error("invalid validity configuration: {0}")]
    BadConfig(&'static str),
    /// The record is not a clear-text password with a user name.
    #[error("record cannot be checked: {0}")]
    NotCheckable(&'static str),
    /// The account's budget is used up for the window.
    #[error("per-account check limit reached")]
    AccountLimit,
    /// The global rate limit is reached.
    #[error("global check rate limit reached")]
    GlobalLimit,
    /// The account table is full of live entries.
    #[error("account tracking table full")]
    TrackingFull,
    /// The pre-check audit record could not be written; no check was made.
    #[error("audit write failed; no check was made: {0}")]
    AuditFailed(String),
    /// Decryption failed.
    #[error("could not open the sealed secret")]
    Crypto,
    /// The checker failed. The slot stays consumed.
    #[error(transparent)]
    Checker(#[from] CheckerError),
}

#[derive(Debug, Default)]
struct GateState {
    accounts: HashMap<String, VecDeque<u64>>,
    global: VecDeque<u64>,
}

/// Rate limiter of the gate, exposed for tests and for callers that want to pre-check.
#[derive(Debug)]
pub struct CheckBudget {
    per_account: u32,
    account_window_ms: u64,
    global: u32,
    global_window_ms: u64,
    max_accounts: usize,
    state: Mutex<GateState>,
}

impl CheckBudget {
    /// A budget from the configuration's limits.
    pub fn new(cfg: &ValidityConfig) -> Self {
        Self {
            per_account: cfg.max_checks_per_account,
            account_window_ms: cfg.account_window_secs.saturating_mul(1000),
            global: cfg.global_max_checks,
            global_window_ms: cfg.global_window_secs.saturating_mul(1000),
            max_accounts: cfg.max_tracked_accounts,
            state: Mutex::new(GateState::default()),
        }
    }

    /// The account key of a name: skeleton of the normalised local part.
    pub fn account_key(name: &NormalizedName) -> String {
        if name.skeleton.is_empty() {
            name.local.clone()
        } else {
            name.skeleton.clone()
        }
    }

    /// Atomically reserves one check for `account_key` at monotonic time `now_ms`.
    /// A reservation is never returned.
    pub fn reserve(&self, account_key: &str, now_ms: u64) -> Result<(), ValidityError> {
        let mut g = self.state.lock();
        let gw = self.global_window_ms;
        while g
            .global
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) >= gw)
        {
            g.global.pop_front();
        }
        let aw = self.account_window_ms;
        let tracked = g.accounts.contains_key(account_key);
        if !tracked && g.accounts.len() >= self.max_accounts {
            g.accounts
                .retain(|_, q| q.back().is_some_and(|&t| now_ms.saturating_sub(t) < aw));
            if g.accounts.len() >= self.max_accounts {
                return Err(ValidityError::TrackingFull);
            }
        }
        let used = match g.accounts.get_mut(account_key) {
            Some(q) => {
                while q.front().is_some_and(|&t| now_ms.saturating_sub(t) >= aw) {
                    q.pop_front();
                }
                q.len()
            }
            None => 0,
        };
        if used >= usize::try_from(self.per_account).unwrap_or(usize::MAX) {
            return Err(ValidityError::AccountLimit);
        }
        if g.global.len() >= usize::try_from(self.global).unwrap_or(usize::MAX) {
            return Err(ValidityError::GlobalLimit);
        }
        g.global.push_back(now_ms);
        g.accounts
            .entry(account_key.to_owned())
            .or_default()
            .push_back(now_ms);
        Ok(())
    }

    /// Accounts currently tracked.
    pub fn tracked_accounts(&self) -> usize {
        self.state.lock().accounts.len()
    }
}

/// The gate in front of a [`ValidityChecker`].
pub struct ValidityGate {
    cfg: ValidityConfig,
    budget: CheckBudget,
    checker: Arc<dyn ValidityChecker>,
    audit: Arc<dyn AuditSink>,
    keys: Arc<dyn KeyProvider>,
}

impl std::fmt::Debug for ValidityGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidityGate")
            .field("config", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl ValidityGate {
    /// Builds a gate. Fails when the configuration is enabled without an approval or has
    /// a zero limit or window.
    pub fn new(
        cfg: ValidityConfig,
        checker: Arc<dyn ValidityChecker>,
        audit: Arc<dyn AuditSink>,
        keys: Arc<dyn KeyProvider>,
    ) -> Result<Self, ValidityError> {
        Self::validate(&cfg)?;
        Ok(Self {
            budget: CheckBudget::new(&cfg),
            cfg,
            checker,
            audit,
            keys,
        })
    }

    fn validate(cfg: &ValidityConfig) -> Result<(), ValidityError> {
        if cfg.enabled {
            let ok = cfg
                .approval
                .as_ref()
                .is_some_and(|a| !a.approver.trim().is_empty() && !a.reference.trim().is_empty());
            if !ok {
                return Err(ValidityError::NotApproved);
            }
        }
        if cfg.max_checks_per_account == 0 || cfg.global_max_checks == 0 {
            return Err(ValidityError::BadConfig("limits must be at least 1"));
        }
        if cfg.account_window_secs == 0 || cfg.global_window_secs == 0 {
            return Err(ValidityError::BadConfig(
                "windows must be at least 1 second",
            ));
        }
        if cfg.max_tracked_accounts == 0 {
            return Err(ValidityError::BadConfig(
                "max_tracked_accounts must be at least 1",
            ));
        }
        Ok(())
    }

    /// The budget (for inspection).
    pub fn budget(&self) -> &CheckBudget {
        &self.budget
    }

    /// Checks the pair of `record`, if every safeguard allows it.
    pub async fn check(
        &self,
        record: &CredentialRecord,
        initiator: &Requester,
        env: &dyn rsh_base::Env,
    ) -> Result<ValidityResult, ValidityError> {
        if !self.cfg.enabled {
            return Err(ValidityError::Disabled);
        }
        let approver = self
            .cfg
            .approval
            .as_ref()
            .map(|a| a.approver.clone())
            .ok_or(ValidityError::NotApproved)?;
        if record.secret.kind != SecretKind::Plaintext {
            return Err(ValidityError::NotCheckable("not a clear-text password"));
        }
        let sealed = record
            .secret
            .sealed
            .as_ref()
            .ok_or(ValidityError::NotCheckable("no sealed secret"))?;
        if record.secret.truncated {
            return Err(ValidityError::NotCheckable(
                "secret was truncated at intake",
            ));
        }
        let user = record
            .username
            .as_ref()
            .ok_or(ValidityError::NotCheckable("no user name"))?;
        let name = names::normalize(
            user.as_bytes(),
            record.domain.as_ref().map(|d| d.as_bytes()),
        );
        if !name.is_matchable() {
            return Err(ValidityError::NotCheckable("user name not matchable"));
        }
        let now_ms = u64::try_from(env.monotonic().as_millis()).unwrap_or(u64::MAX);
        self.budget
            .reserve(&CheckBudget::account_key(&name), now_ms)?;

        let base = |outcome: AuditOutcome| AuditRecord {
            audit_id: audit_id(env),
            at: Timestamp::now(env),
            principal: initiator.principal.clone(),
            roles: initiator.roles.clone(),
            grant: initiator.grant.clone(),
            action: AuditAction::ValidityCheck,
            records: vec![record.record_id.clone()],
            reason: None,
            case_id: None,
            approver: Some(approver.clone()),
            outcome,
        };
        let pre = base(AuditOutcome::Authorized);
        self.audit
            .append(&pre)
            .await
            .map_err(|e| ValidityError::AuditFailed(e.0))?;

        let material = seal::open(self.keys.as_ref(), &record.record_id, sealed)
            .map_err(|_| ValidityError::Crypto)?;
        let SecretMaterial::Password(secret) = material else {
            return Err(ValidityError::NotCheckable(
                "sealed material is not a password",
            ));
        };
        let result = self.checker.check(&name, &secret).await;
        drop(secret);
        let valid = match result {
            Ok(v) => v,
            Err(e) => {
                let rec = base(AuditOutcome::Failed {
                    error: "checker_error".into(),
                });
                if let Err(ae) = self.audit.append(&rec).await {
                    tracing::warn!(error = %ae, "could not audit a failed validity check");
                }
                return Err(ValidityError::Checker(e));
            }
        };
        let validity = if valid {
            Validity::Valid
        } else {
            Validity::NotValid
        };
        let post = base(if valid {
            AuditOutcome::Valid
        } else {
            AuditOutcome::NotValid
        });
        let completion_audited = match self.audit.append(&post).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "could not audit a validity check result");
                false
            }
        };
        Ok(ValidityResult {
            record_id: record.record_id.clone(),
            validity,
            checked_at: Timestamp::now(env),
            audit_id: pre.audit_id,
            completion_audited,
        })
    }
}

/// Test double: a pair is valid when (normalised local part, secret) is in its list.
/// Counts calls so tests can assert the gate's limits.
#[derive(Default)]
pub struct MockValidityChecker {
    valid: Vec<(String, SecretBytes)>,
    calls: Mutex<HashMap<String, u32>>,
    fail: bool,
}

impl std::fmt::Debug for MockValidityChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockValidityChecker")
            .field("entries", &self.valid.len())
            .finish()
    }
}

impl MockValidityChecker {
    /// A checker for which nothing is valid.
    pub fn new() -> Self {
        Self::default()
    }

    /// A checker that always fails.
    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }

    /// Declares a valid pair.
    pub fn with_valid(mut self, local: &str, secret: &[u8]) -> Self {
        self.valid
            .push((local.to_lowercase(), SecretBytes::copy_from(secret)));
        self
    }

    /// Calls made per account key.
    pub fn calls(&self) -> HashMap<String, u32> {
        self.calls.lock().clone()
    }
}

impl ValidityChecker for MockValidityChecker {
    fn check<'a>(
        &'a self,
        account: &'a NormalizedName,
        secret: &'a SecretBytes,
    ) -> BoxFuture<'a, Result<bool, CheckerError>> {
        Box::pin(async move {
            {
                let mut c = self.calls.lock();
                let e = c.entry(CheckBudget::account_key(account)).or_insert(0);
                *e = e.saturating_add(1);
            }
            if self.fail {
                return Err(CheckerError("mock failure".into()));
            }
            Ok(self
                .valid
                .iter()
                .any(|(l, s)| *l == account.local && s == secret))
        })
    }
}
