//! Two-person approval (◐ in the matrix): exposing a decoy to the internet, changing egress or
//! twin policy, releasing a kill switch, and the module changes that need a second person
//! (credential validity checks, artifact sharing, profile gate overrides, external feed
//! publication, disclosures, single sign-on, retention below the floor, audit forwarding).
//!
//! 1. A person holding the kind's permission **requests** a change; the change is validated
//!    against the current object and bound to its revision. The request expires.
//! 2. A **different** person holding the permission **approves** (or rejects). The requester
//!    can never approve their own request; API keys can neither request nor approve.
//! 3. The requester or the approver **executes** it, once: the request is claimed
//!    (`approved → executing`) with a compare-and-swap, the module's executor applies the
//!    change only if the object is still at the bound revision, and the request ends
//!    `executed` or `failed`. It can never run twice.
//!
//! Every step writes an audit record before it is committed.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::fleet::ApprovalScope;
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::authz::{Decision, Permission};
use crate::error::{ApiError, ErrorCode};
use crate::ids::ApprovalId;
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::store::{Repository, StoreError, Versioned};

api_enum! {
    /// What a two-person request changes.
    pub enum ApprovalKind {
        /// Expose a decoy to the internet (`decoys.expose`).
        DecoyExposure => "decoy.exposure",
        /// Change a decoy's egress policy (`policy.change`).
        EgressPolicy => "decoy.egress_policy",
        /// Change a decoy's twin-qualification policy (`policy.change`).
        TwinPolicy => "decoy.twin_policy",
        /// Release an engaged kill switch (`decoys.expose`).
        KillSwitchRelease => "killswitch.release",
        /// Check captured credentials against the directory (`credentials.cleartext`).
        CredentialValidityCheck => "credentials.validity_check",
        /// Send an artifact to a sharing partner (`evidence.download`).
        ArtifactSharing => "artifact.sharing",
        /// Promote a profile past its fidelity gate (`deception.manage`).
        ProfileGateOverride => "profile.gate_override",
        /// Publish to an external blocking feed (`feeds.publish`).
        ExternalFeedPublication => "feed.external_publication",
        /// Disclose a vulnerability or campaign to a third party (`intel.write`).
        Disclosure => "intel.disclosure",
        /// Change the single sign-on settings (`admin.manage`).
        SsoChange => "admin.sso_change",
        /// Set a retention period below its documented floor (`admin.manage`).
        RetentionBelowFloor => "admin.retention_below_floor",
        /// Stop forwarding the audit log (`admin.manage`).
        AuditForwardingOff => "admin.audit_forwarding_off",
        /// Lift the legal hold of a case (`admin.manage`).
        LegalHoldRelease => "admin.legal_hold_release",
    }
}

impl ApprovalKind {
    /// The ◐ permission both persons must hold.
    pub fn permission(self) -> Permission {
        match self {
            ApprovalKind::DecoyExposure | ApprovalKind::KillSwitchRelease => {
                Permission::ExposeDecoy
            }
            ApprovalKind::EgressPolicy | ApprovalKind::TwinPolicy => Permission::PolicyChange,
            ApprovalKind::CredentialValidityCheck => Permission::CleartextPasswords,
            ApprovalKind::ArtifactSharing => Permission::Download,
            ApprovalKind::ProfileGateOverride => Permission::DeceptionManage,
            ApprovalKind::ExternalFeedPublication => Permission::FeedsPublish,
            ApprovalKind::Disclosure => Permission::IntelWrite,
            ApprovalKind::SsoChange
            | ApprovalKind::RetentionBelowFloor
            | ApprovalKind::AuditForwardingOff
            | ApprovalKind::LegalHoldRelease => Permission::AdminManage,
        }
    }

    /// The approval scope recorded on the decoy.
    pub fn scope(self) -> Option<ApprovalScope> {
        match self {
            ApprovalKind::DecoyExposure => Some(ApprovalScope::Exposure),
            ApprovalKind::EgressPolicy => Some(ApprovalScope::Egress),
            ApprovalKind::TwinPolicy => Some(ApprovalScope::TwinPolicy),
            _ => None,
        }
    }
}

api_enum! {
    /// State of a request.
    pub enum ApprovalStatus {
        /// Waiting for a second person.
        Pending => "pending",
        /// Approved, not executed yet.
        Approved => "approved",
        /// Rejected by a second person.
        Rejected => "rejected",
        /// Withdrawn by the requester.
        Cancelled => "cancelled",
        /// Not approved or not executed in time.
        Expired => "expired",
        /// Being executed.
        Executing => "executing",
        /// Executed (once).
        Executed => "executed",
        /// Execution failed (the object changed, or the change no longer validates).
        Failed => "failed",
    }
}

/// A two-person request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    /// Identifier.
    pub id: ApprovalId,
    /// Kind.
    pub kind: ApprovalKind,
    /// Object changed (decoy or kill-switch identifier).
    pub object_id: String,
    /// Revision of the object the change was validated against.
    pub object_revision: u64,
    /// The change (kind-specific, normalised by the module).
    #[schemars(with = "serde_json::Map<String, Value>")]
    pub change: Value,
    /// Digest of the change.
    pub change_digest: Sha256Digest,
    /// Human-readable summary of the change.
    pub summary: String,
    /// Why it is requested.
    pub reason: String,
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
    /// Expiry of the request (approval and execution must happen before).
    pub expires_at: Timestamp,
    /// Stored state (see `effective_status` in views).
    pub status: ApprovalStatus,
    /// Second person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Decision time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
    /// Decision comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_comment: Option<String>,
    /// Who executed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_by: Option<String>,
    /// Execution time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<Timestamp>,
    /// Failure code of a failed execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ErrorCode>,
}

impl ApprovalRequest {
    /// The status at `now` (pending or approved requests past their expiry are expired).
    pub fn effective_status(&self, now: Timestamp) -> ApprovalStatus {
        match self.status {
            ApprovalStatus::Pending | ApprovalStatus::Approved if now >= self.expires_at => {
                ApprovalStatus::Expired
            }
            s => s,
        }
    }
}

/// Filterable fields of approval requests.
pub fn approval_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Request identifier.")
            .enumeration(
                "kind",
                "/kind",
                "Kind of change.",
                crate::enum_values!(ApprovalKind),
            )
            .sortable()
            .keyword("object_id", "/object_id", "Object changed.")
            .enumeration(
                "status",
                "/status",
                "Stored state (expiry is evaluated when read).",
                crate::enum_values!(ApprovalStatus),
            )
            .sortable()
            .keyword("requested_by", "/requested_by", "Requester.")
            .keyword("decided_by", "/decided_by", "Second person.")
            .date("requested_at", "/requested_at", "Request time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .text("reason", "/reason", "Reason.")
            .text("summary", "/summary", "Summary of the change.")
            .free_text("/reason")
            .free_text("/summary")
            .build()
    });
    &SET
}

/// A change validated against its object.
#[derive(Clone, Debug)]
pub struct Prepared {
    /// Object revision the change is bound to.
    pub object_revision: u64,
    /// Normalised change.
    pub change: Value,
    /// Summary.
    pub summary: String,
}

/// Applies one kind of approved change (implemented by the owning module).
pub trait ApprovalExecutor: Send + Sync + 'static {
    /// Validates a requested change against the current object.
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        object_id: &'a str,
        change: &'a Value,
    ) -> BoxFuture<'a, Result<Prepared, ApiError>>;

    /// Applies an approved change. Must fail with `approval_stale` when the object is no longer
    /// at `request.object_revision`, and must audit (with the approval id) before committing.
    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        request: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<Value, ApiError>>;
}

/// The approval service.
pub struct Approvals {
    repo: Arc<dyn Repository<ApprovalRequest>>,
    executors: HashMap<ApprovalKind, Arc<dyn ApprovalExecutor>>,
}

fn conflict(code: ErrorCode, id: ApprovalId) -> ApiError {
    ApiError::new(code).approval(id)
}

impl Approvals {
    /// The service over `repo` with the modules' executors.
    pub fn new(
        repo: Arc<dyn Repository<ApprovalRequest>>,
        executors: HashMap<ApprovalKind, Arc<dyn ApprovalExecutor>>,
    ) -> Self {
        Self { repo, executors }
    }

    /// The repository.
    pub fn repo(&self) -> &Arc<dyn Repository<ApprovalRequest>> {
        &self.repo
    }

    fn executor(&self, kind: ApprovalKind) -> Result<Arc<dyn ApprovalExecutor>, ApiError> {
        self.executors.get(&kind).cloned().ok_or_else(|| {
            ApiError::new(ErrorCode::NotImplemented)
                .detail("no module executes this kind of change")
        })
    }

    /// Checks that the caller may request, decide or execute a change of `kind`: a person (never
    /// an API key or a node) holding the kind's permission directly, through a named grant, or
    /// as a two-person permission. A decision the route already made on that permission is
    /// reused (no second check, no second audit record); otherwise the permission is decided now.
    pub async fn authorise(ctx: &Ctx, kind: ApprovalKind) -> Result<Decision, ApiError> {
        let p = kind.permission();
        if !ctx.principal().is_human() {
            return Err(ApiError::new(ErrorCode::HumanRequired)
                .detail("two-person changes are requested and approved by people, not API keys")
                .permission(p));
        }
        let decision = if ctx.req.decision.permission() == Some(p) {
            ctx.req.decision.clone()
        } else {
            ctx.require(p).await?
        };
        let decision = Self::accepts(decision, p)?;
        ctx.record_under(&decision);
        Ok(decision)
    }

    /// Whether `decision` lets a person take part in a change needing `permission`.
    pub fn accepts(decision: Decision, permission: Permission) -> Result<Decision, ApiError> {
        match &decision {
            Decision::TwoPerson(q) | Decision::Direct(q) | Decision::Granted(q, _)
                if *q == permission =>
            {
                Ok(decision)
            }
            _ => Err(ApiError::forbidden(permission)),
        }
    }

    /// Loads a request.
    pub async fn load(&self, id: ApprovalId) -> Result<Versioned<ApprovalRequest>, ApiError> {
        self.repo
            .get(&id.to_string())
            .await?
            .ok_or_else(|| ApiError::not_found("approval request"))
    }

    /// Files a request.
    pub async fn request(
        &self,
        ctx: &Ctx,
        kind: ApprovalKind,
        object_id: &str,
        change: &Value,
        reason: &str,
        ttl: Option<Duration>,
    ) -> Result<Versioned<ApprovalRequest>, ApiError> {
        Self::authorise(ctx, kind).await?;
        let reason = reason.trim();
        if reason.is_empty() || reason.chars().count() > 1000 {
            return Err(ApiError::invalid_field(
                "reason",
                "give a reason of 1 to 1000 characters",
            ));
        }
        let cfg = ctx.config();
        let ttl = ttl.unwrap_or(cfg.approval_ttl);
        if ttl.is_zero() || ttl > cfg.approval_max_ttl {
            return Err(ApiError::invalid_field(
                "ttl_seconds",
                format!("must be between 1 and {}", cfg.approval_max_ttl.as_secs()),
            ));
        }
        let prepared = self.executor(kind)?.prepare(ctx, object_id, change).await?;
        let now = ctx.now();
        let req = ApprovalRequest {
            id: ApprovalId::generate(ctx.env()),
            kind,
            object_id: object_id.to_owned(),
            object_revision: prepared.object_revision,
            change_digest: crate::audit::digest_of(&prepared.change)
                .unwrap_or(Sha256Digest([0; 32])),
            change: prepared.change,
            summary: prepared.summary,
            reason: reason.to_owned(),
            requested_by: ctx.principal().id.clone(),
            requested_at: now,
            expires_at: now.checked_add(ttl).ok_or_else(ApiError::internal)?,
            status: ApprovalStatus::Pending,
            decided_by: None,
            decided_at: None,
            decision_comment: None,
            executed_by: None,
            executed_at: None,
            failure: None,
        };
        ctx.audit_write(
            AuditEvent::object("approval", req.id)
                .after(&req)
                .approval(req.id)
                .detail(serde_json::json!({"kind": kind.as_str(), "object": object_id})),
        )
        .await?;
        Ok(self.repo.insert(&req.id.to_string(), req.clone()).await?)
    }

    /// Approves or rejects as the second person.
    pub async fn decide(
        &self,
        ctx: &Ctx,
        id: ApprovalId,
        approve: bool,
        comment: Option<String>,
    ) -> Result<Versioned<ApprovalRequest>, ApiError> {
        let current = self.load(id).await?;
        let req = &current.value;
        Self::authorise(ctx, req.kind).await?;
        let me = &ctx.principal().id;
        if *me == req.requested_by {
            return Err(conflict(ErrorCode::SelfApprovalForbidden, id)
                .detail("the requester cannot decide their own request"));
        }
        let now = ctx.now();
        match req.effective_status(now) {
            ApprovalStatus::Pending => {}
            ApprovalStatus::Expired => return Err(conflict(ErrorCode::ApprovalExpired, id)),
            _ => return Err(conflict(ErrorCode::ApprovalNotPending, id)),
        }
        let mut next = req.clone();
        next.status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Rejected
        };
        next.decided_by = Some(me.clone());
        next.decided_at = Some(now);
        next.decision_comment = comment.map(|c| crate::error::clip(c.trim(), 1000));
        ctx.audit_write(
            AuditEvent::object("approval", id)
                .before(req)
                .after(&next)
                .approval(id)
                .action(if approve {
                    "approval.approve"
                } else {
                    "approval.reject"
                }),
        )
        .await?;
        Ok(self
            .repo
            .update(&id.to_string(), current.revision, next)
            .await?)
    }

    /// Withdraws a pending or approved request (requester only).
    pub async fn cancel(
        &self,
        ctx: &Ctx,
        id: ApprovalId,
    ) -> Result<Versioned<ApprovalRequest>, ApiError> {
        let current = self.load(id).await?;
        let req = &current.value;
        if ctx.principal().id != req.requested_by {
            return Err(ApiError::new(ErrorCode::NotOwner).detail("only the requester can cancel"));
        }
        if !matches!(
            req.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved
        ) {
            return Err(conflict(ErrorCode::ApprovalNotPending, id));
        }
        let mut next = req.clone();
        next.status = ApprovalStatus::Cancelled;
        // Withdrawing one's own request asks for nothing more; the record still names the
        // permission the request was about, if the requester holds it.
        let held = ctx
            .state
            .authz()
            .decide_permission(ctx.principal(), req.kind.permission(), ctx.now())
            .await
            .unwrap_or(Decision::Authenticated);
        ctx.record_under(&held);
        ctx.audit_write(
            AuditEvent::object("approval", id)
                .before(req)
                .after(&next)
                .approval(id),
        )
        .await?;
        Ok(self
            .repo
            .update(&id.to_string(), current.revision, next)
            .await?)
    }

    /// Executes an approved request, once.
    pub async fn execute(
        &self,
        ctx: &Ctx,
        id: ApprovalId,
    ) -> Result<Versioned<ApprovalRequest>, ApiError> {
        let current = self.load(id).await?;
        let req = current.value.clone();
        Self::authorise(ctx, req.kind).await?;
        let me = &ctx.principal().id;
        if *me != req.requested_by && Some(me) != req.decided_by.as_ref() {
            return Err(ApiError::new(ErrorCode::NotOwner)
                .detail("only the requester or the approver can execute"));
        }
        let now = ctx.now();
        match req.effective_status(now) {
            ApprovalStatus::Approved => {}
            ApprovalStatus::Expired => return Err(conflict(ErrorCode::ApprovalExpired, id)),
            ApprovalStatus::Executing | ApprovalStatus::Executed | ApprovalStatus::Failed => {
                return Err(conflict(ErrorCode::ApprovalAlreadyExecuted, id));
            }
            _ => return Err(conflict(ErrorCode::ApprovalNotApproved, id)),
        }
        let mut claimed = req.clone();
        claimed.status = ApprovalStatus::Executing;
        claimed.executed_by = Some(me.clone());
        claimed.executed_at = Some(now);
        ctx.audit_write(
            AuditEvent::object("approval", id)
                .before(&req)
                .after(&claimed)
                .approval(id)
                .action("approval.claim"),
        )
        .await?;
        let claim = match self
            .repo
            .update(&id.to_string(), current.revision, claimed)
            .await
        {
            Ok(v) => v,
            Err(StoreError::Conflict { .. }) => {
                return Err(conflict(ErrorCode::ApprovalAlreadyExecuted, id));
            }
            Err(e) => return Err(e.into()),
        };
        let result = self.executor(req.kind)?.execute(ctx, &claim.value).await;
        let mut done = claim.value.clone();
        match &result {
            Ok(_) => done.status = ApprovalStatus::Executed,
            Err(e) => {
                done.status = ApprovalStatus::Failed;
                done.failure = Some(e.code);
            }
        }
        let stored = self
            .repo
            .update(&id.to_string(), claim.revision, done)
            .await;
        match (result, stored) {
            (Ok(_), Ok(v)) => Ok(v),
            (Err(e), _) => Err(e.approval(id)),
            (Ok(_), Err(e)) => {
                tracing::error!(error = %e, approval = %id, "executed approval could not be marked");
                Err(e.into())
            }
        }
    }
}
