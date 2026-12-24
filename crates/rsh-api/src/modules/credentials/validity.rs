//! Validity check of an attempted pair against the organisation's own identity provider
//! (docs/05 §2.6, decision D7: off until Legal and the DPO approve).
//!
//! Four locks, all of which must open:
//! 1. **Configuration.** [`ValiditySettings`] is off by default; when on, it must name the
//!    recorded approval (approver, date, reference) of decision D7.
//! 2. **Named grant.** Requesting, deciding and reading checks needs `credentials.cleartext`,
//!    held only through a personal named grant; every access is audited.
//! 3. **Two people.** One person requests a check with a reason; a different person approves
//!    it before it expires; it runs once (the request is claimed with a compare-and-swap). The
//!    request is a platform approval (`credentials.validity_check`, listed in
//!    `/api/v1/approvals`) whose identifier the check shares; the routes here decide and
//!    execute it through the approvals, and [`ValidityCheckExecutor`] runs the check, so the
//!    generic approval routes work too.
//! 4. **The checker.** [`ValidityChecker`] is the only component that could test a pair. Its
//!    default, [`RefusingValidityChecker`], refuses every check. This crate implements no real
//!    check: the production adapter is `rsh_credintel::ValidityGate` (per-account and global
//!    caps, its own audit), wired only in a deployment that holds the approval. The API never
//!    opens the secret: the checker receives the attempt identifier and opens it itself.

use std::sync::LazyLock;
use std::time::Duration;

use axum::response::Response;
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::event::SecretField;
use rsh_core::{SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::CredentialStore;
use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::authz::approvals::{
    ApprovalExecutor, ApprovalKind, ApprovalRequest, ApprovalStatus, Prepared,
};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::ApprovalId;
use crate::ids::CredentialAttemptId;
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::profiles::lab::settlement_entry;
use crate::modules::shared::repo_source;
use crate::store::{Repository, StoreError, Versioned};

pub use crate::ids::ValidityCheckId;

const KIND: &str = "validity_check";

/// The recorded approval of decision D7.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidityApproval {
    /// Who approved (Legal, DPO, identity team lead).
    pub approver: String,
    /// When.
    pub approved_at: Timestamp,
    /// Reference of the decision (ticket, minutes).
    pub reference: String,
}

/// Configuration of validity checking (inject with `ApiBuilder::with_port::<ValiditySettings>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValiditySettings {
    /// Master switch. Default off.
    pub enabled: bool,
    /// Required when enabled.
    pub approval: Option<ValidityApproval>,
    /// Default lifetime of a request (approval must happen before).
    pub request_ttl: Duration,
    /// Longest lifetime of a request.
    pub max_ttl: Duration,
}

impl Default for ValiditySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            approval: None,
            request_ttl: Duration::from_secs(4 * 3600),
            max_ttl: Duration::from_secs(24 * 3600),
        }
    }
}

impl ValiditySettings {
    /// Refuses unless checking is on with a recorded approval.
    pub fn require_enabled(&self) -> Result<&ValidityApproval, ApiError> {
        if !self.enabled {
            return Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail("validity checking is off (decision D7); nothing was requested"));
        }
        self.approval
            .as_ref()
            .filter(|a| !a.approver.trim().is_empty() && !a.reference.trim().is_empty())
            .ok_or_else(|| {
                ApiError::new(ErrorCode::PolicyViolation).detail(
                    "validity checking is on without a recorded approval; nothing was requested",
                )
            })
    }
}

api_enum! {
    /// State of a validity-check request.
    pub enum ValidityStatus {
        /// Waiting for a second person.
        Pending => "pending",
        /// Rejected by a second person.
        Rejected => "rejected",
        /// Withdrawn by the requester (through `/api/v1/approvals`).
        Cancelled => "cancelled",
        /// Not decided in time.
        Expired => "expired",
        /// Approved and being checked.
        Executing => "executing",
        /// Checked (once).
        Executed => "executed",
        /// The checker refused; nothing was checked.
        Refused => "refused",
        /// The checker failed.
        Failed => "failed",
    }
}

api_enum! {
    /// Result of a check (`rsh_credintel::Validity`).
    pub enum ValidityOutcome {
        /// The pair is a currently valid credential.
        Valid => "valid",
        /// It is not.
        NotValid => "not_valid",
    }
}

api_enum! {
    /// Why a checker refused (`rsh_credintel::ValidityError`, without secrets).
    pub enum ValidityRefusal {
        /// No checker is configured in this deployment.
        NoChecker => "no_checker",
        /// The checker's own switch is off.
        Disabled => "disabled",
        /// The checker holds no recorded approval.
        NotApproved => "not_approved",
        /// The attempt is not a clear-text password with a user name.
        NotCheckable => "not_checkable",
        /// The per-account budget is used up.
        AccountLimit => "account_limit",
        /// The global rate limit is reached.
        GlobalLimit => "global_limit",
        /// The checker failed (unreachable, timeout).
        CheckerFailed => "checker_failed",
    }
}

/// A validity-check request (never with the secret).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ValidityCheck {
    /// Identifier.
    pub id: ValidityCheckId,
    /// Attempt checked.
    pub attempt_id: CredentialAttemptId,
    /// Session of the attempt.
    pub session_id: SessionId,
    /// User name attempted.
    pub username: String,
    /// Domain attempted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Engine protocol of the attempt.
    pub service: String,
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
    /// Why.
    pub reason: String,
    /// Expiry of the request.
    pub expires_at: Timestamp,
    /// Stored state (see `effective_status`).
    pub status: ValidityStatus,
    /// Second person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Decision time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
    /// Decision comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_comment: Option<String>,
    /// Check time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<Timestamp>,
    /// Result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ValidityOutcome>,
    /// Why the checker refused or failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<ValidityRefusal>,
    /// The platform approval (`credentials.validity_check`) the request is decided through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<ApprovalId>,
}

impl ValidityCheck {
    /// The state at `now` (pending past expiry reads `expired`).
    pub fn effective_status(&self, now: Timestamp) -> ValidityStatus {
        match self.status {
            ValidityStatus::Pending if now >= self.expires_at => ValidityStatus::Expired,
            s => s,
        }
    }
}

/// A request as served.
#[derive(Serialize, JsonSchema)]
pub struct ValidityCheckView {
    /// The request.
    #[serde(flatten)]
    pub check: ValidityCheck,
    /// State now.
    pub effective_status: ValidityStatus,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl ValidityCheckView {
    fn of(v: &Versioned<ValidityCheck>, now: Timestamp) -> Self {
        Self {
            effective_status: v.value.effective_status(now),
            etag: etag(KIND, &v.value.id.to_string(), v.revision),
            revision: v.revision,
            check: v.value.clone(),
        }
    }
}

/// A request for a check.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewValidityCheck {
    /// Why (10–1000 characters): the incident, the identity team's request.
    pub reason: String,
    /// Lifetime of the request in seconds (default and maximum from configuration).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

/// A decision on a request.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidityDecision {
    /// Comment (at most 1000 characters).
    #[serde(default)]
    pub comment: Option<String>,
}

/// What a checker is asked to check. No secret: the checker opens it from the attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidityOrder {
    /// Request.
    pub check_id: ValidityCheckId,
    /// Attempt whose pair is checked.
    pub attempt_id: CredentialAttemptId,
    /// User name attempted.
    pub username: String,
    /// Domain attempted.
    pub domain: Option<String>,
    /// First person.
    pub requested_by: String,
    /// Second person.
    pub approved_by: String,
    /// Why.
    pub reason: String,
}

/// Tests an attempted pair against the organisation's identity provider.
pub trait ValidityChecker: Send + Sync + 'static {
    /// Checks the pair of `order.attempt_id`, once.
    fn check<'a>(
        &'a self,
        order: &'a ValidityOrder,
    ) -> BoxFuture<'a, Result<ValidityOutcome, ValidityRefusal>>;
}

/// The default checker: refuses every check. Nothing is ever tested.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefusingValidityChecker;

impl ValidityChecker for RefusingValidityChecker {
    fn check<'a>(
        &'a self,
        _order: &'a ValidityOrder,
    ) -> BoxFuture<'a, Result<ValidityOutcome, ValidityRefusal>> {
        Box::pin(async { Err(ValidityRefusal::NoChecker) })
    }
}

/// Filterable fields of validity checks.
pub fn validity_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("attempt", "/attempt_id", "Attempt.")
            .keyword("username", "/username", "User name.")
            .enumeration(
                "status",
                "/status",
                "Stored state.",
                crate::enum_values!(ValidityStatus),
            )
            .sortable()
            .keyword("requested_by", "/requested_by", "Requester.")
            .keyword("decided_by", "/decided_by", "Second person.")
            .date("requested_at", "/requested_at", "Request time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .enumeration(
                "outcome",
                "/outcome",
                "Result.",
                crate::enum_values!(ValidityOutcome),
            )
            .free_text("/reason")
            .build()
    });
    &SET
}

fn repo(ctx: &Ctx) -> Result<std::sync::Arc<dyn Repository<ValidityCheck>>, ApiError> {
    ctx.port::<dyn Repository<ValidityCheck>>()
}

fn settings(ctx: &Ctx) -> Result<std::sync::Arc<ValiditySettings>, ApiError> {
    ctx.port::<ValiditySettings>()
}

fn human(ctx: &Ctx) -> Result<(), ApiError> {
    if ctx.principal().is_human() {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::HumanRequired)
            .detail("validity checks are requested and approved by people"))
    }
}

async fn load(ctx: &Ctx, id: ValidityCheckId) -> Result<Versioned<ValidityCheck>, ApiError> {
    repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("validity check"))
}

/// Most requests looked through for one whose approval was decided elsewhere.
const SETTLE_SCAN: usize = 10_000;

/// `v` with what its platform approval has since decided: a request rejected or withdrawn
/// through `/api/v1/approvals` (which knows nothing of this record) is closed the first time
/// anything reads it.
async fn settle(
    ctx: &Ctx,
    v: Versioned<ValidityCheck>,
) -> Result<Versioned<ValidityCheck>, ApiError> {
    if v.value.status != ValidityStatus::Pending {
        return Ok(v);
    }
    let Some(aid) = v.value.approval_id else {
        return Ok(v);
    };
    let Some(approval) = ctx.state.approvals().repo().get(&aid.to_string()).await? else {
        return Ok(v);
    };
    let status = match approval.value.status {
        ApprovalStatus::Rejected => ValidityStatus::Rejected,
        ApprovalStatus::Cancelled => ValidityStatus::Cancelled,
        _ => return Ok(v),
    };
    let mut next = v.value.clone();
    next.status = status;
    next.decided_by = approval.value.decided_by.clone();
    next.decided_at = approval.value.decided_at;
    next.decision_comment = approval.value.decision_comment.clone();
    let id = next.id.to_string();
    let mut entry = settlement_entry(
        &ctx.state,
        ctx.now(),
        "credentials.validity_check.settle",
        KIND,
        id.clone(),
        aid,
    );
    entry.detail = Some(json!({
        "status": next.status.as_str(),
        "decided_by": next.decided_by,
    }));
    if let Err(e) = ctx.state.audit_log().append(entry).await {
        tracing::error!(error = %e, "audit write failed: validity check left pending");
        return Err(ApiError::new(ErrorCode::AuditUnavailable));
    }
    match repo(ctx)?.update(&id, v.revision, next).await {
        Ok(v) => Ok(v),
        // Changed meanwhile (settled by another read, or decided on the module's route).
        Err(StoreError::Conflict { .. }) => load(ctx, v.value.id).await,
        Err(e) => Err(e.into()),
    }
}

/// [`settle`]s every pending request, so that a list and its `status` filter are right.
async fn settle_pending(ctx: &Ctx) -> Result<(), ApiError> {
    for (_, v) in repo(ctx)?.scan_readable(SETTLE_SCAN).await? {
        settle(ctx, v).await?;
    }
    Ok(())
}

fn respond(ctx: &Ctx, status: StatusCode, v: &Versioned<ValidityCheck>) -> Response {
    let view = ValidityCheckView::of(v, ctx.now());
    tagged(status, &view.etag.clone(), &view)
}

/// `POST /api/v1/credentials/attempts/{id}/validity-check`: files a request.
pub(super) async fn request(
    ctx: Ctx,
    ApiPath(attempt): ApiPath<CredentialAttemptId>,
    ApiJson(body): ApiJson<NewValidityCheck>,
) -> Result<Response, ApiError> {
    human(&ctx)?;
    let cfg = settings(&ctx)?;
    cfg.require_enabled()?;
    let reason = body.reason.trim();
    if reason.chars().count() < 10
        || body.reason.chars().count() > 1000
        || reason.chars().any(char::is_control)
    {
        return Err(ApiError::invalid_field(
            "reason",
            "10 to 1000 characters, no control characters",
        ));
    }
    let ttl = body
        .ttl_seconds
        .map(Duration::from_secs)
        .unwrap_or(cfg.request_ttl);
    if ttl.is_zero() || ttl > cfg.max_ttl {
        return Err(ApiError::invalid_field(
            "ttl_seconds",
            format!("must be between 1 and {}", cfg.max_ttl.as_secs()),
        ));
    }
    // Before anyone is asked to approve a check nothing could run.
    ctx.port::<dyn ValidityChecker>()?;
    let stored = ctx
        .port::<dyn CredentialStore>()?
        .get(attempt)
        .await?
        .ok_or_else(|| ApiError::not_found("credential attempt"))?;
    // Only the form of the secret is looked at; it is not opened.
    if stored.attempt.secret_kind != "plaintext" || !matches!(stored.secret, SecretField::Sealed(_))
    {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("only an attempt with a stored clear-text password can be checked"));
    }
    let change = json!({
        "attempt_id": attempt.to_string(),
        "username": stored.attempt.username,
        "domain": stored.attempt.domain,
        "service": stored.attempt.service,
    });
    // The two-person request is a platform approval; the check shares its identifier.
    let approval = ctx
        .state
        .approvals()
        .request(
            &ctx,
            ApprovalKind::CredentialValidityCheck,
            &attempt.to_string(),
            &change,
            reason,
            Some(ttl),
        )
        .await?;
    let now = ctx.now();
    let check = ValidityCheck {
        id: ValidityCheckId::from_uuid(approval.value.id.uuid())
            .map_err(|_| ApiError::internal())?,
        attempt_id: attempt,
        session_id: stored.attempt.session_id,
        username: stored.attempt.username.clone(),
        domain: stored.attempt.domain.clone(),
        service: stored.attempt.service.clone(),
        requested_by: ctx.principal().id.clone(),
        requested_at: now,
        reason: reason.to_owned(),
        expires_at: approval.value.expires_at,
        status: ValidityStatus::Pending,
        decided_by: None,
        decided_at: None,
        decision_comment: None,
        executed_at: None,
        outcome: None,
        refusal: None,
        approval_id: Some(approval.value.id),
    };
    ctx.audit_write(
        AuditEvent::object(KIND, check.id)
            .after(&check)
            .approval(approval.value.id)
            .action("credentials.validity_check.request")
            .detail(json!({
                "attempt": attempt.to_string(),
                "username": check.username,
                "reason": check.reason,
                "grant": ctx.req.decision.grant().map(|g| g.id.to_string()),
            })),
    )
    .await?;
    let v = repo(&ctx)?.insert(&check.id.to_string(), check).await?;
    Ok(respond(&ctx, StatusCode::ACCEPTED, &v))
}

/// `GET /api/v1/credentials/validity-checks` (audited: named-grant data).
pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    ctx.audit(AuditEvent::new().detail(json!({"query": req.query.fingerprint})))
        .await?;
    settle_pending(&ctx).await?;
    let env = ctx.state.env().clone();
    let source = repo_source(repo(&ctx)?, move |_, v| {
        ValidityCheckView::of(&v, Timestamp::now(env.as_ref()))
    });
    ctx.list(req, source).await
}

/// `GET /api/v1/credentials/validity-checks/{id}` (audited).
pub(super) async fn get(
    ctx: Ctx,
    ApiPath(id): ApiPath<ValidityCheckId>,
) -> Result<Response, ApiError> {
    let v = settle(&ctx, load(&ctx, id).await?).await?;
    ctx.audit(AuditEvent::object(KIND, id)).await?;
    Ok(respond(&ctx, StatusCode::OK, &v))
}

fn clip_comment(c: Option<String>) -> Result<Option<String>, ApiError> {
    match c {
        None => Ok(None),
        Some(c)
            if c.chars().count() > 1000 || c.chars().any(|ch| ch.is_control() && ch != '\n') =>
        {
            Err(ApiError::invalid_field(
                "comment",
                "at most 1000 characters",
            ))
        }
        Some(c) if c.trim().is_empty() => Ok(None),
        Some(c) => Ok(Some(c.trim().to_owned())),
    }
}

/// Checks the common conditions of a decision and returns the current request.
async fn decidable(
    ctx: &Ctx,
    if_match: &IfMatch,
    id: ValidityCheckId,
) -> Result<Versioned<ValidityCheck>, ApiError> {
    human(ctx)?;
    let cur = load(ctx, id).await?;
    if_match.check(&etag(KIND, &id.to_string(), cur.revision))?;
    if ctx.principal().id == cur.value.requested_by {
        return Err(ApiError::new(ErrorCode::SelfApprovalForbidden)
            .detail("the requester cannot decide their own request"));
    }
    let cur = settle(ctx, cur).await?;
    match cur.value.effective_status(ctx.now()) {
        ValidityStatus::Pending => Ok(cur),
        ValidityStatus::Expired => Err(ApiError::new(ErrorCode::ApprovalExpired)),
        _ => Err(ApiError::new(ErrorCode::ApprovalNotPending)),
    }
}

/// `POST /api/v1/credentials/validity-checks/{id}/reject`.
pub(super) async fn reject(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ValidityCheckId>,
    ApiJson(d): ApiJson<ValidityDecision>,
) -> Result<Response, ApiError> {
    let cur = decidable(&ctx, &if_match, id).await?;
    let comment = clip_comment(d.comment)?;
    if let Some(aid) = cur.value.approval_id {
        ctx.state
            .approvals()
            .decide(&ctx, aid, false, comment.clone())
            .await?;
    }
    let mut next = cur.value.clone();
    next.status = ValidityStatus::Rejected;
    next.decided_by = Some(ctx.principal().id.clone());
    next.decided_at = Some(ctx.now());
    next.decision_comment = comment;
    ctx.audit_write(
        AuditEvent::object(KIND, id)
            .before(&cur.value)
            .after(&next)
            .action("credentials.validity_check.reject"),
    )
    .await?;
    let v = match repo(&ctx)?
        .update(&id.to_string(), cur.revision, next)
        .await
    {
        Ok(v) => v,
        // A read settled the record from the approval in the meantime: the same decision.
        Err(StoreError::Conflict { .. }) => {
            let v = load(&ctx, id).await?;
            if v.value.status != ValidityStatus::Rejected {
                return Err(ApiError::new(ErrorCode::ApprovalNotPending));
            }
            v
        }
        Err(e) => return Err(e.into()),
    };
    Ok(respond(&ctx, StatusCode::OK, &v))
}

/// `POST /api/v1/credentials/validity-checks/{id}/approve`: approval by a second person, and
/// the single execution.
pub(super) async fn approve(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ValidityCheckId>,
    ApiJson(d): ApiJson<ValidityDecision>,
) -> Result<Response, ApiError> {
    let cur = decidable(&ctx, &if_match, id).await?;
    let comment = clip_comment(d.comment)?;
    settings(&ctx)?.require_enabled()?;
    // Before the approval is decided: without a checker the request stays as it is.
    ctx.port::<dyn ValidityChecker>()?;
    let Some(aid) = cur.value.approval_id else {
        // A request filed before checks were platform approvals: decided here.
        let me = ctx.principal().id.clone();
        let decided_at = ctx.now();
        return run_check(&ctx, cur, me, decided_at, comment, None).await;
    };
    let approvals = ctx.state.approvals().clone();
    approvals.decide(&ctx, aid, true, comment).await?;
    approvals.execute(&ctx, aid).await?;
    Ok(respond(&ctx, StatusCode::OK, &load(&ctx, id).await?))
}

/// Claims the pending check `cur`, runs it once and stores the result.
async fn run_check(
    ctx: &Ctx,
    cur: Versioned<ValidityCheck>,
    approver: String,
    decided_at: Timestamp,
    comment: Option<String>,
    approval: Option<ApprovalId>,
) -> Result<Response, ApiError> {
    let id = cur.value.id;
    // Before the check is claimed: a claimed check is not run again.
    let checker = ctx.port::<dyn ValidityChecker>()?;
    let mut claimed = cur.value.clone();
    claimed.status = ValidityStatus::Executing;
    claimed.decided_by = Some(approver.clone());
    claimed.decided_at = Some(decided_at);
    claimed.decision_comment = comment;
    let mut event = AuditEvent::object(KIND, id)
        .before(&cur.value)
        .after(&claimed)
        .action("credentials.validity_check.approve")
        .detail(json!({
            "attempt": cur.value.attempt_id.to_string(),
            "requested_by": cur.value.requested_by,
            "reason": cur.value.reason,
            "grant": ctx.req.decision.grant().map(|g| g.id.to_string()),
        }));
    if let Some(a) = approval {
        event = event.approval(a);
    }
    ctx.audit(event).await?;
    let repo = repo(ctx)?;
    // Claim: a request runs once, even if two approvals race.
    let claim = match repo.update(&id.to_string(), cur.revision, claimed).await {
        Ok(v) => v,
        Err(StoreError::Conflict { .. }) => {
            return Err(ApiError::new(ErrorCode::ApprovalNotPending));
        }
        Err(e) => return Err(e.into()),
    };
    let order = ValidityOrder {
        check_id: id,
        attempt_id: claim.value.attempt_id,
        username: claim.value.username.clone(),
        domain: claim.value.domain.clone(),
        requested_by: claim.value.requested_by.clone(),
        approved_by: approver,
        reason: claim.value.reason.clone(),
    };
    let result = checker.check(&order).await;
    let mut done = claim.value.clone();
    done.executed_at = Some(ctx.now());
    match result {
        Ok(o) => {
            done.status = ValidityStatus::Executed;
            done.outcome = Some(o);
        }
        Err(r) => {
            done.status = if r == ValidityRefusal::CheckerFailed {
                ValidityStatus::Failed
            } else {
                ValidityStatus::Refused
            };
            done.refusal = Some(r);
        }
    }
    let stored = repo.update(&id.to_string(), claim.revision, done).await?;
    match result {
        Ok(_) => Ok(respond(ctx, StatusCode::OK, &stored)),
        Err(ValidityRefusal::CheckerFailed) => Err(ApiError::unavailable()
            .detail("the validity checker failed; the request is closed as failed")),
        Err(r) => Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "the validity checker refused ({}); nothing was checked",
            r.as_str()
        ))),
    }
}

/// Runs approved `credentials.validity_check` approvals: the check sharing the approval's
/// identifier, once.
pub struct ValidityCheckExecutor;

impl ApprovalExecutor for ValidityCheckExecutor {
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        object_id: &'a str,
        change: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            settings(ctx)?.require_enabled()?;
            let attempt: CredentialAttemptId = object_id
                .parse()
                .map_err(|_| ApiError::invalid_field("object_id", "a credential attempt"))?;
            let stored = ctx
                .port::<dyn CredentialStore>()?
                .get(attempt)
                .await?
                .ok_or_else(|| ApiError::not_found("credential attempt"))?;
            if stored.attempt.secret_kind != "plaintext"
                || !matches!(stored.secret, SecretField::Sealed(_))
            {
                return Err(ApiError::new(ErrorCode::PolicyViolation)
                    .detail("only an attempt with a stored clear-text password can be checked"));
            }
            if change.get("attempt_id").and_then(serde_json::Value::as_str) != Some(object_id) {
                return Err(ApiError::invalid_field("change", "names another attempt"));
            }
            Ok(Prepared {
                object_revision: 0,
                change: json!({
                    "attempt_id": object_id,
                    "username": stored.attempt.username,
                    "domain": stored.attempt.domain,
                    "service": stored.attempt.service,
                }),
                summary: format!(
                    "check the attempted password of {} against the identity provider",
                    crate::error::clip(&stored.attempt.username, 128)
                ),
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        request: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move {
            settings(ctx)?.require_enabled()?;
            let id =
                ValidityCheckId::from_uuid(request.id.uuid()).map_err(|_| ApiError::internal())?;
            let cur = load(ctx, id).await?;
            if cur.value.status != ValidityStatus::Pending
                || cur.value.approval_id != Some(request.id)
            {
                return Err(ApiError::new(ErrorCode::ApprovalStale)
                    .detail("the validity check is no longer pending"));
            }
            let approver = request
                .decided_by
                .clone()
                .unwrap_or_else(|| ctx.principal().id.clone());
            let decided_at = request.decided_at.unwrap_or_else(|| ctx.now());
            run_check(
                ctx,
                cur,
                approver,
                decided_at,
                request.decision_comment.clone(),
                Some(request.id),
            )
            .await?;
            let done = load(ctx, id).await?;
            Ok(serde_json::to_value(&done.value).unwrap_or_default())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_by_default_and_needs_a_recorded_approval() {
        let s = ValiditySettings::default();
        assert!(!s.enabled);
        assert!(s.require_enabled().is_err());
        let on_without = ValiditySettings {
            enabled: true,
            ..ValiditySettings::default()
        };
        assert!(on_without.require_enabled().is_err());
        let env = rsh_base::TestEnv::default();
        let blank = ValiditySettings {
            enabled: true,
            approval: Some(ValidityApproval {
                approver: " ".into(),
                approved_at: Timestamp::now(&env),
                reference: "DPO-1".into(),
            }),
            ..ValiditySettings::default()
        };
        assert!(blank.require_enabled().is_err());
        let ok = ValiditySettings {
            approval: Some(ValidityApproval {
                approver: "dpo".into(),
                approved_at: Timestamp::now(&env),
                reference: "DPO-1".into(),
            }),
            ..blank
        };
        assert!(ok.require_enabled().is_ok());
    }

    #[tokio::test]
    async fn the_default_checker_refuses() {
        let env = rsh_base::TestEnv::default();
        let order = ValidityOrder {
            check_id: ValidityCheckId::generate(&env),
            attempt_id: CredentialAttemptId::generate(&env),
            username: "alice".into(),
            domain: None,
            requested_by: "user:a".into(),
            approved_by: "user:b".into(),
            reason: "test".into(),
        };
        assert_eq!(
            RefusingValidityChecker.check(&order).await,
            Err(ValidityRefusal::NoChecker)
        );
    }
}
