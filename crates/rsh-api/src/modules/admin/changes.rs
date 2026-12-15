//! Two-person administrative changes: single sign-on settings, retention below the documented
//! floor, and turning off audit forwarding.
//!
//! The flow follows the platform's approvals (docs/05 §4 ◐): a person requests the change with
//! a reason; another person approves it (never the requester, never an API key); then a person
//! executes it, once, while the approval is valid and the object is still at the revision the
//! request was made against (`approval_stale` otherwise). Every step is audited, and the
//! executed change carries the approval identifier in its audit record.
//!
//! The approval kinds of `crate::authz::approvals` are a closed set that does not name these
//! changes, so the flow is kept here with the same statuses and error codes.

use std::sync::{Arc, LazyLock};

use axum::response::Response;
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::integrations::{ForwardingOperation, apply_forwarding, forwarding_state};
use super::settings::{
    CURRENT, RETENTION_KIND, RetentionSettings, SSO_KIND, SsoSettings, current_retention,
    current_sso, validate_retention, validate_sso, write_retention, write_sso,
};
use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::authz::approvals::ApprovalStatus;
use crate::error::{ApiError, ErrorCode};
use crate::etag::etag;
use crate::ids::{ApprovalId, IntegrationId};
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::store::{Repository, StoreError, Versioned};

/// Kind name (audit objects, entity tags).
pub const KIND: &str = "admin_change";

/// A change that takes two people.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminChange {
    /// Replace the single sign-on settings.
    SsoSettings {
        /// The new settings.
        settings: SsoSettings,
    },
    /// Replace the retention settings (needed when a period goes below its floor).
    Retention {
        /// The new settings.
        settings: RetentionSettings,
    },
    /// Stop an integration forwarding the audit log.
    AuditForwarding {
        /// The integration.
        integration: IntegrationId,
        /// What to do.
        operation: ForwardingOperation,
    },
}

impl AdminChange {
    /// The kind name.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SsoSettings { .. } => "sso_settings",
            Self::Retention { .. } => "retention",
            Self::AuditForwarding { .. } => "audit_forwarding",
        }
    }

    /// The object changed (audit kind and identifier).
    fn object(&self) -> (&'static str, String) {
        match self {
            Self::SsoSettings { .. } => (SSO_KIND, CURRENT.to_owned()),
            Self::Retention { .. } => (RETENTION_KIND, CURRENT.to_owned()),
            Self::AuditForwarding { integration, .. } => {
                (super::integrations::KIND, integration.to_string())
            }
        }
    }
}

/// A change request.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAdminChange {
    /// The change.
    pub change: AdminChange,
    /// Why (3–1000 characters).
    pub reason: String,
    /// Expiry of the request (default and maximum from configuration).
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
}

/// A change request as stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AdminChangeRecord {
    /// Identifier.
    pub id: ApprovalId,
    /// The change.
    pub change: AdminChange,
    /// Why.
    pub reason: String,
    /// Status.
    pub status: ApprovalStatus,
    /// Revision of the object when requested (0: not created yet).
    pub base_revision: u64,
    /// Requester.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Who approved or rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
    /// Comment of the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Who executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<Timestamp>,
    /// Why execution failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// A change request as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AdminChangeView {
    /// Identifier.
    pub id: ApprovalId,
    /// The change.
    pub change: AdminChange,
    /// Why.
    pub reason: String,
    /// Status now (`expired` once past expiry without execution).
    pub status: ApprovalStatus,
    /// Revision of the object when requested.
    pub base_revision: u64,
    /// Requester.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Who approved or rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
    /// Comment of the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Who executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<Timestamp>,
    /// Why execution failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

fn effective(r: &AdminChangeRecord, now: Timestamp) -> ApprovalStatus {
    match r.status {
        ApprovalStatus::Pending | ApprovalStatus::Approved if now >= r.expires_at => {
            ApprovalStatus::Expired
        }
        s => s,
    }
}

impl AdminChangeView {
    fn of(v: &Versioned<AdminChangeRecord>, now: Timestamp) -> Self {
        let r = v.value.clone();
        Self {
            status: effective(&r, now),
            etag: etag(KIND, &r.id.to_string(), v.revision),
            revision: v.revision,
            id: r.id,
            change: r.change,
            reason: r.reason,
            base_revision: r.base_revision,
            requested_by: r.requested_by,
            requested_at: r.requested_at,
            expires_at: r.expires_at,
            decided_by: r.decided_by,
            decided_at: r.decided_at,
            comment: r.comment,
            executed_by: r.executed_by,
            executed_at: r.executed_at,
            failure: r.failure,
        }
    }
}

/// Filterable fields.
pub fn change_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .enumeration(
                "status",
                "/status",
                "Stored status.",
                crate::enum_values!(ApprovalStatus),
            )
            .keyword("kind", "/change/kind", "Kind of change.")
            .keyword("requested_by", "/requested_by", "Requester.")
            .date("requested_at", "/requested_at", "Request time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .free_text("/reason")
            .build()
    });
    &SET
}

fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<AdminChangeRecord>>, ApiError> {
    ctx.port::<dyn Repository<AdminChangeRecord>>()
}

fn require_human(ctx: &Ctx, what: &str) -> Result<(), ApiError> {
    if ctx.principal().is_human() {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::HumanRequired).detail(format!("only a person can {what}")))
    }
}

fn text_ok(field: &str, s: &str, min: usize, max: usize) -> Result<(), ApiError> {
    let n = s.trim().chars().count();
    if n < min || s.chars().count() > max || s.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            field,
            format!("{min} to {max} characters, no control characters"),
        ));
    }
    Ok(())
}

/// Validates the change and returns the object's revision now.
async fn check_change(ctx: &Ctx, change: &AdminChange) -> Result<u64, ApiError> {
    match change {
        AdminChange::SsoSettings { settings } => {
            validate_sso(settings)?;
            Ok(current_sso(ctx).await?.map_or(0, |v| v.revision))
        }
        AdminChange::Retention { settings } => {
            validate_retention(settings)?;
            Ok(current_retention(ctx).await?.map_or(0, |v| v.revision))
        }
        AdminChange::AuditForwarding { integration, .. } => {
            let (rev, forwarding) = match forwarding_state(ctx, *integration).await {
                Ok(s) => s,
                Err(e) if e.code == ErrorCode::NotFound => {
                    return Err(ApiError::invalid_field(
                        "change.integration",
                        "no such integration",
                    ));
                }
                Err(e) => return Err(e),
            };
            if !forwarding {
                return Err(ApiError::invalid_field(
                    "change.integration",
                    "this integration does not forward the audit log: change it directly",
                ));
            }
            Ok(rev)
        }
    }
}

pub(super) async fn request(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewAdminChange>,
) -> Result<Response, ApiError> {
    require_human(&ctx, "request an administrative change")?;
    text_ok("reason", &body.reason, 3, 1000)?;
    let base_revision = check_change(&ctx, &body.change).await?;
    let now = ctx.now();
    let max = now
        .checked_add(ctx.config().approval_max_ttl)
        .ok_or_else(ApiError::internal)?;
    let expires_at = match body.expires_at {
        None => now
            .checked_add(ctx.config().approval_ttl)
            .ok_or_else(ApiError::internal)?,
        Some(e) if e > now && e <= max => e,
        Some(_) => {
            return Err(ApiError::invalid_field(
                "expires_at",
                "in the future, within the longest approval lifetime",
            ));
        }
    };
    let id = ApprovalId::generate(ctx.env());
    let rec = AdminChangeRecord {
        id,
        change: body.change,
        reason: body.reason,
        status: ApprovalStatus::Pending,
        base_revision,
        requested_by: ctx.principal().id.clone(),
        requested_at: now,
        expires_at,
        decided_by: None,
        decided_at: None,
        comment: None,
        executed_by: None,
        executed_at: None,
        failure: None,
    };
    let (okind, oid) = rec.change.object();
    ctx.audit(
        AuditEvent::object(KIND, id)
            .approval(id)
            .after(&rec)
            .detail(json!({ "kind": rec.change.kind(), "object": { "kind": okind, "id": oid }, "base_revision": base_revision })),
    )
    .await?;
    let v = repo(&ctx)?.insert(&id.to_string(), rec).await?;
    let out = AdminChangeView::of(&v, now);
    Ok(tagged(StatusCode::CREATED, &out.etag.clone(), &out))
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = repo(&ctx)?;
    let now = ctx.now();
    let source: Arc<dyn ListSource<AdminChangeView>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<AdminChangeView>, ApiError>> {
            let repo = repo.clone();
            Box::pin(async move {
                let page = repo.list(&q).await?;
                Ok(page.map(|(_, v)| AdminChangeView::of(&v, now)))
            })
        },
    );
    ctx.list(req, source).await
}

async fn load(ctx: &Ctx, id: ApprovalId) -> Result<Versioned<AdminChangeRecord>, ApiError> {
    repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("admin change"))
}

pub(super) async fn get(ctx: Ctx, ApiPath(id): ApiPath<ApprovalId>) -> Result<Response, ApiError> {
    let out = AdminChangeView::of(&load(&ctx, id).await?, ctx.now());
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

/// Compare-and-set of a request; a concurrent change answers `conflict`.
async fn save(
    ctx: &Ctx,
    cur: &Versioned<AdminChangeRecord>,
    next: AdminChangeRecord,
) -> Result<Versioned<AdminChangeRecord>, ApiError> {
    match repo(ctx)?
        .update(&cur.value.id.to_string(), cur.revision, next)
        .await
    {
        Ok(v) => Ok(v),
        Err(StoreError::Conflict { .. }) => Err(ApiError::new(ErrorCode::Conflict)
            .detail("the request changed meanwhile; read it again")),
        Err(e) => Err(e.into()),
    }
}

/// Marks an expired request as such and answers `approval_expired`.
async fn expire(ctx: &Ctx, cur: &Versioned<AdminChangeRecord>) -> ApiError {
    let mut next = cur.value.clone();
    next.status = ApprovalStatus::Expired;
    if let Err(e) = save(ctx, cur, next).await {
        tracing::debug!(error = %e, "expired request not updated");
    }
    ApiError::new(ErrorCode::ApprovalExpired).approval(cur.value.id)
}

fn not_pending(r: &AdminChangeRecord) -> ApiError {
    ApiError::new(ErrorCode::ApprovalNotPending)
        .approval(r.id)
        .detail(format!("the request is {}", r.status.as_str()))
}

/// A decision's comment.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeDecision {
    /// Comment (at most 1000 characters).
    #[serde(default)]
    pub comment: Option<String>,
}

async fn decide(
    ctx: Ctx,
    id: ApprovalId,
    body: ChangeDecision,
    approve: bool,
) -> Result<Response, ApiError> {
    require_human(
        &ctx,
        if approve {
            "approve a change"
        } else {
            "reject a change"
        },
    )?;
    if let Some(c) = &body.comment {
        text_ok("comment", c, 0, 1000)?;
    }
    let cur = load(&ctx, id).await?;
    let me = ctx.principal().id.clone();
    if cur.value.requested_by == me {
        return Err(ApiError::new(ErrorCode::SelfApprovalForbidden)
            .approval(id)
            .detail(
                "a second person decides; withdraw your own request with `cancelAdminChange`",
            ));
    }
    if cur.value.status != ApprovalStatus::Pending {
        return Err(not_pending(&cur.value));
    }
    if ctx.now() >= cur.value.expires_at {
        return Err(expire(&ctx, &cur).await);
    }
    let mut next = cur.value.clone();
    next.status = if approve {
        ApprovalStatus::Approved
    } else {
        ApprovalStatus::Rejected
    };
    next.decided_by = Some(me);
    next.decided_at = Some(ctx.now());
    next.comment = body.comment;
    ctx.audit(
        AuditEvent::object(KIND, id)
            .approval(id)
            .action(if approve {
                "admin.change.approve"
            } else {
                "admin.change.reject"
            })
            .before(&cur.value)
            .after(&next)
            .detail(json!({ "kind": next.change.kind() })),
    )
    .await?;
    let v = save(&ctx, &cur, next).await?;
    let out = AdminChangeView::of(&v, ctx.now());
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

pub(super) async fn approve(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
    ApiJson(body): ApiJson<ChangeDecision>,
) -> Result<Response, ApiError> {
    decide(ctx, id, body, true).await
}

pub(super) async fn reject(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
    ApiJson(body): ApiJson<ChangeDecision>,
) -> Result<Response, ApiError> {
    decide(ctx, id, body, false).await
}

pub(super) async fn cancel(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    if cur.value.requested_by != ctx.principal().id {
        return Err(
            ApiError::new(ErrorCode::NotOwner).detail("only the requester withdraws a request")
        );
    }
    if !matches!(
        cur.value.status,
        ApprovalStatus::Pending | ApprovalStatus::Approved
    ) {
        return Err(not_pending(&cur.value));
    }
    let mut next = cur.value.clone();
    next.status = ApprovalStatus::Cancelled;
    ctx.audit(
        AuditEvent::object(KIND, id)
            .approval(id)
            .action("admin.change.cancel")
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    let v = save(&ctx, &cur, next).await?;
    let out = AdminChangeView::of(&v, ctx.now());
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

fn stale() -> ApiError {
    ApiError::new(ErrorCode::ApprovalStale)
        .detail("the object changed since the request: request the change again")
}

async fn current_revision(ctx: &Ctx, change: &AdminChange) -> Result<Option<u64>, ApiError> {
    Ok(match change {
        AdminChange::SsoSettings { .. } => Some(current_sso(ctx).await?.map_or(0, |v| v.revision)),
        AdminChange::Retention { .. } => {
            Some(current_retention(ctx).await?.map_or(0, |v| v.revision))
        }
        AdminChange::AuditForwarding { integration, .. } => {
            match forwarding_state(ctx, *integration).await {
                Ok((rev, _)) => Some(rev),
                Err(e) if e.code == ErrorCode::NotFound => None,
                Err(e) => return Err(e),
            }
        }
    })
}

async fn apply(ctx: &Ctx, r: &AdminChangeRecord) -> Result<(), ApiError> {
    let res = match &r.change {
        AdminChange::SsoSettings { settings } => {
            write_sso(ctx, r.base_revision, settings.clone(), r.id)
                .await
                .map(|_| ())
        }
        AdminChange::Retention { settings } => {
            write_retention(ctx, r.base_revision, settings.clone(), Some(r.id))
                .await
                .map(|_| ())
        }
        AdminChange::AuditForwarding {
            integration,
            operation,
        } => apply_forwarding(ctx, *integration, *operation, r.base_revision).await,
    };
    res.map_err(|e| match e.code {
        ErrorCode::PreconditionFailed | ErrorCode::AlreadyExists | ErrorCode::NotFound => stale(),
        _ => e,
    })
}

pub(super) async fn execute(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
) -> Result<Response, ApiError> {
    require_human(&ctx, "execute a change")?;
    let cur = load(&ctx, id).await?;
    match cur.value.status {
        ApprovalStatus::Approved => {}
        ApprovalStatus::Executed | ApprovalStatus::Executing => {
            return Err(ApiError::new(ErrorCode::ApprovalAlreadyExecuted).approval(id));
        }
        ApprovalStatus::Expired => {
            return Err(ApiError::new(ErrorCode::ApprovalExpired).approval(id));
        }
        s => {
            return Err(ApiError::new(ErrorCode::ApprovalNotApproved)
                .approval(id)
                .detail(format!("the request is {}", s.as_str())));
        }
    }
    if ctx.now() >= cur.value.expires_at {
        return Err(expire(&ctx, &cur).await);
    }
    // Claim the request: of two concurrent executions, one only gets past this point.
    let mut claimed = cur.value.clone();
    claimed.status = ApprovalStatus::Executing;
    let claimed = match repo(&ctx)?
        .update(&id.to_string(), cur.revision, claimed)
        .await
    {
        Ok(v) => v,
        Err(StoreError::Conflict { .. }) => {
            return Err(ApiError::new(ErrorCode::ApprovalAlreadyExecuted).approval(id));
        }
        Err(e) => return Err(e.into()),
    };
    let fail = |why: &str| {
        let mut f = claimed.value.clone();
        f.status = ApprovalStatus::Failed;
        f.failure = Some(why.to_owned());
        f
    };
    if current_revision(&ctx, &claimed.value.change).await? != Some(claimed.value.base_revision) {
        let f = fail("the object changed since the request");
        ctx.audit(
            AuditEvent::object(KIND, id)
                .approval(id)
                .action("admin.change.fail")
                .after(&f)
                .detail(json!({ "kind": f.change.kind(), "failure": "stale" })),
        )
        .await?;
        save(&ctx, &claimed, f).await?;
        return Err(stale().approval(id));
    }
    let (okind, oid) = claimed.value.change.object();
    let detail = match &claimed.value.change {
        AdminChange::SsoSettings { settings } => {
            json!({ "kind": "sso_settings", "settings": settings })
        }
        AdminChange::Retention { settings } => json!({ "kind": "retention", "settings": settings }),
        AdminChange::AuditForwarding {
            integration,
            operation,
        } => {
            json!({ "kind": "audit_forwarding", "integration": integration, "operation": operation.as_str() })
        }
    };
    ctx.audit(
        AuditEvent::object(okind, &oid)
            .approval(id)
            .action("admin.change.execute")
            .detail(detail),
    )
    .await?;
    if let Err(e) = apply(&ctx, &claimed.value).await {
        let f = fail(e.code.as_str());
        if let Err(e2) = save(&ctx, &claimed, f).await {
            tracing::error!(error = %e2, approval = %id, "failed change not recorded");
        }
        return Err(e.approval(id));
    }
    let mut done = claimed.value.clone();
    done.status = ApprovalStatus::Executed;
    done.executed_by = Some(ctx.principal().id.clone());
    done.executed_at = Some(ctx.now());
    let v = save(&ctx, &claimed, done).await?;
    let out = AdminChangeView::of(&v, ctx.now());
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}
