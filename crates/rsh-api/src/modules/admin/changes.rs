//! Two-person administrative changes: single sign-on settings, retention below the documented
//! floor, and turning off audit forwarding.
//!
//! These run on the platform's approvals (`crate::authz::approvals`, docs/05 §4 ◐) with the
//! kinds `admin.sso_change`, `admin.retention_below_floor`, `admin.audit_forwarding_off` and
//! `admin.legal_hold_release`: a
//! person requests the change with a reason; another person approves it (never the requester,
//! never an API key); then the requester or the approver executes it, once, while the approval
//! is valid and the object is still at the revision the request was made against
//! (`approval_stale` otherwise). Every step is audited, and the executed change carries the
//! approval identifier in its audit record. The requests also show in `/api/v1/approvals`; the
//! routes here keep their own shape ([`AdminChangeView`]).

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
    CURRENT, RETENTION_KIND, RetentionApplier, RetentionGuard, RetentionSettings, SSO_KIND,
    SsoApplier, SsoSettings, current_retention, current_sso, validate_retention, validate_sso,
    write_retention, write_sso,
};
use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::authz::approvals::{
    ApprovalExecutor, ApprovalKind, ApprovalRequest, ApprovalStatus, Approvals, Prepared,
};
use crate::error::{ApiError, ErrorCode};
use crate::etag::etag;
use crate::ids::{ApprovalId, IntegrationId};
use crate::list::export::ListSource;
use crate::list::filter::{Filter, Predicate, Term};
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::modules::cases::{hold_revision, release_hold};
use crate::store::Versioned;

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
    /// Lift the legal hold of a case.
    LegalHoldRelease {
        /// The case.
        case_id: rsh_core::CaseId,
    },
}

impl AdminChange {
    /// The kind name.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SsoSettings { .. } => "sso_settings",
            Self::Retention { .. } => "retention",
            Self::AuditForwarding { .. } => "audit_forwarding",
            Self::LegalHoldRelease { .. } => "legal_hold_release",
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
            Self::LegalHoldRelease { case_id } => ("case", case_id.to_string()),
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

impl AdminChangeView {
    fn of(v: &Versioned<ApprovalRequest>, now: Timestamp) -> Result<Self, ApiError> {
        let r = &v.value;
        let change: AdminChange = serde_json::from_value(r.change.clone())
            .map_err(|_| ApiError::not_found("admin change"))?;
        Ok(Self {
            status: r.effective_status(now),
            etag: etag(KIND, &r.id.to_string(), v.revision),
            revision: v.revision,
            id: r.id,
            change,
            reason: r.reason.clone(),
            base_revision: r.object_revision,
            requested_by: r.requested_by.clone(),
            requested_at: r.requested_at,
            expires_at: r.expires_at,
            decided_by: r.decided_by.clone(),
            decided_at: r.decided_at,
            comment: r.decision_comment.clone(),
            executed_by: r.executed_by.clone(),
            executed_at: r.executed_at,
            failure: r.failure.map(|c| c.as_str().to_owned()),
        })
    }
}

/// The approval kinds of administrative changes.
pub const KINDS: [ApprovalKind; 4] = [
    ApprovalKind::SsoChange,
    ApprovalKind::RetentionBelowFloor,
    ApprovalKind::AuditForwardingOff,
    ApprovalKind::LegalHoldRelease,
];

impl AdminChange {
    /// The approval kind of the change.
    pub fn approval_kind(&self) -> ApprovalKind {
        match self {
            Self::SsoSettings { .. } => ApprovalKind::SsoChange,
            Self::Retention { .. } => ApprovalKind::RetentionBelowFloor,
            Self::AuditForwarding { .. } => ApprovalKind::AuditForwardingOff,
            Self::LegalHoldRelease { .. } => ApprovalKind::LegalHoldRelease,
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
            .enumeration(
                "approval_kind",
                "/kind",
                "Approval kind (`admin.sso_change`, `admin.retention_below_floor`, \
                 `admin.audit_forwarding_off`, `admin.legal_hold_release`).",
                KINDS.iter().map(|k| k.as_str()),
            )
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
            // Before anyone is asked to approve what nothing could apply.
            ctx.port::<dyn SsoApplier>()?;
            Ok(current_sso(ctx).await?.map_or(0, |v| v.revision))
        }
        AdminChange::Retention { settings } => {
            validate_retention(settings)?;
            ctx.port::<dyn RetentionApplier>()?;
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
        AdminChange::LegalHoldRelease { case_id } => {
            ctx.port::<dyn RetentionGuard>()?;
            hold_revision(ctx, *case_id).await?.ok_or_else(|| {
                ApiError::invalid_field("change.case_id", "no case with a legal hold")
            })
        }
    }
}

/// A decision's comment.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeDecision {
    /// Comment (at most 1000 characters).
    #[serde(default)]
    pub comment: Option<String>,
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
        AdminChange::LegalHoldRelease { case_id } => hold_revision(ctx, *case_id).await?,
    })
}

async fn apply(
    ctx: &Ctx,
    approval: ApprovalId,
    base_revision: u64,
    change: &AdminChange,
) -> Result<(), ApiError> {
    let res = match change {
        AdminChange::SsoSettings { settings } => {
            write_sso(ctx, base_revision, settings.clone(), approval)
                .await
                .map(|_| ())
        }
        AdminChange::Retention { settings } => {
            write_retention(ctx, base_revision, settings.clone(), Some(approval))
                .await
                .map(|_| ())
        }
        AdminChange::AuditForwarding {
            integration,
            operation,
        } => apply_forwarding(ctx, *integration, *operation, base_revision).await,
        AdminChange::LegalHoldRelease { case_id } => {
            release_hold(ctx, *case_id, base_revision).await
        }
    };
    res.map_err(|e| match e.code {
        ErrorCode::PreconditionFailed | ErrorCode::AlreadyExists | ErrorCode::NotFound => stale(),
        _ => e,
    })
}

/// Executes the administrative changes for the approvals framework (one per kind).
pub struct AdminChangeExecutor(pub ApprovalKind);

fn parse(kind: ApprovalKind, change: &serde_json::Value) -> Result<AdminChange, ApiError> {
    let c: AdminChange = serde_json::from_value(change.clone())
        .map_err(|e| ApiError::invalid_field("change", crate::error::clip(&e.to_string(), 160)))?;
    if c.approval_kind() != kind {
        return Err(ApiError::invalid_field(
            "change.kind",
            "does not match the kind of approval",
        ));
    }
    Ok(c)
}

impl ApprovalExecutor for AdminChangeExecutor {
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        _object_id: &'a str,
        change: &'a serde_json::Value,
    ) -> BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            let c = parse(self.0, change)?;
            let object_revision = check_change(ctx, &c).await?;
            let (okind, oid) = c.object();
            Ok(Prepared {
                object_revision,
                summary: format!("{} on {okind} {oid}", c.kind()),
                change: serde_json::to_value(&c).map_err(|_| ApiError::internal())?,
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        request: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move {
            let c = parse(self.0, &request.change)?;
            if current_revision(ctx, &c).await? != Some(request.object_revision) {
                return Err(stale());
            }
            // Before the trail says it is being executed: the adapter may be gone since the
            // request was approved.
            match &c {
                AdminChange::SsoSettings { .. } => {
                    ctx.port::<dyn SsoApplier>()?;
                }
                AdminChange::Retention { .. } => {
                    ctx.port::<dyn RetentionApplier>()?;
                }
                AdminChange::LegalHoldRelease { .. } => {
                    ctx.port::<dyn RetentionGuard>()?;
                }
                AdminChange::AuditForwarding { .. } => {}
            }
            let (okind, oid) = c.object();
            let detail = match &c {
                AdminChange::SsoSettings { settings } => {
                    json!({ "kind": "sso_settings", "settings": settings })
                }
                AdminChange::Retention { settings } => {
                    json!({ "kind": "retention", "settings": settings })
                }
                AdminChange::AuditForwarding {
                    integration,
                    operation,
                } => {
                    json!({ "kind": "audit_forwarding", "integration": integration, "operation": operation.as_str() })
                }
                AdminChange::LegalHoldRelease { case_id } => {
                    json!({ "kind": "legal_hold_release", "case_id": case_id })
                }
            };
            // Staged: committed with the change on a transactional store, before it otherwise.
            ctx.audit_write(
                AuditEvent::object(okind, &oid)
                    .approval(request.id)
                    .action("admin.change.execute")
                    .detail(detail),
            )
            .await?;
            apply(ctx, request.id, request.object_revision, &c).await?;
            Ok(json!({ "kind": c.kind() }))
        })
    }
}

fn approvals(ctx: &Ctx) -> Arc<Approvals> {
    ctx.state.approvals().clone()
}

/// Loads an administrative request (another kind of approval is not found here).
async fn load(ctx: &Ctx, id: ApprovalId) -> Result<Versioned<ApprovalRequest>, ApiError> {
    let v = approvals(ctx).load(id).await?;
    if !KINDS.contains(&v.value.kind) {
        return Err(ApiError::not_found("admin change"));
    }
    Ok(v)
}

fn answer(
    status: StatusCode,
    v: &Versioned<ApprovalRequest>,
    now: Timestamp,
) -> Result<Response, ApiError> {
    let out = AdminChangeView::of(v, now)?;
    Ok(tagged(status, &out.etag.clone(), &out))
}

pub(super) async fn request(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewAdminChange>,
) -> Result<Response, ApiError> {
    require_human(&ctx, "request an administrative change")?;
    text_ok("reason", &body.reason, 3, 1000)?;
    let now = ctx.now();
    let ttl = match body.expires_at {
        None => None,
        Some(e) => match e.duration_since(now) {
            Some(d) if !d.is_zero() && d <= ctx.config().approval_max_ttl => Some(d),
            _ => {
                return Err(ApiError::invalid_field(
                    "expires_at",
                    "in the future, within the longest approval lifetime",
                ));
            }
        },
    };
    let (okind, oid) = body.change.object();
    let change = serde_json::to_value(&body.change).map_err(|_| ApiError::internal())?;
    let v = approvals(&ctx)
        .request(
            &ctx,
            body.change.approval_kind(),
            &format!("{okind}:{oid}"),
            &change,
            &body.reason,
            ttl,
        )
        .await?;
    answer(StatusCode::CREATED, &v, now)
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = approvals(&ctx).repo().clone();
    let now = ctx.now();
    let source: Arc<dyn ListSource<AdminChangeView>> = Arc::new(
        move |mut q: ListQuery| -> BoxFuture<'static, Result<PageOut<AdminChangeView>, ApiError>> {
            let repo = repo.clone();
            Box::pin(async move {
                // Only the administrative kinds (a programmatic constraint on `approval_kind`).
                if let Some((i, _)) = q.fields.get("approval_kind") {
                    let only = Filter::Or(
                        KINDS
                            .iter()
                            .map(|k| {
                                Filter::Term(Term {
                                    field: Some(i),
                                    predicate: Predicate::Equals(k.as_str().to_owned()),
                                })
                            })
                            .collect(),
                    );
                    q.filter = Some(match q.filter.take() {
                        Some(f) => f.and(only),
                        None => only,
                    });
                }
                let page = repo.list(&q).await?;
                let mut items = Vec::with_capacity(page.items.len());
                for (_, v) in page.items {
                    items.push(AdminChangeView::of(&v, now)?);
                }
                Ok(PageOut {
                    items,
                    next: page.next,
                    total: page.total,
                })
            })
        },
    );
    ctx.list(req, source).await
}

pub(super) async fn get(ctx: Ctx, ApiPath(id): ApiPath<ApprovalId>) -> Result<Response, ApiError> {
    let v = load(&ctx, id).await?;
    answer(StatusCode::OK, &v, ctx.now())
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
    load(&ctx, id).await?;
    let v = approvals(&ctx)
        .decide(&ctx, id, approve, body.comment)
        .await
        .map_err(|e| {
            if e.code == ErrorCode::SelfApprovalForbidden {
                e.detail(
                    "a second person decides; withdraw your own request with `cancelAdminChange`",
                )
            } else {
                e
            }
        })?;
    answer(StatusCode::OK, &v, ctx.now())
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
    load(&ctx, id).await?;
    let v = approvals(&ctx).cancel(&ctx, id).await?;
    answer(StatusCode::OK, &v, ctx.now())
}

pub(super) async fn execute(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
) -> Result<Response, ApiError> {
    require_human(&ctx, "execute a change")?;
    load(&ctx, id).await?;
    let v = approvals(&ctx).execute(&ctx, id).await?;
    answer(StatusCode::OK, &v, ctx.now())
}
