//! Two-person approvals (the flow is in [`crate::authz::approvals`]): request, approve or
//! reject by a different person, cancel, execute once.

use axum::response::Response;
use http::StatusCode;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::authz::approvals::{ApprovalKind, ApprovalRequest, ApprovalStatus, approval_fields};
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::etag;
use crate::ids::ApprovalId;
use crate::list::{ListSpec, NoParams};
use crate::modules::shared::repo_source;
use crate::store::Versioned;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "approvals",
    title: "Approvals",
    description: "Two-person changes: exposing a decoy to the internet, egress and twin policy, \
                  kill-switch release. Requested by one person, approved by another, executed once.",
    status: ModuleStatus::Framework,
};

/// Every permission an approval kind needs ([`ApprovalKind::permission`]): the routes let any
/// of them through, and [`crate::authz::approvals::Approvals`] checks the kind's own.
const DECIDERS: &[Permission] = &[
    Permission::ExposeDecoy,
    Permission::PolicyChange,
    Permission::CleartextPasswords,
    Permission::Download,
    Permission::DeceptionManage,
    Permission::FeedsPublish,
    Permission::IntelWrite,
    Permission::AdminManage,
];

/// A request as served.
#[derive(Serialize, JsonSchema)]
pub struct ApprovalView {
    /// The request.
    #[serde(flatten)]
    pub request: ApprovalRequest,
    /// Status now (pending or approved requests past expiry read `expired`).
    pub effective_status: ApprovalStatus,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl ApprovalView {
    fn of(v: Versioned<ApprovalRequest>, now: rsh_core::Timestamp) -> Self {
        let id = v.value.id.to_string();
        Self {
            effective_status: v.value.effective_status(now),
            etag: etag("approval", &id, v.revision),
            revision: v.revision,
            request: v.value,
        }
    }
}

/// A new request.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewApproval {
    /// Kind of change.
    pub kind: ApprovalKind,
    /// Object to change (decoy identifier, or kill-switch identifier).
    pub object_id: String,
    /// The change (kind-specific; see the fleet module).
    #[serde(default)]
    #[schemars(with = "Option<serde_json::Map<String, Value>>")]
    pub change: Value,
    /// Why (1–1000 characters).
    pub reason: String,
    /// Lifetime of the request in seconds (default and maximum from configuration).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

/// A decision.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Comment.
    #[serde(default)]
    pub comment: Option<String>,
}

fn list_spec() -> ListSpec {
    ListSpec {
        fields: approval_fields,
        default_sort: "-requested_at",
    }
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let access = Access::AnyOf(DECIDERS);
    r.add(
        Op::get("/api/v1/approvals", "listApprovals", access)
            .summary("List two-person requests")
            .list::<ApprovalView, NoParams>(list_spec()),
        list,
    );
    r.add(
        Op::post("/api/v1/approvals", "createApproval", access)
            .summary("Request a two-person change")
            .describe(
                "Validates the change against the object's current revision and files a pending \
                 request. People only (API keys cannot request). The permission depends on the \
                 kind, and both persons must hold it: `decoys.expose` for `decoy.exposure` and \
                 `killswitch.release`; `policy.change` for `decoy.egress_policy` and \
                 `decoy.twin_policy`; `credentials.cleartext` for \
                 `credentials.validity_check`; `evidence.download` for `artifact.sharing`; \
                 `deception.manage` for `profile.gate_override`; `feeds.publish` for \
                 `feed.external_publication`; `intel.write` for `intel.disclosure`; \
                 `admin.manage` for `admin.sso_change`, `admin.retention_below_floor`, `admin.legal_hold_release` and \
                 `admin.audit_forwarding_off`. `x-rsh-access` lists them all; holding one \
                 that is not the kind's own is refused with `forbidden`.",
            )
            .body::<NewApproval>()
            .body_example(json!({
                "kind": "decoy.exposure",
                "object_id": "dcy_0kf8x2c7m3t9q4v6w1y5z8b2nd",
                "change": {"exposure": "internet_direct"},
                "reason": "CHG-4411: expose the VPN decoy for the Q3 campaign"
            }))
            .ok::<ApprovalView>(201, "The pending request.")
            .etag()
            .errors(&[ErrorCode::HumanRequired, ErrorCode::NotFound, ErrorCode::PolicyViolation])
        .error(crate::error::ErrorCode::NotConfigured),
        create,
    );
    r.add(
        Op::get("/api/v1/approvals/{id}", "getApproval", access)
            .summary("Get a two-person request")
            .path_param::<ApprovalId>("id", "Request identifier.")
            .ok::<ApprovalView>(200, "The request.")
            .etag(),
        get,
    );
    r.add(
        Op::post("/api/v1/approvals/{id}/approve", "approveApproval", access)
            .summary("Approve as the second person")
            .describe("The requester can never approve their own request; API keys cannot approve.")
            .path_param::<ApprovalId>("id", "Request identifier.")
            .body::<Decision>()
            .ok::<ApprovalView>(200, "The approved request.")
            .errors(&[
                ErrorCode::SelfApprovalForbidden,
                ErrorCode::HumanRequired,
                ErrorCode::ApprovalNotPending,
                ErrorCode::ApprovalExpired,
            ]),
        approve,
    );
    r.add(
        Op::post("/api/v1/approvals/{id}/reject", "rejectApproval", access)
            .summary("Reject as the second person")
            .path_param::<ApprovalId>("id", "Request identifier.")
            .body::<Decision>()
            .ok::<ApprovalView>(200, "The rejected request.")
            .errors(&[
                ErrorCode::SelfApprovalForbidden,
                ErrorCode::HumanRequired,
                ErrorCode::ApprovalNotPending,
                ErrorCode::ApprovalExpired,
            ]),
        reject,
    );
    r.add(
        Op::post("/api/v1/approvals/{id}/cancel", "cancelApproval", access)
            .summary("Withdraw a request (requester only)")
            .path_param::<ApprovalId>("id", "Request identifier.")
            .ok::<ApprovalView>(200, "The cancelled request.")
            .errors(&[ErrorCode::NotOwner, ErrorCode::ApprovalNotPending]),
        cancel,
    );
    r.add(
        Op::post("/api/v1/approvals/{id}/execute", "executeApproval", access)
            .summary("Execute an approved request, once")
            .describe(
                "By the requester or the approver, before expiry. Fails with `approval_stale` \
                 when the object changed since the request.",
            )
            .path_param::<ApprovalId>("id", "Request identifier.")
            .ok::<ApprovalView>(200, "The executed request.")
            .errors(&[
                ErrorCode::NotOwner,
                ErrorCode::ApprovalNotApproved,
                ErrorCode::ApprovalExpired,
                ErrorCode::ApprovalAlreadyExecuted,
                ErrorCode::ApprovalStale,
                ErrorCode::PolicyViolation,
            ])
            .error(crate::error::ErrorCode::NotConfigured),
        execute,
    );
}

async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let env = ctx.state.env().clone();
    let source = repo_source(ctx.state.approvals().repo().clone(), move |_, v| {
        ApprovalView::of(v, rsh_core::Timestamp::now(env.as_ref()))
    });
    ctx.list(req, source).await
}

fn respond(ctx: &Ctx, status: StatusCode, v: Versioned<ApprovalRequest>) -> Response {
    let view = ApprovalView::of(v, ctx.now());
    tagged(status, &view.etag.clone(), &view)
}

async fn create(ctx: Ctx, ApiJson(body): ApiJson<NewApproval>) -> Result<Response, ApiError> {
    let ttl = body.ttl_seconds.map(std::time::Duration::from_secs);
    let v = ctx
        .state
        .approvals()
        .request(
            &ctx,
            body.kind,
            &body.object_id,
            &body.change,
            &body.reason,
            ttl,
        )
        .await?;
    Ok(respond(&ctx, StatusCode::CREATED, v))
}

async fn get(ctx: Ctx, ApiPath(id): ApiPath<ApprovalId>) -> Result<Response, ApiError> {
    let v = ctx.state.approvals().load(id).await?;
    Ok(respond(&ctx, StatusCode::OK, v))
}

async fn approve(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
    ApiJson(d): ApiJson<Decision>,
) -> Result<Response, ApiError> {
    let v = ctx
        .state
        .approvals()
        .decide(&ctx, id, true, d.comment)
        .await?;
    Ok(respond(&ctx, StatusCode::OK, v))
}

async fn reject(
    ctx: Ctx,
    ApiPath(id): ApiPath<ApprovalId>,
    ApiJson(d): ApiJson<Decision>,
) -> Result<Response, ApiError> {
    let v = ctx
        .state
        .approvals()
        .decide(&ctx, id, false, d.comment)
        .await?;
    Ok(respond(&ctx, StatusCode::OK, v))
}

async fn cancel(ctx: Ctx, ApiPath(id): ApiPath<ApprovalId>) -> Result<Response, ApiError> {
    let v = ctx.state.approvals().cancel(&ctx, id).await?;
    Ok(respond(&ctx, StatusCode::OK, v))
}

async fn execute(ctx: Ctx, ApiPath(id): ApiPath<ApprovalId>) -> Result<Response, ApiError> {
    let v = ctx.state.approvals().execute(&ctx, id).await?;
    Ok(respond(&ctx, StatusCode::OK, v))
}

#[cfg(test)]
mod decider_tests {
    use super::*;
    use crate::authz::approvals::ApprovalKind;

    #[test]
    fn every_kind_reaches_its_handler() {
        for k in ApprovalKind::ALL {
            assert!(DECIDERS.contains(&k.permission()), "{}", k.as_str());
        }
    }
}
