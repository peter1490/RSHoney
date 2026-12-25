//! Framework routes: health, readiness, the contract, sign-in discovery, `whoami`, the role
//! matrix and the field catalogs of list endpoints.

use std::time::Duration;

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Value, json};

use crate::app::{ApiPath, AppState, Ctx, Registrar};
use crate::auth::PrincipalKind;
use crate::auth::node::NodeRef;
use crate::auth::secret::{API_KEY_PREFIX, NODE_TOKEN_PREFIX};
use crate::authz::{Access, MatrixRow, Permission, PermissionMode, Role, effective, matrix_rows};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::list::FieldDef;
use crate::modules::profiles::lab::model::LabWorkerKey;
use crate::modules::profiles::lab::worker_last_seen;
use crate::store::Repository;
use axum::extract::State;

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "system",
    title: "System",
    description: "Health, readiness, the API contract, sign-in discovery, the caller's identity \
         and whether a lab worker is connected.",
    status: ModuleStatus::Framework,
};

/// Health.
#[derive(Serialize, JsonSchema)]
pub struct Health {
    /// `ok`.
    pub status: String,
}

/// One readiness check.
#[derive(Serialize, JsonSchema)]
pub struct Check {
    /// Name.
    pub name: String,
    /// Passing.
    pub ok: bool,
}

/// Readiness checks a deployment adds (the stores' `health()`): injected as a port.
pub trait ReadinessProbe: Send + Sync + 'static {
    /// The checks, each passing or not.
    fn checks(&self) -> rsh_base::BoxFuture<'_, Vec<Check>>;
}

/// Readiness.
#[derive(Serialize, JsonSchema)]
pub struct Readiness {
    /// `ready`.
    pub status: String,
    /// Checks.
    pub checks: Vec<Check>,
}

/// How clients sign in (no password login: OpenID Connect or API keys).
#[derive(Serialize, JsonSchema)]
pub struct AuthConfig {
    /// Issuer (absent when no identity provider is configured).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Discovery document of the issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_url: Option<String>,
    /// Audiences the API accepts.
    pub audiences: Vec<String>,
    /// Console client id (authorization code with PKCE).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console_client_id: Option<String>,
    /// Command-line client id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_client_id: Option<String>,
    /// Scopes to request.
    pub scopes: Vec<String>,
    /// Claim holding groups.
    pub groups_claim: String,
    /// Group → role mapping.
    pub role_mapping: Vec<GroupRole>,
    /// Prefix of API keys.
    pub api_key_prefix: String,
    /// Prefix of node credentials.
    pub node_credential_prefix: String,
    /// Base path of the API.
    pub api_base: String,
    /// Path of the OpenAPI document.
    pub openapi: String,
}

/// One group mapping.
#[derive(Serialize, JsonSchema)]
pub struct GroupRole {
    /// Group.
    pub group: String,
    /// Role.
    pub role: Role,
}

/// The caller.
#[derive(Serialize, JsonSchema)]
pub struct WhoAmI {
    /// Principal identifier.
    pub id: String,
    /// Kind.
    pub kind: PrincipalKind,
    /// Display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// E-mail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Roles.
    pub roles: Vec<Role>,
    /// Permissions and how they are held.
    pub permissions: Vec<PermissionMode>,
    /// Active named grants.
    pub grants: Vec<crate::authz::grants::Grant>,
    /// Credential expiry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// For nodes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<NodeRef>,
}

/// The field catalog of a list endpoint.
#[derive(Serialize, JsonSchema)]
pub struct FieldCatalog {
    /// Operation.
    pub operation_id: String,
    /// Fields usable in `q`, `sort` and exports.
    pub fields: Vec<FieldDef>,
    /// Default sort.
    pub default_sort: String,
    /// Field `from` and `to` apply to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_field: Option<String>,
}

/// A worker that called this long ago is taken to be gone. A serving worker calls every few
/// seconds (and renews its job's lease while it works), and its last call is written at most
/// once a minute.
const LAB_CONNECTED_WITHIN: Duration = Duration::from_secs(300);

/// Whether a lab worker is there, and nothing else about it.
#[derive(Serialize, JsonSchema)]
pub struct LabWorkerPresence {
    /// A worker whose key still works called in the last five minutes: a queued job is
    /// taken soon.
    pub connected: bool,
    /// When such a worker last called (to the minute); null: never.
    pub last_seen: Option<Timestamp>,
}

async fn lab_presence(ctx: Ctx) -> Result<Json<LabWorkerPresence>, ApiError> {
    let keys = ctx.port::<dyn Repository<LabWorkerKey>>()?;
    let now = ctx.now();
    let last_seen = worker_last_seen(keys.as_ref(), now).await?;
    Ok(Json(LabWorkerPresence {
        // A time ahead of this server's clock is as recent as it gets.
        connected: last_seen.is_some_and(|at| {
            now.duration_since(at)
                .is_none_or(|d| d <= LAB_CONNECTED_WITHIN)
        }),
        last_seen,
    }))
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.add(
        Op::get("/healthz", "getHealth", Access::Public)
            .summary("Liveness")
            .describe(
                "On a deployment with `api.neutral_public`, the body is empty (as is that of a \
                 ready `/readyz`), and `/api/v1/openapi.json` answers `404`.",
            )
            .ok::<Health>(200, "The process is up.")
            .example(json!({"status": "ok"})),
        health,
    );
    r.add(
        Op::get("/readyz", "getReadiness", Access::Public)
            .summary("Readiness")
            .describe("Ready when the identity provider's keys and the audit log are reachable; otherwise 503 `unavailable` naming the failing checks.")
            .ok::<Readiness>(200, "Ready.")
            .error(ErrorCode::Unavailable),
        ready,
    );
    r.add(
        Op::get(
            "/metrics",
            "getMetrics",
            Access::Permission(crate::authz::Permission::AdminManage),
        )
        .summary("Process counters (Prometheus text format)")
        .describe(
            "Operations answered by status class, refusals before a handler (401, 403, 429, \
                 503), and the bus publisher's health when one is attached. Fixed label sets; \
                 nothing request-derived. Counters are operational information: the route needs \
                 `admin.manage`, like the other operational reads (`listQuarantines`); scrape \
                 it with an API key (`Authorization: Bearer rshk_…`). `/healthz` and `/readyz` \
                 stay public.",
        )
        .ok_media(
            200,
            "text/plain; version=0.0.4",
            None,
            "Prometheus exposition format 0.0.4.",
        )
        .no_audit(),
        metrics,
    );
    r.add(
        Op::get("/api/v1/openapi.json", "getOpenApi", Access::Public)
            .summary("The OpenAPI 3.1 contract of this API")
            .ok::<Value>(200, "OpenAPI 3.1 document."),
        openapi,
    );
    r.add(
        Op::get("/api/v1/auth/config", "getAuthConfig", Access::Public)
            .summary("Sign-in discovery")
            .describe(
                "How the console and the command line obtain tokens. There is no password login.",
            )
            .ok::<AuthConfig>(200, "Sign-in configuration."),
        auth_config,
    );
    r.add(
        Op::get("/api/v1/auth/whoami", "whoAmI", Access::Authenticated)
            .summary("The caller's identity, roles, permissions and grants")
            .ok::<WhoAmI>(200, "The caller."),
        whoami,
    );
    r.add(
        Op::get("/api/v1/auth/roles", "getRoleMatrix", Access::Authenticated)
            .summary("The role matrix (docs/05 §4)")
            .ok::<Vec<MatrixRow>>(200, "One row per permission."),
        roles,
    );
    r.add(
        Op::get(
            "/api/v1/fields/{operation_id}",
            "getListFields",
            Access::Authenticated,
        )
        .summary("Field catalog of a list endpoint (for `q`, `sort` and exports)")
        .path_param::<String>("operation_id", "Operation id of a list endpoint.")
        .ok::<FieldCatalog>(200, "The catalog."),
        fields,
    );
    r.add(
        Op::get(
            "/api/v1/lab/presence",
            "getLabPresence",
            Access::Permission(Permission::Read),
        )
        .summary("Whether a lab worker is connected")
        .describe(
            "What a replay or a measurement waits for, for everyone who reads data: whether a \
             worker is connected and when it last called. Nothing else about workers or jobs \
             (those are on the lab routes, with their own permissions).",
        )
        .ok::<LabWorkerPresence>(200, "The presence."),
        lab_presence,
    );
}

/// With [`neutral_public`](crate::ApiConfig::neutral_public), a probe learns only that
/// something answered.
async fn health(State(state): State<AppState>) -> Response {
    if state.config().neutral_public {
        return StatusCode::OK.into_response();
    }
    Json(Health {
        status: "ok".into(),
    })
    .into_response()
}

async fn ready(State(state): State<AppState>) -> Response {
    let mut checks = Vec::new();
    if let Some(oidc) = state.authn().oidc() {
        let ok = oidc.ready() || oidc.refresh_if_due().await;
        checks.push(Check {
            name: "identity_provider_keys".into(),
            ok,
        });
    }
    let q = crate::list::ListQuery::all(crate::audit::audit_fields(), 1);
    checks.push(Check {
        name: "audit_log".into(),
        ok: state.audit_log().list(&q).await.is_ok(),
    });
    if let Some(probe) = state.port::<dyn ReadinessProbe>() {
        checks.extend(probe.checks().await);
    }
    let failing: Vec<&str> = checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.name.as_str())
        .collect();
    let neutral = state.config().neutral_public;
    if !failing.is_empty() {
        let refused = ApiError::unavailable();
        if neutral {
            // The names of the checks say what stands behind the listener.
            tracing::warn!(failing = %failing.join(", "), "not ready");
            return refused.into_response();
        }
        return refused
            .detail(format!("not ready: {}", failing.join(", ")))
            .into_response();
    }
    if neutral {
        return StatusCode::OK.into_response();
    }
    let body = Readiness {
        status: "ready".into(),
        checks,
    };
    (StatusCode::OK, Json(body)).into_response()
}

async fn openapi(State(state): State<AppState>) -> Response {
    if state.config().neutral_public {
        return ApiError::new(ErrorCode::NotFound).into_response();
    }
    let mut resp = Json(state.contract().clone()).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    resp
}

async fn auth_config(State(state): State<AppState>) -> Json<AuthConfig> {
    let oidc = state.authn().oidc().map(|o| o.config().clone());
    Json(AuthConfig {
        discovery_url: oidc.as_ref().map(|c| {
            format!(
                "{}/.well-known/openid-configuration",
                c.issuer.trim_end_matches('/')
            )
        }),
        issuer: oidc.as_ref().map(|c| c.issuer.clone()),
        audiences: oidc
            .as_ref()
            .map(|c| c.audiences.clone())
            .unwrap_or_default(),
        console_client_id: oidc.as_ref().and_then(|c| c.console_client_id.clone()),
        cli_client_id: oidc.as_ref().and_then(|c| c.cli_client_id.clone()),
        scopes: oidc.as_ref().map(|c| c.scopes.clone()).unwrap_or_default(),
        groups_claim: oidc
            .as_ref()
            .map(|c| c.groups_claim.clone())
            .unwrap_or_else(|| "groups".into()),
        role_mapping: oidc
            .as_ref()
            .map(|c| {
                c.role_map
                    .iter()
                    .map(|(g, r)| GroupRole {
                        group: g.clone(),
                        role: *r,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        api_key_prefix: API_KEY_PREFIX.into(),
        node_credential_prefix: NODE_TOKEN_PREFIX.into(),
        api_base: crate::contract::openapi::API_BASE.into(),
        openapi: "/api/v1/openapi.json".into(),
    })
}

async fn whoami(ctx: Ctx) -> Result<Json<WhoAmI>, ApiError> {
    let p = ctx.principal();
    let mut grants = Vec::new();
    if p.is_human() {
        for (perm, _) in crate::authz::MATRIX {
            if let Ok(Some(g)) = ctx
                .state
                .authz()
                .grants()
                .active(&p.id, *perm, ctx.now())
                .await
            {
                grants.push(g);
            }
        }
    }
    Ok(Json(WhoAmI {
        id: p.id.clone(),
        kind: p.kind,
        display_name: p.display_name.clone(),
        email: p.email.clone(),
        roles: p.roles.iter().copied().collect(),
        permissions: effective(&p.roles),
        grants,
        expires_at: p.expires_at,
        node: p.node.clone(),
    }))
}

async fn roles() -> Json<Vec<MatrixRow>> {
    Json(matrix_rows())
}

async fn fields(ctx: Ctx, ApiPath(op_id): ApiPath<String>) -> Result<Json<FieldCatalog>, ApiError> {
    let op = ctx
        .state
        .operations()
        .iter()
        .find(|o| o.id == op_id && o.list.is_some())
        .cloned()
        .ok_or_else(|| ApiError::not_found("list operation"))?;
    let spec = op.list.ok_or_else(ApiError::internal)?;
    let set = (spec.fields)();
    Ok(Json(FieldCatalog {
        operation_id: op.id.to_owned(),
        fields: set.fields.clone(),
        default_sort: spec.default_sort.to_owned(),
        time_field: set
            .time_field
            .and_then(|i| set.at(i))
            .map(|f| f.name.clone()),
    }))
}

async fn metrics(ctx: Ctx) -> Response {
    let bus = ctx
        .state
        .port::<rsh_bus::BusMetrics>()
        .map(|m| m.snapshot());
    let body = ctx
        .state
        .metrics()
        .render(ctx.state.operations().len(), bus.as_ref());
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}
