//! Fleet (docs/05 §2.9): decoys, sensors, farm nodes, twin pools, personas, profile versions,
//! the signed desired state nodes pull, internet exposure through two-person approval, and kill
//! switches.

pub mod exposure;
pub mod health;
pub mod mirror;
pub mod model;
pub mod state;
pub mod templates;

use std::sync::Arc;

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use rsh_core::fleet::{
    Decoy, EgressPolicy, FarmNode, LifecycleState, Sensor, TwinPoolSpec, TwinQualificationPolicy,
};
use rsh_core::persona::Persona;
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::auth::node::{NodeCredentialRecord, NodeRef};
use crate::auth::secret::{NODE_TOKEN_PREFIX, format_token, hash_secret, new_secret};
use crate::authz::approvals::ApprovalKind;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, RecordMeta, etag};
use crate::ids::{KillSwitchId, NodeCredentialId};
use crate::list::{FieldSet, ListSpec, NoParams};
use crate::modules::shared::{
    Resource, Stored, View, crud, delete_resource, get_resource, list_resources, load,
    repo_of, repo_source,
};
use crate::store::{Repository, StoreError};
use model::{
    KillSwitch, KillSwitchNotifier, LocalSigner, MemoryNotifier, ProfileVersion, Published, Signer,
    kill_switch_fields,
};
use state::{EngageKillSwitch, FleetFinding, PublicationSummary};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "fleet",
    title: "Fleet",
    description: "Decoys, sensors, farm nodes and the twin pool; personas and profile versions; \
                  the signed desired state nodes pull; internet exposure with a second approver; \
                  kill switches.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const DEPLOY: Access = Access::Permission(Permission::DeployInternal);

/// Registers the routes, ports and approval executors.
pub fn register(r: &mut Registrar) {
    r.resource_repository::<Decoy>(100_000);
    r.resource_repository::<Sensor>(10_000);
    r.resource_repository::<FarmNode>(10_000);
    r.resource_repository::<TwinPoolSpec>(1_000);
    r.resource_repository::<Persona>(100_000);
    r.resource_repository::<ProfileVersion>(100_000);
    r.repository::<Published>("published", 16);
    r.repository::<KillSwitch>("kill_switch", 100_000);
    let env = r.env();
    r.port(|| Arc::new(LocalSigner::generate(env.as_ref())) as Arc<dyn Signer>);
    r.port(|| Arc::new(MemoryNotifier::default()) as Arc<dyn KillSwitchNotifier>);
    for kind in [
        ApprovalKind::DecoyExposure,
        ApprovalKind::EgressPolicy,
        ApprovalKind::TwinPolicy,
    ] {
        r.approval_executor(kind, Arc::new(state::DecoyChangeExecutor(kind)));
    }
    r.approval_executor(
        ApprovalKind::KillSwitchRelease,
        Arc::new(state::ReleaseExecutor),
    );

    decoy_routes(r);
    crud::<Sensor, mirror::Sensor>(
        r,
        "/api/v1/sensors",
        "/api/v1/sensors/{id}",
        [
            "listSensors",
            "createSensor",
            "getSensor",
            "replaceSensor",
            "deleteSensor",
        ],
        [
            "List sensors",
            "Register a sensor",
            "Get a sensor",
            "Replace a sensor",
            "Delete a sensor",
        ],
        Permission::Read,
        Permission::DeployInternal,
        "name",
    );
    crud::<FarmNode, mirror::FarmNode>(
        r,
        "/api/v1/farm-nodes",
        "/api/v1/farm-nodes/{id}",
        [
            "listFarmNodes",
            "createFarmNode",
            "getFarmNode",
            "replaceFarmNode",
            "deleteFarmNode",
        ],
        [
            "List farm nodes",
            "Register a farm node",
            "Get a farm node",
            "Replace a farm node",
            "Delete a farm node",
        ],
        Permission::Read,
        Permission::DeployInternal,
        "name",
    );
    crud::<TwinPoolSpec, mirror::TwinPoolSpec>(
        r,
        "/api/v1/twin-pools",
        "/api/v1/twin-pools/{id}",
        [
            "listTwinPools",
            "createTwinPool",
            "getTwinPool",
            "replaceTwinPool",
            "deleteTwinPool",
        ],
        [
            "List twin pools",
            "Create a twin pool",
            "Get a twin pool",
            "Replace a twin pool",
            "Delete a twin pool",
        ],
        Permission::Read,
        Permission::DeployInternal,
        "name",
    );
    crud::<Persona, Persona>(
        r,
        "/api/v1/personas",
        "/api/v1/personas/{id}",
        [
            "listPersonas",
            "createPersona",
            "getPersona",
            "replacePersona",
            "deletePersona",
        ],
        [
            "List personas",
            "Create a persona",
            "Get a persona",
            "Replace a persona",
            "Delete a persona",
        ],
        Permission::Read,
        Permission::DeceptionManage,
        "persona",
    );
    r.add(
        Op::post("/api/v1/personas/{id}/check", "checkPersona", READ)
            .summary("Run the persona consistency checker")
            .path_param::<String>("id", "Persona identifier.")
            .ok::<Vec<PersonaFinding>>(200, "Findings (empty when consistent).")
            .no_audit(),
        check_persona,
    );
    crud::<ProfileVersion, ProfileVersion>(
        r,
        "/api/v1/profile-versions",
        "/api/v1/profile-versions/{id}",
        [
            "listProfileVersions",
            "registerProfileVersion",
            "getProfileVersion",
            "replaceProfileVersion",
            "deleteProfileVersion",
        ],
        [
            "List profile versions",
            "Register a profile version",
            "Get a profile version (`name@version`)",
            "Change a profile version's notes, or withdraw it",
            "Delete an unused profile version",
        ],
        Permission::Read,
        Permission::DeceptionManage,
        "profile",
    );
    credential_routes(r);
    desired_state_routes(r);
    kill_switch_routes(r);
    r.repository::<templates::CampaignTemplate>("campaign_template", 1_000);
    r.port(|| Arc::new(health::MemoryTelemetry::default()) as Arc<dyn health::FleetTelemetry>);
    r.port(|| Arc::new(health::HealthPolicy::default()));
    r.add(
        Op::get("/api/v1/fleet/templates", "listCampaignTemplates", READ)
            .summary("List campaign templates")
            .list::<templates::CampaignTemplate, NoParams>(ListSpec {
                fields: templates::template_fields,
                default_sort: "name",
            }),
        templates::list,
    );
    campaign_template_routes(r);
    r.add(
        Op::post(
            "/api/v1/fleet/templates/{id}/apply",
            "applyCampaignTemplate",
            DEPLOY,
        )
        .summary("Instantiate a campaign template (decoys in draft)")
        .describe(
            "Creates one decoy per persona given, labelled with the campaign and the \
                 template, on free addresses of each placement's sensor group (or the addresses \
                 given). An internet-facing template yields drafts with a `lab` exposure and \
                 lists the two-person `decoy.exposure` requests to file (`activate` is then \
                 refused with `approval_required`). Otherwise `activate` deploys the decoys at \
                 once: the world rules and the desired-state validation are checked before \
                 anything is written, and a new signed desired state carries them.",
        )
        .path_param::<String>("id", "Template name.")
        .body::<templates::ApplyTemplate>()
        .body_example(json!({
            "personas": ["prs_01jh8c2v7m4q9r6s3t5w8x2y0z"],
            "reason": "Q1 edge-device campaign"
        }))
        .ok::<templates::AppliedCampaign>(201, "The campaign and its decoys.")
        .errors(&[
            ErrorCode::ApprovalRequired,
            ErrorCode::Conflict,
            ErrorCode::PolicyViolation,
        ]),
        templates::apply,
    );
    r.add(
        Op::get("/api/v1/fleet/health", "getFleetHealth", READ)
            .summary("Health and burn status of decoys and nodes")
            .describe(
                "Burn status of every decoy (burned: marked or tagged as a honeypot in public; \
                 suspected: scanner-only traffic; quiet: no recent session) and the state of \
                 every sensor and farm node (down, stale, lagging behind the published \
                 generation, unknown), worst first.",
            )
            .ok::<health::FleetHealth>(200, "Health."),
        health::health,
    );
    r.add(
        Op::post("/api/v1/decoys/{id}/rotate", "rotateDecoy", DEPLOY)
            .summary("Rotate a burned decoy to new addresses")
            .describe(
                "Moves the decoy to new addresses and a new persona and puts it in `rotating` \
                 (a paused decoy stays paused); `setDecoyLifecycle` with `active` ends the \
                 rotation. The change is checked against the world rules and the desired-state \
                 validation before anything is written, then carried to the nodes by a new \
                 signed desired state. Widening to an internet-facing class needs the \
                 two-person `decoy.exposure` request; an internet-facing decoy rotates to at \
                 most as many addresses as it has. Refused while a kill switch covers the decoy.",
            )
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .body::<exposure::RotateDecoy>()
            .ok::<exposure::DecoyRotation>(
                200,
                "The rotating decoy, its previous placement and the publication.",
            )
            .etag()
            .errors(&[
                ErrorCode::ApprovalRequired,
                ErrorCode::Conflict,
                ErrorCode::PolicyViolation,
            ]),
        exposure::rotate,
    );
}

// ---------------------------------------------------------------------------------------------
// Campaign templates

fn campaign_template_routes(r: &mut Registrar) {
    let tid = "Template name.";
    r.add(
        Op::post("/api/v1/fleet/templates", "createCampaignTemplate", DEPLOY)
            .summary("Create a campaign template")
            .describe(
                "Nothing is deployed until the template is applied. Internet exposure in a \
                 template is an intention: applying it still needs one two-person \
                 `decoy.exposure` request per decoy.",
            )
            .body::<templates::CampaignTemplate>()
            .ok::<templates::CampaignTemplate>(201, "Created.")
            .etag()
            .errors(&[ErrorCode::AlreadyExists, ErrorCode::PolicyViolation]),
        templates::create,
    );
    r.add(
        Op::get(
            "/api/v1/fleet/templates/{id}",
            "getCampaignTemplate",
            READ,
        )
        .summary("Get a campaign template")
        .path_param::<String>("id", tid)
        .ok::<templates::CampaignTemplate>(200, "The template.")
        .etag(),
        templates::get,
    );
    r.add(
        Op::put(
            "/api/v1/fleet/templates/{id}",
            "replaceCampaignTemplate",
            DEPLOY,
        )
        .summary("Replace a campaign template")
        .describe("The name stays. Decoys already created from the template do not change.")
        .path_param::<String>("id", tid)
        .if_match()
        .body::<templates::CampaignTemplate>()
        .ok::<templates::CampaignTemplate>(200, "Replaced.")
        .etag()
        .error(ErrorCode::PolicyViolation),
        templates::replace,
    );
    r.add(
        Op::delete(
            "/api/v1/fleet/templates/{id}",
            "deleteCampaignTemplate",
            DEPLOY,
        )
        .summary("Delete a campaign template")
        .describe("Decoys already created from the template do not change.")
        .path_param::<String>("id", tid)
        .if_match()
        .no_content("Deleted."),
        templates::delete,
    );
}

// ---------------------------------------------------------------------------------------------
// Decoys

fn decoy_spec() -> ListSpec {
    ListSpec {
        fields: <Decoy as Resource>::fields,
        default_sort: "-updated_at",
    }
}

fn decoy_routes(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/decoys", "listDecoys", READ)
            .summary("List decoys")
            .list::<View<mirror::Decoy>, NoParams>(decoy_spec()),
        list_resources::<Decoy>,
    );
    r.add(
        Op::post("/api/v1/decoys", "createDecoy", DEPLOY)
            .summary("Create a decoy (draft, not internet-facing)")
            .describe(
                "A new decoy starts in `draft`, with an internal or lab exposure, deny-all egress \
                 and twin promotion off. Internet exposure, egress and twin policy change through \
                 a two-person request (`POST /api/v1/approvals`). The persona and every bound \
                 profile version must exist.",
            )
            .body::<mirror::Decoy>()
            .ok::<View<mirror::Decoy>>(201, "The decoy.")
            .etag()
            .errors(&[
                ErrorCode::AlreadyExists,
                ErrorCode::ApprovalRequired,
                ErrorCode::PolicyViolation,
            ]),
        create_decoy,
    );
    r.add(
        Op::get("/api/v1/decoys/{id}", "getDecoy", READ)
            .summary("Get a decoy")
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .ok::<View<mirror::Decoy>>(200, "The decoy.")
            .etag(),
        get_resource::<Decoy>,
    );
    r.add(
        Op::put("/api/v1/decoys/{id}", "replaceDecoy", DEPLOY)
            .summary("Replace a decoy")
            .describe(
                "Changes to internet exposure, egress policy, twin policy or recorded approvals \
                 are refused with `approval_required`; lifecycle changes go through \
                 `POST /api/v1/decoys/{id}/lifecycle`.",
            )
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .body::<mirror::Decoy>()
            .ok::<View<mirror::Decoy>>(200, "The decoy.")
            .etag()
            .errors(&[ErrorCode::ApprovalRequired, ErrorCode::PolicyViolation]),
        replace_decoy,
    );
    r.add(
        Op::post("/api/v1/decoys/{id}/lifecycle", "setDecoyLifecycle", DEPLOY)
            .summary("Deploy, pause, resume or retire a decoy")
            .describe(
                "Activation (also the end of a rotation) is refused while a kill switch covers \
                 the decoy, and with `policy_violation` while the world its persona claims has \
                 an error-level finding.",
            )
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .body::<LifecycleChange>()
            .ok::<View<mirror::Decoy>>(200, "The decoy.")
            .etag()
            .errors(&[ErrorCode::Conflict, ErrorCode::PolicyViolation]),
        set_lifecycle,
    );
    r.add(
        Op::delete("/api/v1/decoys/{id}", "deleteDecoy", DEPLOY)
            .summary("Delete a draft or retired decoy")
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .no_content("Deleted.")
            .error(ErrorCode::Conflict),
        delete_decoy,
    );
}

/// Target lifecycle state.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LifecycleChange {
    /// `active` (deploy or resume), `paused` or `retired`.
    pub state: LifecycleState,
}

async fn check_references(ctx: &Ctx, d: &Decoy) -> Result<(), ApiError> {
    if repo_of::<Persona>(ctx)?
        .get(&d.persona.to_string())
        .await?
        .is_none()
    {
        return Err(ApiError::invalid_field("persona", "no such persona"));
    }
    let versions = repo_of::<ProfileVersion>(ctx)?;
    for (i, b) in d.profiles.iter().enumerate() {
        match versions.get(&b.profile.to_string()).await? {
            Some(v) if v.value.spec.channel != model::ReleaseChannel::Withdrawn => {}
            Some(_) => {
                return Err(ApiError::invalid_field(
                    format!("profiles.{i}.profile"),
                    "this version is withdrawn",
                ));
            }
            None => {
                return Err(ApiError::invalid_field(
                    format!("profiles.{i}.profile"),
                    "no such profile version",
                ));
            }
        }
    }
    Ok(())
}

fn approval_required(kind: ApprovalKind, what: &str) -> ApiError {
    ApiError::new(ErrorCode::ApprovalRequired)
        .detail(format!(
            "{what} needs a second approver: POST /api/v1/approvals with kind `{}`",
            kind.as_str()
        ))
        .permission(kind.permission())
}

async fn create_decoy(ctx: Ctx, ApiJson(d): ApiJson<Decoy>) -> Result<Response, ApiError> {
    d.validate(&ctx)?;
    if d.lifecycle != LifecycleState::Draft {
        return Err(ApiError::invalid_field(
            "lifecycle",
            "a new decoy starts in `draft`",
        ));
    }
    if d.exposure.is_internet_facing() {
        return Err(approval_required(
            ApprovalKind::DecoyExposure,
            "internet exposure",
        ));
    }
    if d.egress != EgressPolicy::default() {
        return Err(approval_required(
            ApprovalKind::EgressPolicy,
            "an egress policy other than deny-all",
        ));
    }
    if d.twin_policy != TwinQualificationPolicy::default() {
        return Err(approval_required(
            ApprovalKind::TwinPolicy,
            "twin promotion",
        ));
    }
    if !d.approvals.is_empty() {
        return Err(ApiError::invalid_field(
            "approvals",
            "approvals are recorded by the approval flow",
        ));
    }
    check_references(&ctx, &d).await?;
    let key = d.key();
    let repo = repo_of::<Decoy>(&ctx)?;
    if repo.get(&key).await?.is_some() {
        return Err(ApiError::new(ErrorCode::AlreadyExists));
    }
    let stored = Stored {
        spec: d,
        meta: RecordMeta::new(ctx.now(), &ctx.principal().id),
    };
    ctx.audit_write(AuditEvent::object("decoy", &key).after(&stored))
        .await?;
    let v = repo.insert(&key, stored).await?;
    let out = View::of("decoy", &key, &v);
    Ok(tagged(StatusCode::CREATED, &out.meta.etag.clone(), &out))
}

async fn replace_decoy(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(d): ApiJson<Decoy>,
) -> Result<Response, ApiError> {
    let cur = load::<Decoy>(&ctx, &key).await?;
    if_match.check(&etag("decoy", &key, cur.revision))?;
    let old = &cur.value.spec;
    if d.key() != key {
        return Err(ApiError::invalid_field(
            "id",
            "the identifier cannot change",
        ));
    }
    d.validate(&ctx)?;
    if d.exposure != old.exposure && d.exposure.is_internet_facing() {
        return Err(approval_required(
            ApprovalKind::DecoyExposure,
            "internet exposure",
        ));
    }
    if d.egress != old.egress {
        return Err(approval_required(
            ApprovalKind::EgressPolicy,
            "an egress policy change",
        ));
    }
    if d.twin_policy != old.twin_policy {
        return Err(approval_required(
            ApprovalKind::TwinPolicy,
            "a twin policy change",
        ));
    }
    if d.approvals != old.approvals {
        return Err(ApiError::invalid_field(
            "approvals",
            "approvals are recorded by the approval flow",
        ));
    }
    if d.lifecycle != old.lifecycle {
        return Err(ApiError::invalid_field(
            "lifecycle",
            "use POST /api/v1/decoys/{id}/lifecycle",
        ));
    }
    check_references(&ctx, &d).await?;
    if d.persona != old.persona && exposure::deployed(d.lifecycle) {
        let persona = load::<Persona>(&ctx, &d.persona.to_string()).await?;
        crate::modules::world::ensure_deployable(&ctx, &[&persona.value.spec]).await?;
    }
    let mut next = Stored {
        spec: d,
        meta: cur.value.meta.clone(),
    };
    next.meta.touch(ctx.now(), &ctx.principal().id);
    ctx.audit_write(
        AuditEvent::object("decoy", &key)
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    let v = repo_of::<Decoy>(&ctx)?
        .update(&key, cur.revision, next)
        .await?;
    let out = View::of("decoy", &key, &v);
    Ok(tagged(StatusCode::OK, &out.meta.etag.clone(), &out))
}

async fn set_lifecycle(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(change): ApiJson<LifecycleChange>,
) -> Result<Response, ApiError> {
    let cur = load::<Decoy>(&ctx, &key).await?;
    if_match.check(&etag("decoy", &key, cur.revision))?;
    let from = cur.value.spec.lifecycle;
    let to = change.state;
    let allowed = match to {
        LifecycleState::Active => matches!(
            from,
            LifecycleState::Draft
                | LifecycleState::Approved
                | LifecycleState::Paused
                | LifecycleState::Rotating
        ),
        LifecycleState::Paused => from.is_exposed(),
        LifecycleState::Retired => from != LifecycleState::Retired,
        _ => false,
    };
    if !allowed {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "cannot go from `{}` to `{}`",
            from.as_str(),
            to.as_str()
        )));
    }
    if to == LifecycleState::Active
        && let Some(k) = state::switch_covering(&ctx, &cur.value.spec).await?
    {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail(format!("kill switch {} covers this decoy", k.id)));
    }
    if to == LifecycleState::Active {
        let persona = load::<Persona>(&ctx, &cur.value.spec.persona.to_string()).await?;
        crate::modules::world::ensure_deployable(&ctx, &[&persona.value.spec]).await?;
    }
    let mut next = cur.value.clone();
    next.spec.lifecycle = to;
    next.meta.touch(ctx.now(), &ctx.principal().id);
    ctx.audit_write(
        AuditEvent::object("decoy", &key)
            .before(&cur.value)
            .after(&next)
            .detail(json!({"from": from.as_str(), "to": to.as_str()})),
    )
    .await?;
    let v = repo_of::<Decoy>(&ctx)?
        .update(&key, cur.revision, next)
        .await?;
    let out = View::of("decoy", &key, &v);
    Ok(tagged(StatusCode::OK, &out.meta.etag.clone(), &out))
}

async fn delete_decoy(
    ctx: Ctx,
    if_match: IfMatch,
    path: ApiPath<String>,
) -> Result<Response, ApiError> {
    let cur = load::<Decoy>(&ctx, &path.0).await?;
    if !matches!(
        cur.value.spec.lifecycle,
        LifecycleState::Draft | LifecycleState::Retired
    ) {
        return Err(
            ApiError::new(ErrorCode::Conflict).detail("retire the decoy before deleting it")
        );
    }
    delete_resource::<Decoy>(ctx, if_match, path).await
}

/// A persona-checker finding.
#[derive(Serialize, JsonSchema)]
pub struct PersonaFinding {
    /// Code.
    pub code: String,
    /// `error` or `warning`.
    pub severity: String,
    /// Dotted path.
    pub path: String,
    /// Message.
    pub message: String,
}

async fn check_persona(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
) -> Result<Json<Vec<PersonaFinding>>, ApiError> {
    let p = load::<Persona>(&ctx, &key).await?;
    let findings = rsh_core::persona::check(&p.value.spec, ctx.now());
    let out = findings
        .into_iter()
        .map(|f| {
            let v = serde_json::to_value(&f).unwrap_or_default();
            let s = |k: &str| {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_owned()
            };
            PersonaFinding {
                code: s("code"),
                severity: s("severity"),
                path: s("path"),
                message: s("message"),
            }
        })
        .collect();
    Ok(Json(out))
}

// ---------------------------------------------------------------------------------------------
// Node credentials

/// Request for a node credential.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct NewNodeCredential {
    /// Lifetime in days (default and maximum from configuration).
    #[serde(default)]
    pub ttl_days: Option<u32>,
}

/// A node credential, shown once.
#[derive(Serialize, JsonSchema)]
pub struct IssuedNodeCredential {
    /// Identifier.
    pub id: NodeCredentialId,
    /// Node.
    pub node: NodeRef,
    /// The bearer token. Shown once; store it on the node.
    pub token: String,
    /// Expiry.
    pub expires_at: Timestamp,
    /// The credential this one replaces (rotation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<NodeCredentialId>,
}

/// Longest overlap of a rotated credential with its replacement.
pub const MAX_ROTATION_OVERLAP: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);
/// Default overlap: time for the node to install the new token.
pub const DEFAULT_ROTATION_OVERLAP: std::time::Duration = std::time::Duration::from_secs(3600);

/// Request to rotate a node credential.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct RotateNodeCredential {
    /// Lifetime of the new credential in days (default and maximum from configuration).
    #[serde(default)]
    pub ttl_days: Option<u32>,
    /// How long the old credential keeps working, in seconds (default 3600, at most 7 days;
    /// 0 revokes it at once).
    #[serde(default)]
    pub overlap_seconds: Option<u64>,
}

/// A node credential as listed (never the secret).
#[derive(Serialize, JsonSchema)]
pub struct NodeCredentialView {
    /// Identifier.
    pub id: NodeCredentialId,
    /// Node.
    pub node: NodeRef,
    /// Creation time.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Revocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// The credential that replaced this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<NodeCredentialId>,
    /// Entity tag.
    pub etag: String,
}

fn credential_fields() -> &'static FieldSet {
    static SET: std::sync::LazyLock<FieldSet> = std::sync::LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .keyword("node_kind", "/node/kind", "`sensor` or `farm_node`.")
            .keyword("sensor_id", "/node/sensor_id", "Sensor.")
            .keyword("farm_node", "/node/name", "Farm node.")
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .date("revoked_at", "/revoked_at", "Revocation.")
            .build()
    });
    &SET
}

fn credential_routes(r: &mut Registrar) {
    r.repository::<NodeCredentialRecord>("node_credential_record", 10_000);
    r.add(
        Op::post(
            "/api/v1/sensors/{id}/credentials",
            "issueSensorCredential",
            DEPLOY,
        )
        .summary("Issue a node credential for a sensor (shown once)")
        .path_param::<rsh_core::SensorId>("id", "Sensor identifier.")
        .body::<NewNodeCredential>()
        .ok::<IssuedNodeCredential>(201, "The credential, with its token."),
        issue_sensor_credential,
    );
    r.add(
        Op::post(
            "/api/v1/farm-nodes/{id}/credentials",
            "issueFarmNodeCredential",
            DEPLOY,
        )
        .summary("Issue a node credential for a farm node (shown once)")
        .path_param::<String>("id", "Farm node name.")
        .body::<NewNodeCredential>()
        .ok::<IssuedNodeCredential>(201, "The credential, with its token."),
        issue_farm_credential,
    );
    r.add(
        Op::get("/api/v1/node-credentials", "listNodeCredentials", DEPLOY)
            .summary("List node credentials (never their secrets)")
            .list::<NodeCredentialView, NoParams>(ListSpec {
                fields: credential_fields,
                default_sort: "-created_at",
            }),
        list_credentials,
    );
    r.add(
        Op::delete(
            "/api/v1/node-credentials/{id}",
            "revokeNodeCredential",
            DEPLOY,
        )
        .summary("Revoke a node credential")
        .path_param::<NodeCredentialId>("id", "Credential identifier.")
        .if_match()
        .no_content("Revoked."),
        revoke_credential,
    );
    r.add(
        Op::post(
            "/api/v1/node-credentials/{id}/rotate",
            "rotateNodeCredential",
            DEPLOY,
        )
        .summary("Rotate a node credential: a new token for the same node (shown once)")
        .describe(
            "The old credential keeps working for `overlap_seconds` (default one hour, at most \
             seven days; 0 revokes it at once) so the node can install the new token, then \
             expires. A credential rotates once; a revoked or expired one cannot rotate. Nodes \
             cannot rotate their own credential.",
        )
        .path_param::<NodeCredentialId>("id", "Credential identifier.")
        .if_match()
        .body::<RotateNodeCredential>()
        .ok::<IssuedNodeCredential>(201, "The new credential, with its token.")
        .error(ErrorCode::Conflict),
        rotate_credential,
    );
}

fn cred_view(id: &str, revision: u64, c: NodeCredentialRecord) -> NodeCredentialView {
    NodeCredentialView {
        etag: etag("node_credential", id, revision),
        id: c.id,
        node: c.node,
        created_at: c.created_at,
        created_by: c.created_by,
        expires_at: c.expires_at,
        last_used_at: c.last_used_at,
        revoked_at: c.revoked_at,
        replaced_by: c.replaced_by,
    }
}

fn credential_ttl(ctx: &Ctx, ttl_days: Option<u32>) -> Result<std::time::Duration, ApiError> {
    let max = ctx.config().node_credential_max_lifetime;
    let ttl = ttl_days
        .map(|d| std::time::Duration::from_secs(u64::from(d).saturating_mul(86_400)))
        .unwrap_or(max);
    if ttl.is_zero() || ttl > max {
        return Err(ApiError::invalid_field(
            "ttl_days",
            format!("1 to {} days", max.as_secs() / 86_400),
        ));
    }
    Ok(ttl)
}

/// A new credential record for `node` and its secret.
fn new_credential(
    ctx: &Ctx,
    node: NodeRef,
    ttl: std::time::Duration,
) -> Result<(NodeCredentialRecord, String), ApiError> {
    let secret = new_secret(ctx.env());
    let now = ctx.now();
    let rec = NodeCredentialRecord {
        id: NodeCredentialId::generate(ctx.env()),
        node,
        secret_sha256: hash_secret(&secret),
        created_at: now,
        created_by: ctx.principal().id.clone(),
        expires_at: now.checked_add(ttl).ok_or_else(ApiError::internal)?,
        last_used_at: None,
        revoked_at: None,
        replaced_by: None,
    };
    Ok((rec, secret))
}

async fn rotate_credential(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<NodeCredentialId>,
    ApiJson(body): ApiJson<RotateNodeCredential>,
) -> Result<Response, ApiError> {
    let repo = ctx.port::<dyn Repository<NodeCredentialRecord>>()?;
    let key = id.to_string();
    let cur = repo
        .get(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("node credential"))?;
    if_match.check(&etag("node_credential", &key, cur.revision))?;
    let now = ctx.now();
    let old = &cur.value;
    if old.revoked_at.is_some() || now >= old.expires_at || old.replaced_by.is_some() {
        return Err(ApiError::new(ErrorCode::Conflict).detail(
            "only a live credential that was not rotated yet rotates; issue a new one",
        ));
    }
    let overlap = body
        .overlap_seconds
        .map_or(DEFAULT_ROTATION_OVERLAP, std::time::Duration::from_secs);
    if overlap > MAX_ROTATION_OVERLAP {
        return Err(ApiError::invalid_field(
            "overlap_seconds",
            format!("0 to {}", MAX_ROTATION_OVERLAP.as_secs()),
        ));
    }
    let ttl = credential_ttl(&ctx, body.ttl_days)?;
    let (rec, secret) = new_credential(&ctx, old.node.clone(), ttl)?;
    let new_id = rec.id;
    let mut prev = old.clone();
    prev.replaced_by = Some(new_id);
    if overlap.is_zero() {
        prev.revoked_at = Some(now);
    } else {
        let until = now.checked_add(overlap).ok_or_else(ApiError::internal)?;
        prev.expires_at = prev.expires_at.min(until);
    }
    // The old credential first: of two concurrent rotations, one only gets past this point.
    ctx.audit_write(
        AuditEvent::object("node_credential", id)
            .action("node_credential.supersede")
            .detail(json!({
                "node": prev.node.label(),
                "replaced_by": new_id,
                "expires_at": prev.expires_at,
                "revoked": prev.revoked_at.is_some(),
            })),
    )
    .await?;
    match repo.update(&key, cur.revision, prev).await {
        Ok(_) => {}
        Err(StoreError::Conflict { .. }) => {
            return Err(ApiError::new(ErrorCode::Conflict)
                .detail("the credential changed meanwhile; read it again"));
        }
        Err(e) => return Err(e.into()),
    }
    ctx.audit_write(
        AuditEvent::object("node_credential", new_id)
            .action("node_credential.rotate")
            .detail(json!({"node": rec.node.label(), "replaces": id, "expires_at": rec.expires_at})),
    )
    .await?;
    let out = IssuedNodeCredential {
        id: new_id,
        node: rec.node.clone(),
        token: format_token(NODE_TOKEN_PREFIX, &new_id.to_string(), &secret),
        expires_at: rec.expires_at,
        replaces: Some(id),
    };
    repo.insert(&new_id.to_string(), rec).await?;
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn issue(ctx: &Ctx, node: NodeRef, body: NewNodeCredential) -> Result<Response, ApiError> {
    let ttl = credential_ttl(ctx, body.ttl_days)?;
    let (rec, secret) = new_credential(ctx, node.clone(), ttl)?;
    let id = rec.id;
    ctx.audit_write(
        AuditEvent::object("node_credential", id)
            .detail(json!({"node": node.label(), "expires_at": rec.expires_at})),
    )
    .await?;
    let expires_at = rec.expires_at;
    ctx.port::<dyn Repository<NodeCredentialRecord>>()?
        .insert(&id.to_string(), rec)
        .await?;
    let out = IssuedNodeCredential {
        id,
        node,
        token: format_token(NODE_TOKEN_PREFIX, &id.to_string(), &secret),
        expires_at,
        replaces: None,
    };
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn issue_sensor_credential(
    ctx: Ctx,
    ApiPath(id): ApiPath<rsh_core::SensorId>,
    ApiJson(body): ApiJson<NewNodeCredential>,
) -> Result<Response, ApiError> {
    load::<Sensor>(&ctx, &id.to_string()).await?;
    issue(&ctx, NodeRef::Sensor { sensor_id: id }, body).await
}

async fn issue_farm_credential(
    ctx: Ctx,
    ApiPath(name): ApiPath<String>,
    ApiJson(body): ApiJson<NewNodeCredential>,
) -> Result<Response, ApiError> {
    load::<FarmNode>(&ctx, &name).await?;
    issue(&ctx, NodeRef::FarmNode { name }, body).await
}

async fn list_credentials(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = ctx.port::<dyn Repository<NodeCredentialRecord>>()?;
    let source = repo_source(repo, |id, v| cred_view(&id, v.revision, v.value));
    ctx.list(req, source).await
}

async fn revoke_credential(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<NodeCredentialId>,
) -> Result<Response, ApiError> {
    let repo = ctx.port::<dyn Repository<NodeCredentialRecord>>()?;
    let key = id.to_string();
    let cur = repo
        .get(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("node credential"))?;
    if_match.check(&etag("node_credential", &key, cur.revision))?;
    if cur.value.revoked_at.is_some() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mut next = cur.value.clone();
    next.revoked_at = Some(ctx.now());
    ctx.audit_write(AuditEvent::object("node_credential", id).detail(json!({"node": next.node.label()})))
        .await?;
    repo.update(&key, cur.revision, next).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------------------------
// Desired state and node pull

/// Preview of the desired state.
#[derive(Serialize, JsonSchema)]
pub struct DesiredStatePreview {
    /// The state the stores describe now.
    #[schemars(with = "mirror::DesiredState")]
    pub state: rsh_core::fleet::DesiredState,
    /// Validation findings (publication is refused while any remain).
    pub findings: Vec<FleetFinding>,
    /// Currently published generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_generation: Option<u64>,
}

fn desired_state_routes(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/desired-state/preview", "previewDesiredState", READ)
            .summary("Assemble and validate the desired state without publishing")
            .ok::<DesiredStatePreview>(200, "The state and its findings."),
        preview,
    );
    r.add(
        Op::get("/api/v1/desired-state", "getPublishedDesiredState", READ)
            .summary("The currently published desired state")
            .ok::<PublicationSummary>(200, "Generation, issuer, key and audiences.")
            .error(ErrorCode::NotFound),
        published,
    );
    r.add(
        Op::post(
            "/api/v1/desired-state/publish",
            "publishDesiredState",
            DEPLOY,
        )
        .summary("Validate, version, sign and publish the desired state")
        .describe(
            "Refused with `policy_violation` (each finding in `errors`) when the state does \
                 not validate, or when the world claimed by a deployed decoy's persona has an \
                 error-level finding. Each sensor group receives a document with its own decoys \
                 and sensors; farm nodes receive the complete state.",
        )
        .ok::<PublicationSummary>(201, "The new publication.")
        .error(ErrorCode::PolicyViolation),
        publish,
    );
    r.add(
        Op::get(
            "/api/v1/nodes/desired-state",
            "pullDesiredState",
            Access::Node,
        )
        .summary("Node pull: the signed desired state for the calling node")
        .describe("Supports `If-None-Match` with the returned `ETag` (304 when unchanged).")
        .header_param::<String>("If-None-Match", false, "ETag of the copy the node holds.")
        .ok::<mirror::SignedDocument>(200, "The signed document (`rshoney.desired-state.v1`).")
        .etag()
        .empty(304, "Not modified: the node's copy is current.")
        .error(ErrorCode::NotFound),
        pull_desired,
    );
    r.add(
        Op::get(
            "/api/v1/nodes/kill-switches",
            "pullKillSwitches",
            Access::Node,
        )
        .summary("Node pull: the signed list of engaged kill switches")
        .header_param::<String>("If-None-Match", false, "ETag of the copy the node holds.")
        .ok::<mirror::SignedDocument>(200, "The signed document (`rshoney.kill-switches.v1`).")
        .etag()
        .empty(304, "Not modified: the node's copy is current.")
        .error(ErrorCode::NotFound),
        pull_kill,
    );
}

async fn preview(ctx: Ctx) -> Result<Json<DesiredStatePreview>, ApiError> {
    let s = state::assemble(&ctx).await?;
    let findings = state::findings(&s, ctx.now());
    let published_generation = ctx
        .port::<dyn Repository<Published>>()?
        .get(state::DESIRED_KEY)
        .await?
        .map(|p| p.value.generation);
    Ok(Json(DesiredStatePreview {
        state: s,
        findings,
        published_generation,
    }))
}

async fn published(ctx: Ctx) -> Result<Json<PublicationSummary>, ApiError> {
    let p = ctx
        .port::<dyn Repository<Published>>()?
        .get(state::DESIRED_KEY)
        .await?
        .ok_or_else(|| ApiError::not_found("published desired state"))?;
    Ok(Json(PublicationSummary::of(&p.value)))
}

async fn publish(ctx: Ctx) -> Result<Response, ApiError> {
    // A world never contains a real person or domain: no deployed decoy's world may have an
    // error-level finding. (Kill-switch republication skips this: it only ever withdraws.)
    let deployed = state::assemble(&ctx).await?.decoys;
    exposure::ensure_worlds(&ctx, &deployed).await?;
    let p = state::publish(&ctx).await?;
    Ok((StatusCode::CREATED, Json(PublicationSummary::of(&p))).into_response())
}

fn doc_response(headers: &HeaderMap, doc: &rsh_core::fleet::signing::SignedDocument) -> Response {
    let tag = format!(
        "\"{}\"",
        &Sha256Digest::of(doc.signature.as_bytes()).to_hex()[..32]
    );
    let unchanged = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == tag));
    let mut resp = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        Json(doc).into_response()
    };
    if let Ok(v) = HeaderValue::from_str(&tag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    resp
}

async fn node_audience(ctx: &Ctx) -> Result<String, ApiError> {
    match &ctx.principal().node {
        Some(NodeRef::Sensor { sensor_id }) => {
            let s = load::<Sensor>(ctx, &sensor_id.to_string())
                .await
                .map_err(|_| ApiError::not_found("sensor"))?;
            Ok(format!("group:{}", s.value.spec.group))
        }
        Some(NodeRef::FarmNode { .. }) => Ok("farm".into()),
        None => Err(ApiError::new(ErrorCode::Forbidden)),
    }
}

async fn pull_desired(ctx: Ctx, headers: HeaderMap) -> Result<Response, ApiError> {
    let audience = node_audience(&ctx).await?;
    let doc = state::node_document(&ctx, state::DESIRED_KEY, &audience).await?;
    Ok(doc_response(&headers, &doc))
}

async fn pull_kill(ctx: Ctx, headers: HeaderMap) -> Result<Response, ApiError> {
    let doc = state::node_document(&ctx, state::KILL_KEY, "all").await?;
    Ok(doc_response(&headers, &doc))
}

// ---------------------------------------------------------------------------------------------
// Kill switches

fn kill_switch_routes(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/kill-switches", "listKillSwitches", READ)
            .summary("List kill switches")
            .list::<KillSwitch, NoParams>(ListSpec {
                fields: kill_switch_fields,
                default_sort: "-engaged_at",
            }),
        list_switches,
    );
    r.add(
        Op::post(
            "/api/v1/kill-switches",
            "engageKillSwitch",
            Access::Permission(Permission::KillSwitch),
        )
        .summary("Engage a kill switch")
        .describe(
            "Takes effect at once: decoys in scope are paused, sensors or farm nodes marked \
                 down, the signed kill-switch list and the desired state republished, and the \
                 notifier told. Releasing a switch needs a two-person request of kind \
                 `killswitch.release`.",
        )
        .body::<EngageKillSwitch>()
        .body_example(
            json!({"scope": "sensor_group", "target": "eu-west", "reason": "INC-2291 containment"}),
        )
        .ok::<KillSwitch>(201, "The engaged switch."),
        engage,
    );
    r.add(
        Op::get("/api/v1/kill-switches/{id}", "getKillSwitch", READ)
            .summary("Get a kill switch")
            .path_param::<KillSwitchId>("id", "Kill switch identifier.")
            .ok::<KillSwitch>(200, "The switch."),
        get_switch,
    );
}

async fn list_switches(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = ctx.port::<dyn Repository<KillSwitch>>()?;
    ctx.list(req, repo_source(repo, |_, v| v.value)).await
}

async fn engage(ctx: Ctx, ApiJson(body): ApiJson<EngageKillSwitch>) -> Result<Response, ApiError> {
    let v = state::engage(&ctx, body).await?;
    Ok((StatusCode::CREATED, Json(v.value)).into_response())
}

async fn get_switch(
    ctx: Ctx,
    ApiPath(id): ApiPath<KillSwitchId>,
) -> Result<Json<KillSwitch>, ApiError> {
    ctx.port::<dyn Repository<KillSwitch>>()?
        .get(&id.to_string())
        .await?
        .map(|v| Json(v.value))
        .ok_or_else(|| ApiError::not_found("kill switch"))
}
