//! Fleet (docs/05 §2.9): decoys, sensors, farm nodes, twin pools, personas, profile versions,
//! the signed desired state nodes pull, internet exposure through two-person approval, and kill
//! switches.

pub mod delivery;
pub mod exposure;
pub mod health;
mod holds;
mod leaving;
pub mod mirror;
pub mod model;
pub mod ranges;
mod retire;
pub mod state;
pub mod tags;
pub mod templates;

use std::sync::Arc;

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use rsh_core::fleet::catalogue::NodeReport;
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
    Resource, Stored, View, create_resource, crud, delete_resource, get_resource, list_resources,
    load, replace_resource, replace_stored, repo_of, repo_source, view,
};
use crate::modules::world;
use crate::store::{Repository, StoreError, Versioned};
use exposure::DecoyWritten;
use holds::Holds;
use model::FarmLeaving;
use model::{
    InternalRanges, KeepPaused, KillSwitch, KillSwitchNotifier, LocalSigner, MemoryNotifier,
    NodeKillReport, NodeRuntimeReport, PendingPublication, ProfileVersion, Published, Signer,
    kill_switch_fields,
};
use state::{EngageKillSwitch, FleetFinding, PENDING_COLLECTION, PublicationSummary};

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
    r.repository::<PendingPublication>(PENDING_COLLECTION, 4);
    r.repository::<KillSwitch>("kill_switch", 100_000);
    r.repository::<NodeKillReport>("kill_node_report", 10_000);
    r.repository::<NodeRuntimeReport>("node_runtime_report", 10_000);
    r.repository::<tags::HoneypotTag>("honeypot_tag", 10_000);
    r.repository::<FarmLeaving>(leaving::COLLECTION, 10_000);
    r.repository::<delivery::BundleRelease>("bundle_release", 100_000);
    r.repository::<delivery::NodeContent>("node_release_report", 10_000);
    r.port(|| Arc::new(delivery::BundleObjects::memory()));
    r.port(|| Arc::new(delivery::BundleLimits::default()));
    r.repository::<InternalRanges>("internal_ranges", 4);
    r.provide(Arc::new(state::FleetLocks::default()));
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
    sensor_routes(r);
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
    persona_routes(r);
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
    delivery_routes(r);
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
    honeypot_tag_routes(r);
    r.add(
        Op::post("/api/v1/decoys/{id}/rotate", "rotateDecoy", DEPLOY)
            .summary("Rotate a burned decoy to new addresses")
            .describe(
                "Moves the decoy to new addresses and a new persona and puts it in `rotating` \
                 (a paused decoy stays paused); `setDecoyLifecycle` with `active` ends the \
                 rotation. The change is checked against the world rules and the desired-state \
                 validation before anything is written, then carried to the nodes by a new \
                 signed desired state. Widening to an internet-facing class needs the \
                 two-person `decoy.exposure` request, and so does another sensor group for an \
                 internet-facing decoy; an internet-facing decoy rotates to at most as many \
                 addresses as it has. Refused while a kill switch covers the decoy.",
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
        Op::get("/api/v1/fleet/templates/{id}", "getCampaignTemplate", READ)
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
                ErrorCode::Conflict,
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
                 are refused with `approval_required`, and so is widening a decoy that stays \
                 internet-facing (an added address, profile, surface or vulnerability \
                 pack, or another sensor group: propose it with `decoy.exposure`). Lifecycle \
                 changes go through `POST /api/v1/decoys/{id}/lifecycle`. A deployed decoy's \
                 change is published to the nodes; `publication_error` says why it could not be.",
            )
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .body::<mirror::Decoy>()
            .ok::<DecoyWritten>(200, "The decoy and the publication.")
            .etag()
            .errors(&[
                ErrorCode::ApprovalRequired,
                ErrorCode::Conflict,
                ErrorCode::PolicyViolation,
            ]),
        replace_decoy,
    );
    r.add(
        Op::post("/api/v1/decoys/{id}/lifecycle", "setDecoyLifecycle", DEPLOY)
            .summary("Deploy, pause, resume or retire a decoy")
            .describe(
                "Activation (also the end of a rotation) is refused while a kill switch covers \
                 the decoy, and with `policy_violation` while the world its persona claims has \
                 an error-level finding. The change is published to the nodes; \
                 `publication_error` says why it could not be.",
            )
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .body::<LifecycleChange>()
            .ok::<DecoyWritten>(200, "The decoy and the publication.")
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

fn sensor_routes(r: &mut Registrar) {
    let read = Access::Permission(Permission::Read);
    r.add(
        Op::get("/api/v1/sensors", "listSensors", read)
            .summary("List sensors")
            .list::<View<mirror::Sensor>, NoParams>(ListSpec {
                fields: Sensor::fields,
                default_sort: "name",
            }),
        list_resources::<Sensor>,
    );
    r.add(
        Op::post("/api/v1/sensors", "createSensor", DEPLOY)
            .summary("Register a sensor")
            .describe("A tunnel key or address that an engaged kill switch holds is refused.")
            .body::<mirror::Sensor>()
            .ok::<View<mirror::Sensor>>(201, "Created.")
            .etag()
            .errors(&[
                ErrorCode::AlreadyExists,
                ErrorCode::PolicyViolation,
                ErrorCode::Conflict,
            ]),
        create_sensor,
    );
    r.add(
        Op::get("/api/v1/sensors/{id}", "getSensor", read)
            .summary("Get a sensor")
            .path_param::<String>("id", "Identifier.")
            .ok::<View<mirror::Sensor>>(200, "The resource.")
            .etag(),
        get_resource::<Sensor>,
    );
    r.add(
        Op::put("/api/v1/sensors/{id}", "replaceSensor", DEPLOY)
            .summary("Replace a sensor")
            .describe(
                "Published at once: a retired or downed sensor is told to stop. While an \
                 engaged kill switch covers the sensor, its tunnel key, addresses and group \
                 cannot change and it cannot be made active.",
            )
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .body::<mirror::Sensor>()
            .ok::<SensorWritten>(200, "Replaced.")
            .etag()
            .errors(&[
                ErrorCode::PolicyViolation,
                ErrorCode::ApprovalRequired,
                ErrorCode::Conflict,
            ]),
        replace_sensor,
    );
    r.add(
        Op::delete("/api/v1/sensors/{id}", "deleteSensor", DEPLOY)
            .summary("Delete a sensor")
            .describe(
                "Refused while an engaged kill switch covers the sensor. A deleted sensor \
                 that still holds a credential is told to stop before the credential is \
                 revoked.",
            )
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .no_content("Deleted.")
            .errors(&[
                ErrorCode::InUse,
                ErrorCode::Conflict,
                ErrorCode::Unavailable,
            ]),
        delete_sensor,
    );
}

/// A sensor after a write of its record, and the publication that carries it to the nodes.
#[derive(Serialize, JsonSchema)]
pub struct SensorWritten {
    /// The sensor.
    #[serde(flatten)]
    #[schemars(with = "View<mirror::Sensor>")]
    pub sensor: View<Sensor>,
    /// The signed desired state carrying the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationSummary>,
    /// Why the kill list or the desired state could not be published: nodes do not have the
    /// change yet. The next publication or node pull carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication_error: Option<String>,
}

async fn create_sensor(ctx: Ctx, ApiJson(spec): ApiJson<Sensor>) -> Result<Response, ApiError> {
    // No switch is engaged between the check and the write.
    let locks = ctx.port::<state::FleetLocks>()?;
    let _ordered = locks.switches.lock().await;
    Holds::load(&ctx).await?.check_sensor(None, &spec)?;
    create_resource::<Sensor>(ctx, ApiJson(spec)).await
}

/// A sensor change is flagged before the write, and again once it is stored (a publication
/// that ended in between cleared the first flag): the kill list is signed first, and a request
/// cut off there would otherwise publish nothing.
async fn announce_sensors(ctx: &Ctx) {
    state::announce(ctx, "a sensor changed").await;
}

/// Publishes a change of the sensors: the kill list first, which names the retired ones.
async fn publish_sensors(ctx: &Ctx) -> (Option<PublicationSummary>, Option<String>) {
    let list = state::publish_kill_switches(ctx, None)
        .await
        .err()
        .map(|e| format!("kill list: {e}"));
    let (publication, desired) = exposure::publish(ctx).await;
    let error = list
        .into_iter()
        .chain(desired)
        .collect::<Vec<_>>()
        .join("; ");
    (publication, (!error.is_empty()).then_some(error))
}

async fn replace_sensor(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(spec): ApiJson<Sensor>,
) -> Result<Response, ApiError> {
    let locks = ctx.port::<state::FleetLocks>()?;
    {
        let _ordered = locks.switches.lock().await;
        let current = load::<Sensor>(&ctx, &key).await?;
        Holds::load(&ctx)
            .await?
            .check_sensor(Some(&current.value.spec), &spec)?;
        announce_sensors(&ctx).await;
        replace_resource::<Sensor>(ctx.clone(), if_match, ApiPath(key.clone()), ApiJson(spec))
            .await?;
        announce_sensors(&ctx).await;
    }
    let (publication, publication_error) = publish_sensors(&ctx).await;
    let v = load::<Sensor>(&ctx, &key).await?;
    let sensor = View::of("sensor", &key, &v);
    let tag = sensor.meta.etag.clone();
    Ok(tagged(
        StatusCode::OK,
        &tag,
        &SensorWritten {
            sensor,
            publication,
            publication_error,
        },
    ))
}

async fn delete_sensor(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
) -> Result<Response, ApiError> {
    let locks = ctx.port::<state::FleetLocks>()?;
    let response = {
        let _ordered = locks.switches.lock().await;
        let current = load::<Sensor>(&ctx, &key).await?;
        Holds::load(&ctx)
            .await?
            .check_delete_sensor(&current.value.spec)?;
        announce_sensors(&ctx).await;
        let response = delete_resource::<Sensor>(ctx.clone(), if_match, ApiPath(key)).await?;
        announce_sensors(&ctx).await;
        response
    };
    match publish_sensors(&ctx).await.1 {
        None => Ok(response),
        Some(e) => Err(ApiError::unavailable().detail(crate::error::clip(
            &format!("the sensor is deleted, but nodes do not know it yet: {e}"),
            1000,
        ))),
    }
}

pub(super) async fn check_references(ctx: &Ctx, d: &Decoy) -> Result<(), ApiError> {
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
    let locks = ctx.port::<state::FleetLocks>()?;
    let _ordered = locks.switches.lock().await;
    Holds::load(&ctx).await?.check_decoy(None, &d)?;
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
    if exposure::needs_exposure_approval(old, &d, &ranges::internal_ranges(&ctx).await?) {
        return Err(approval_required(
            ApprovalKind::DecoyExposure,
            "widening an internet-facing decoy",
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
    let locks = ctx.port::<state::FleetLocks>()?;
    let ordered = locks.switches.lock().await;
    Holds::load(&ctx).await?.check_decoy(Some(old), &d)?;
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
    let reaches_nodes = exposure::deployed(old.lifecycle);
    let v = repo_of::<Decoy>(&ctx)?
        .update(&key, cur.revision, next)
        .await?;
    drop(ordered);
    written(&ctx, &key, &v, reaches_nodes).await
}

/// Answers a write of a decoy's record, publishing it when the nodes have or get the decoy.
async fn written(
    ctx: &Ctx,
    key: &str,
    v: &Versioned<Stored<Decoy>>,
    reaches_nodes: bool,
) -> Result<Response, ApiError> {
    let (publication, mut publication_error) = if reaches_nodes {
        exposure::publish(ctx).await
    } else {
        (None, None)
    };
    if publication_error.is_none() {
        publication_error = publication.as_ref().and_then(|p| p.why_left_out(key));
    }
    let decoy = View::of("decoy", key, v);
    let tag = decoy.meta.etag.clone();
    Ok(tagged(
        StatusCode::OK,
        &tag,
        &DecoyWritten {
            decoy,
            publication,
            publication_error,
        },
    ))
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
    // A switch engaged while this runs waits for the write, then stops the decoy again.
    let locks = ctx.port::<state::FleetLocks>()?;
    let ordered = locks.switches.lock().await;
    if to == LifecycleState::Active
        && let Some(k) = state::switch_covering(&ctx, &cur.value.spec).await?
    {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail(format!("kill switch {} covers this decoy", k.id)));
    }
    if to == LifecycleState::Active {
        let d = &cur.value.spec;
        let internal = ranges::internal_ranges(&ctx).await?;
        if d.is_internet_facing(&internal)
            && d.approvers(rsh_core::fleet::ApprovalScope::Exposure).len() < 2
        {
            let what = match d.public_address(&internal) {
                Some(a) => format!(
                    "a decoy on {a}, which is not an internal address (file the request with \
                     an internet-facing exposure class),"
                ),
                None => "an internet-facing decoy".to_owned(),
            };
            return Err(approval_required(ApprovalKind::DecoyExposure, &what));
        }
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
    drop(ordered);
    let reaches_nodes = exposure::deployed(from) || exposure::deployed(to);
    written(&ctx, &key, &v, reaches_nodes).await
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
    let locks = ctx.port::<state::FleetLocks>()?;
    let _ordered = locks.switches.lock().await;
    Holds::load(&ctx)
        .await?
        .check_delete_decoy(&cur.value.spec)?;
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
        .describe(
            "Immediate, for a node that is dead or in other hands. A node that still runs is \
             then refused: it receives no switch and no change any more, keeps serving what it \
             holds, and stops everything only when its last kill list is 24 h old (sooner if \
             its own settings say so). Stop it on the machine. To remove a node that runs, \
             delete or retire it instead: it is told to stop and revoked once it says it did.",
        )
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
             expires. A credential rotates once; a revoked or expired one cannot rotate, nor one \
             of a removed node that is still to stop. Nodes cannot rotate their own credential.",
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
    if leaving::holds(&ctx, id).await? {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("the node was removed and is being told to stop; revoke the credential"));
    }
    if old.revoked_at.is_some() || now >= old.expires_at || old.replaced_by.is_some() {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("only a live credential that was not rotated yet rotates; issue a new one"));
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
            .detail(
                json!({"node": rec.node.label(), "replaces": id, "expires_at": rec.expires_at}),
            ),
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
    let event = |detail| AuditEvent::object("node_credential", id).detail(detail);
    let node = cur.value.node.label();
    if cur.value.revoked_at.is_some() {
        // Asked again (the first answer was lost): recorded like any revoke, nothing changes.
        ctx.audit_write(event(json!({"node": node, "already_revoked": true})))
            .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mut next = cur.value.clone();
    next.revoked_at = Some(ctx.now());
    ctx.audit_write(event(json!({"node": node}))).await?;
    // A removed node's machine stays listed until a day after it was last heard ([`leaving`]).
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

/// The persona resource: the shared CRUD routes, with a replacement that reaches the nodes.
fn persona_routes(r: &mut Registrar) {
    const BASE: &str = "/api/v1/personas";
    const ITEM: &str = "/api/v1/personas/{id}";
    const WRITE: Access = Access::Permission(Permission::DeceptionManage);
    r.add(
        Op::get(BASE, "listPersonas", READ)
            .summary("List personas")
            .list::<View<Persona>, NoParams>(ListSpec {
                fields: Persona::fields,
                default_sort: "persona",
            }),
        list_resources::<Persona>,
    );
    r.add(
        Op::post(BASE, "createPersona", WRITE)
            .summary("Create a persona")
            .describe(Persona::WRITE_NOTE)
            .body::<Persona>()
            .ok::<View<Persona>>(201, "Created.")
            .etag()
            .errors(&[ErrorCode::AlreadyExists, ErrorCode::PolicyViolation]),
        create_resource::<Persona>,
    );
    r.add(
        Op::get(ITEM, "getPersona", READ)
            .summary("Get a persona")
            .path_param::<String>("id", "Identifier.")
            .ok::<View<Persona>>(200, "The resource.")
            .etag(),
        get_resource::<Persona>,
    );
    r.add(
        Op::put(ITEM, "replacePersona", WRITE)
            .summary("Replace a persona")
            .describe(Persona::WRITE_NOTE)
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .body::<Persona>()
            .ok::<PersonaWritten>(200, "Replaced.")
            .etag()
            .errors(&[ErrorCode::PolicyViolation, ErrorCode::ApprovalRequired]),
        replace_persona,
    );
    r.add(
        Op::delete(ITEM, "deletePersona", WRITE)
            .summary("Delete a persona")
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .no_content("Deleted.")
            .error(ErrorCode::InUse),
        delete_resource::<Persona>,
    );
}

/// A persona after a replacement, and the publication that carries it to the nodes.
#[derive(Debug, Serialize, JsonSchema)]
struct PersonaWritten {
    /// The persona.
    #[serde(flatten)]
    persona: View<Persona>,
    /// The publication carrying the change (absent when no deployed decoy uses the persona).
    #[serde(skip_serializing_if = "Option::is_none")]
    publication: Option<PublicationSummary>,
    /// Why the nodes do not have the change. A publication that failed is tried again.
    #[serde(skip_serializing_if = "Option::is_none")]
    publication_error: Option<String>,
}

/// The deployed decoys that use persona `key`.
async fn decoys_using(ctx: &Ctx, key: &str) -> Result<Vec<String>, ApiError> {
    Ok(repo_of::<Decoy>(ctx)?
        .scan(100_000)
        .await?
        .into_iter()
        .filter(|(_, d)| {
            exposure::deployed(d.value.spec.lifecycle) && d.value.spec.persona.to_string() == key
        })
        .map(|(id, _)| id)
        .collect())
}

/// A persona that deployed decoys use reaches the nodes with the next publication, so the
/// world rules of a publication are checked before the write, and the publication follows it.
async fn replace_persona(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(spec): ApiJson<Persona>,
) -> Result<Response, ApiError> {
    let checked = !decoys_using(&ctx, &key).await?.is_empty();
    // Flagged only once the new world was checked: the flag alone gets it published.
    let announce = || state::announce(&ctx, "the persona of a deployed decoy changed");
    if checked {
        world::ensure_deployable(&ctx, &[&spec]).await?;
        announce().await;
    }
    let stored = replace_stored::<Persona>(&ctx, if_match, &key, spec).await?;
    if checked {
        announce().await;
    }
    // Asked again after the write: a decoy put in service meanwhile gets this persona too.
    let used = decoys_using(&ctx, &key).await?;
    let (mut publication, mut publication_error) = (None, None);
    if !used.is_empty() {
        let allowed = if checked {
            Ok(())
        } else {
            world::ensure_deployable(&ctx, &[&stored.value.spec]).await
        };
        match allowed {
            Ok(()) => (publication, publication_error) = exposure::publish(&ctx).await,
            Err(e) => publication_error = Some(e.to_string()),
        }
    }
    if let Some(p) = &publication {
        publication_error = if p.stale_catalogues.is_empty() {
            used.iter().find_map(|id| p.why_left_out(id))
        } else {
            Some(format!(
                "the node catalogue of {} could not be built; it is tried again",
                p.stale_catalogues.join(", ")
            ))
        };
    }
    let persona = view::<Persona>(&ctx, &key, &stored);
    let tag = persona.meta.etag.clone();
    Ok(tagged(
        StatusCode::OK,
        &tag,
        &PersonaWritten {
            persona,
            publication,
            publication_error,
        },
    ))
}

fn delivery_routes(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/nodes/catalogue", "pullNodeCatalogue", Access::Node)
            .summary("Node pull: the signed catalogue of what the desired state refers to")
            .describe(
                "Farm nodes only. It names personas and profile releases by content hash, with \
                 the generation of the desired state published with it and, as `audience`, the \
                 node it is for. A removed node that has not stopped gets an empty one. \
                 Supports `If-None-Match` with the returned `ETag`.",
            )
            .header_param::<String>("If-None-Match", false, "ETag of the copy the node holds.")
            .ok::<mirror::SignedDocument>(200, "The signed document (`rshoney.node-catalogue.v1`).")
            .etag()
            .empty(304, "Not modified: the node's copy is current.")
            .error(ErrorCode::NotFound),
        delivery::pull_catalogue,
    );
    r.add(
        Op::get(
            "/api/v1/nodes/objects/{sha256}",
            "pullNodeObject",
            Access::Node,
        )
        .summary("Node pull: one object the catalogue names")
        .describe(
            "Farm nodes only: the JSON of a persona, or a file of a profile release, by the \
             SHA-256 of its bytes. Only objects of the published catalogue are served, and \
             none to a removed node.",
        )
        .path_param::<String>("sha256", "SHA-256 of the object, lower-case hex.")
        .ok_media(200, "application/octet-stream", None, "The bytes.")
        .error(ErrorCode::NotFound),
        delivery::pull_object,
    );
    r.add(
        Op::post("/api/v1/nodes/report", "reportNodeContent", Access::Node)
            .may_record_nothing()
            .counts_refusals()
            .summary("Node report: the releases a farm node runs and what it could not get")
            .describe(
                "Farm nodes only. Codes, identifiers and hashes; no free text. A report that \
                 differs from the node's last one is audited (`nodes.content.report`), at most \
                 once a minute for one node: the next record counts the changes between. The \
                 report of a removed node is what lets its credential be revoked.",
            )
            .body::<NodeReport>()
            .no_content("Recorded."),
        delivery::post_report,
    );
    r.add(
        Op::put(
            "/api/v1/profile-versions/{id}/bundle",
            "uploadProfileBundle",
            Access::Permission(Permission::DeceptionManage),
        )
        .summary("Upload the bundle of a registered profile version")
        .describe(
            "The files of the bundle, base64, by their path inside it. `manifest.yaml` must be \
             the registered `bundle_sha256`. Farm nodes get it through the catalogue once the \
             version is on `canary` or `fleet`; a `development` one goes only to a farm node \
             whose `rsh.development-releases` label gives the reason, a `withdrawn` one to none. \
             A node refuses a bundle without a signature by a key it pins unless \
             `require_bundle_signature` is off, checks the gate result only with \
             `require_gate_pass`, and runs handler modules only from a bundle whose signature \
             verified.",
        )
        .path_param::<String>("id", "`name@version`.")
        .body::<delivery::BundleUpload>()
        .ok::<delivery::BundleUploaded>(200, "Stored.")
        .errors(&[ErrorCode::PolicyViolation]),
        delivery::upload_bundle,
    );
}

fn honeypot_tag_routes(r: &mut Registrar) {
    /// Recording what was seen: analysts and those who run the decoys.
    const RECORD: Access = Access::AnyOf(&[Permission::CasesWrite, Permission::DeployInternal]);
    r.add(
        Op::get("/api/v1/fleet/honeypot-tags", "listHoneypotTags", READ)
            .summary("Findings that a decoy is publicly tagged as a honeypot")
            .list::<tags::HoneypotTagView, NoParams>(ListSpec {
                fields: tags::fields,
                default_sort: "-observed_at",
            }),
        tags::list,
    );
    r.add(
        Op::post("/api/v1/fleet/honeypot-tags", "recordHoneypotTag", RECORD)
            .summary("Record that a decoy is publicly tagged as a honeypot")
            .describe(
                "What an analyst saw: who calls the decoy a honeypot and when. The fleet health \
                 marks the decoy `burned` and advises to rotate it while the finding stands, \
                 which is while the decoy still has the address and nobody cleared it. Nothing \
                 is looked up anywhere: the platform sends no address of a decoy to an outside \
                 service. A standing finding that says the same is refreshed, not doubled.",
            )
            .body::<tags::RecordHoneypotTag>()
            .ok::<tags::HoneypotTagView>(201, "The finding.")
            .error(ErrorCode::NotFound),
        tags::record,
    );
    r.add(
        Op::post(
            "/api/v1/fleet/honeypot-tags/import",
            "importHoneypotTags",
            RECORD,
        )
        .summary("Import findings by address")
        .describe(
            "What a tool saw elsewhere (a search of its own, a shared list): at most 1000 \
             findings, each recorded for the decoys that have the address now. Addresses no \
             decoy has are listed back.",
        )
        .body::<tags::ImportHoneypotTags>()
        .ok::<tags::HoneypotTagImport>(200, "What was recorded."),
        tags::import,
    );
    r.add(
        Op::post(
            "/api/v1/fleet/honeypot-tags/{id}/clear",
            "clearHoneypotTag",
            RECORD,
        )
        .summary("Set a finding aside")
        .path_param::<tags::HoneypotTagId>("id", "Finding identifier.")
        .body::<tags::ClearHoneypotTag>()
        .ok::<tags::HoneypotTagView>(200, "The finding, cleared.")
        .errors(&[ErrorCode::NotFound, ErrorCode::Conflict]),
        tags::clear,
    );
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
                 and sensors. Each farm node receives one for itself alone: every sensor and \
                 twin pool, the decoys not labelled for another node, and no other farm node.",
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
        .describe(
            "A farm node's document names it in `audience`. A deleted or retired farm node \
             that has not stopped gets one with itself `down` and nothing to serve; a retired \
             or deleted sensor, one that stops it. Supports `If-None-Match` with the returned \
             `ETag` (304 when unchanged). A node may say what it runs in two request headers, \
             also taken on `pullKillSwitches`, which `getFleetHealth` shows and judges: \
             `Rsh-Desired-Generation` (generation of the desired state it applies, 0 for none) \
             and `Rsh-Active-Sessions` (sessions in progress).",
        )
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
        // A node busy fetching content still hears a switch.
        .own_rate_limit()
        .summary("Node pull: the signed list of engaged kill switches")
        // The node's report headers are described rather than declared: the console's
        // generator knows no header parameters beyond the conditional ones.
        .describe(
            "Every farm node that holds a credential gets it, removed or not. Signed again \
             when the published list is older than 30 s. A node says what it \
             applies in two request headers, which the kill switches report per node: \
             `Rsh-Kill-Generation` (generation of the list it applies, 0 for none) and \
             `Rsh-Kill-Status` (`applied`, `stale`, `refused`, `unreachable` or `missing`). The \
             headers of `pullDesiredState` that say what the node runs are taken here too.",
        )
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

/// The desired state of a sensor: its group's, or, when it must stop, one of its own.
async fn sensor_document(
    ctx: &Ctx,
    id: rsh_core::SensorId,
) -> Result<rsh_core::fleet::signing::SignedDocument, ApiError> {
    let own = format!("sensor:{id}");
    let stored = repo_of::<Sensor>(ctx)?.get(&id.to_string()).await?;
    let serving = stored
        .as_ref()
        .filter(|s| s.value.spec.state != rsh_core::fleet::NodeState::Retired);
    if let Some(s) = serving {
        let audiences = [own, format!("group:{}", s.value.spec.group)];
        return Ok(state::desired_document(ctx, &audiences).await?.1);
    }
    // Retired or deleted: only ever its own stop, never its group's state again.
    if !state::has_document(ctx, &own).await? {
        state::publish(ctx).await?;
    }
    let (generation, doc) = state::desired_document(ctx, &[own]).await?;
    if let Some(node) = ctx.principal().node.as_ref()
        && let Err(e) = retire::note_stop_document(ctx, &node.label(), generation).await
    {
        tracing::warn!(error = %e, "stop document of a retired sensor not recorded");
    }
    Ok(doc)
}

/// The request headers in which a node says what it runs: the generation of the desired state
/// it applies (0 for none) and its sessions in progress.
const DESIRED_GENERATION_HEADER: &str = "rsh-desired-generation";
const ACTIVE_SESSIONS_HEADER: &str = "rsh-active-sessions";
/// The most sessions a node is believed to say.
const MAX_SESSIONS_SAID: u64 = 1_000_000_000;

/// Records what the node says it runs. A header that is not a plain number of a believable
/// size says nothing.
async fn note_runtime(ctx: &Ctx, headers: &HeaderMap) {
    let number = |name: &str, max: u64| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n <= max)
    };
    state::note_node_runtime(
        ctx,
        number(DESIRED_GENERATION_HEADER, i64::MAX.unsigned_abs()),
        number(ACTIVE_SESSIONS_HEADER, MAX_SESSIONS_SAID),
    )
    .await;
}

async fn pull_desired(ctx: Ctx, headers: HeaderMap) -> Result<Response, ApiError> {
    // What could not be published goes out before a node is answered.
    if ctx.principal().node.is_some() {
        if let Some(NodeRef::FarmNode { .. }) = &ctx.principal().node {
            delivery::farm_caller(&ctx).await?;
        }
        state::retry_pending(&ctx).await;
    }
    let doc = match &ctx.principal().node {
        Some(NodeRef::Sensor { sensor_id }) => sensor_document(&ctx, *sensor_id).await?,
        Some(NodeRef::FarmNode { .. }) => {
            let audience = match delivery::farm_caller(&ctx).await? {
                delivery::Caller::Member(node) => {
                    state::documents_for_new_node(&ctx, &node).await?;
                    state::farm_audience(&node)
                }
                delivery::Caller::Leaving(l) => state::leaving_audience(&l.1.value.node),
            };
            state::desired_document(&ctx, &[audience]).await?.1
        }
        None => return Err(ApiError::new(ErrorCode::Forbidden)),
    };
    note_runtime(&ctx, &headers).await;
    Ok(doc_response(&headers, &doc))
}

async fn pull_kill(ctx: Ctx, headers: HeaderMap) -> Result<Response, ApiError> {
    // Served to every farm node that holds a credential, registered or not: a switch only
    // ever stops things.
    let leaving = leaving::of_caller(&ctx).await?;
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(generation) = text("rsh-kill-generation").and_then(|v| v.parse::<u64>().ok())
        && let Some(said) = text("rsh-kill-status")
    {
        // A word of a newer node is kept as `unknown`: the report, and its generation, count.
        let status = [
            "applied",
            "stale",
            "refused",
            "unreachable",
            "missing",
            "unsaved",
        ]
        .into_iter()
        .find(|s| *s == said)
        .unwrap_or("unknown");
        match &leaving {
            Some((key, _)) => {
                if let Err(e) = leaving::note_kill(&ctx, key, generation, status).await {
                    tracing::warn!(error = %e, "kill-list report of a leaving node not recorded");
                }
            }
            None => state::note_node_report(&ctx, generation, status).await,
        }
    }
    // A node asks every few seconds: what its reports left to record is written then.
    if leaving.is_none()
        && let Some(NodeRef::FarmNode { name }) = &ctx.principal().node
        && let Err(e) = delivery::record_overdue(&ctx, name).await
    {
        tracing::warn!(node = %name, error = %e, "report change not recorded yet");
    }
    if leaving.is_none() {
        note_runtime(&ctx, &headers).await;
    }
    let doc = state::kill_list_document(&ctx).await?;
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
            "Recorded, then carried to the nodes by the signed kill list, which nodes poll on \
                 their own and which does not depend on the rest of the fleet being valid: \
                 decoys in scope are paused, sensors marked down and withdrawn, twins stopped. \
                 The desired state is republished and the notifier told. An unknown target is \
                 404. `notice` says when nothing deployed is covered; `publication_error`, \
                 `desired_state_error` and `not_changed` say what could not be done; `nodes` \
                 says which nodes apply the switch. While it is engaged, the tunnel keys and \
                 addresses of what it stops cannot be taken over. Releasing needs a two-person \
                 request of kind `killswitch.release`, which puts the states back.",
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
    r.add(
        Op::post(
            "/api/v1/kill-switches/{id}/keep-paused",
            "keepPausedOnRelease",
            Access::AnyOf(&[Permission::KillSwitch, Permission::ExposeDecoy]),
        )
        .summary("Keep decoys paused when a switch is released")
        .describe(
            "For all decoys the switch paused, or some. It adds to what was chosen before and \
             only ever keeps more stopped, so one person may do it: the one asking for the \
             release or the one approving it. Sensors and farm nodes come back as before.",
        )
        .path_param::<KillSwitchId>("id", "Kill switch identifier.")
        .body::<KeepPaused>()
        .body_example(json!({"all": true}))
        .ok::<KillSwitch>(200, "The switch.")
        .errors(&[ErrorCode::Conflict, ErrorCode::PolicyViolation]),
        keep_paused,
    );
    r.add(
        Op::get("/api/v1/fleet/internal-ranges", "getInternalRanges", READ)
            .summary("The public ranges that count as internal")
            .describe(
                "A decoy on any other address outside the private, unique-local, loopback, \
                 link-local and documentation ranges is internet-facing whatever its exposure \
                 class says. The list is changed by a two-person `decoy.exposure` request on \
                 the object `internal_ranges` with the change `{\"ranges\": [...]}`.",
            )
            .ok::<InternalRanges>(200, "The list."),
        ranges::get,
    );
}

async fn keep_paused(
    ctx: Ctx,
    ApiPath(id): ApiPath<KillSwitchId>,
    ApiJson(keep): ApiJson<KeepPaused>,
) -> Result<Json<KillSwitch>, ApiError> {
    Ok(Json(state::keep_paused(&ctx, &id.to_string(), keep).await?))
}

async fn list_switches(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = ctx.port::<dyn Repository<KillSwitch>>()?;
    let nodes = state::NodeView::load(&ctx).await?;
    ctx.list(req, repo_source(repo, move |_, v| nodes.of(v.value)))
        .await
}

async fn engage(ctx: Ctx, ApiJson(body): ApiJson<EngageKillSwitch>) -> Result<Response, ApiError> {
    let switch = state::engage(&ctx, body).await?;
    Ok((StatusCode::CREATED, Json(switch)).into_response())
}

async fn get_switch(
    ctx: Ctx,
    ApiPath(id): ApiPath<KillSwitchId>,
) -> Result<Json<KillSwitch>, ApiError> {
    let v = ctx
        .port::<dyn Repository<KillSwitch>>()?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("kill switch"))?;
    Ok(Json(state::NodeView::load(&ctx).await?.of(v.value)))
}
