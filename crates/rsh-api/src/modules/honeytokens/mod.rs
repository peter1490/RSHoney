//! Honeytokens (docs/05 §2.8): create tokens (credentials, API keys, URLs, DNS names,
//! documents, configuration secrets, session cookies), see where each is planted and every
//! trip, and follow a token from the decoy where it was taken to where it was used.
//!
//! A token's value is minted by the [`TokenMinter`] port, sealed at once with `SecretBox`, and
//! shown once in the creation response. Afterwards it is only available through
//! `revealHoneytokenValue`, which is audited with its reason before the value is opened.
//! Lists, details, graphs and trips never carry it: they carry its keyed hash.

pub mod intake;
pub mod keyring;
pub(crate) mod limit;
pub mod model;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::response::Response;
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::event::HoneytokenKind;
use rsh_core::ports::SecretBox;
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::{DecoyId, HoneytokenId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::PlacementId;
use crate::list::export::ListSource;
use crate::list::{Filter, ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::credentials::honey::{HoneyCredential, HoneyCredentialStore};
use crate::modules::shared::repo_source;
use crate::store::{Repository, Versioned};
pub use model::{
    DevMinter, Honeytoken, KeyStanding, MemoryTripStore, MintError, MintRequest, Minted,
    ObservedOn, Placement, PlacementMethod, StoredHoneytoken, TOKEN_VALUE_CONTEXT, TokenClass,
    TokenDescriptor, TokenMinter, TokenState, TokenTrip, TripMethod, TripSource, TripStore,
    placement_fields, token_fields, token_value_context, trip_fields,
};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "honeytokens",
    title: "Honeytokens",
    description: "Tokens (credentials, API keys, URLs, DNS names, documents, secrets, cookies), \
                  placements and trips. Values are shown once at creation, then only through an \
                  audited reveal.",
    status: ModuleStatus::Complete,
};

const KIND: &str = "honeytoken";
/// Most placements given at creation.
pub const MAX_PLACEMENTS_AT_CREATION: usize = 100;
/// Most placements returned with a token.
pub const MAX_DETAIL_PLACEMENTS: usize = 200;
/// Most trips drawn into a graph.
pub const MAX_GRAPH_TRIPS: usize = 300;
/// Most nodes in a graph.
pub const MAX_GRAPH_NODES: usize = 1000;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let env = r.env();
    r.repository_with::<StoredHoneytoken>(
        "stored_honeytoken",
        100_000,
        Some(Arc::new(
            crate::backend::projected::HoneytokenDecoyProjection,
        )),
    );
    r.repository_with::<Placement>(
        "placement",
        1_000_000,
        Some(Arc::new(crate::backend::projections::PlacementProjection)),
    );
    r.port(|| Arc::new(MemoryTripStore::default()) as Arc<dyn TripStore>);
    let menv = env.clone();
    r.port(|| Arc::new(DevMinter::new(menv)) as Arc<dyn TokenMinter>);
    r.port(|| {
        let key: [u8; 32] = rsh_base::random_array(env.as_ref());
        Arc::new(MemorySecretBox::new(key, "memory", env.clone())) as Arc<dyn SecretBox>
    });
    let read = Access::Permission(Permission::Read);
    let manage = Access::Permission(Permission::DeceptionManage);
    r.add(
        Op::get("/api/v1/honeytokens", "listHoneytokens", read)
            .summary("List honeytokens")
            .describe("Values never appear here; `value_hash` is a keyed hash of the value.")
            .list::<HoneytokenView, NoParams>(ListSpec {
                fields: token_fields,
                default_sort: "-created_at",
            }),
        list,
    );
    r.add(
        Op::post("/api/v1/honeytokens", "createHoneytoken", manage)
            .summary("Create a honeytoken")
            .describe(
                "Mints a value from a descriptor of the token minter, seals it and records the \
                 placements given. The value is in this response only; afterwards it is \
                 available through `revealHoneytokenValue` (audited).",
            )
            .body::<NewHoneytoken>()
            .body_example(json!({
                "name": "Backup operator password on the file-server decoy",
                "kind": "credential",
                "campaign": "store-network-2026",
                "tags": ["internal"],
                "placements": [{"decoy_id": "dcy_0kf8x2c7m3t9q4v6w1y5z8b2nd", "location": "\\\\files\\it\\backup.txt"}]
            }))
            .ok::<HoneytokenCreated>(201, "The token, with its value shown once.")
            .etag()
            .error(ErrorCode::PolicyViolation)
        .error(crate::error::ErrorCode::NotConfigured),
        create,
    );
    r.add(
        Op::get("/api/v1/honeytokens/trips", "listTokenTrips", read)
            .summary("List token trips")
            .describe(
                "Every time a token surfaced: on a decoy, or in production through a SIEM rule.",
            )
            .list::<TokenTrip, NoParams>(ListSpec {
                fields: trip_fields,
                default_sort: "-at",
            }),
        list_trips,
    );
    r.add(
        Op::post(
            "/api/v1/honeytokens/trips",
            "reportTokenTrips",
            Access::Permission(Permission::DetectionWrite),
        )
        .summary("Report honeytokens seen in production logs")
        .describe(
            "The SIEM's intake: the token it matched, the value it saw, or the log line that \
             holds it (the latter needs a keyring minter). Values and lines only find the \
             token; no part of them is stored. A new sighting records a trip observed on \
             production, and raises one critical alert per token, system and day; both reach \
             subscribed webhooks. At most 100 reports a request, and a budget of reports per \
             second per caller: a batch is taken whole or not at all, and `rate_limited` says \
             after how long there is room for all of it.",
        )
        .body::<intake::ReportTrips>()
        .ok::<intake::TripsReported>(200, "What became of each report."),
        intake::report,
    );
    r.add(
        Op::get(
            "/api/v1/honeytokens/descriptors",
            "listTokenDescriptors",
            read,
        )
        .summary("Descriptors the token minter can mint from")
        .ok::<Vec<TokenDescriptor>>(200, "Descriptors.")
        .error(crate::error::ErrorCode::NotConfigured),
        descriptors,
    );
    r.add(
        Op::get("/api/v1/honeytokens/{id}", "getHoneytoken", read)
            .summary("Get a honeytoken with its placements")
            .path_param::<HoneytokenId>("id", "Token identifier.")
            .ok::<HoneytokenDetail>(
                200,
                "The token (without its value), placements and trip count.",
            )
            .etag(),
        get,
    );
    r.add(
        Op::patch("/api/v1/honeytokens/{id}", "updateHoneytoken", manage)
            .summary("Rename, describe, tag or retire a honeytoken")
            .path_param::<HoneytokenId>("id", "Token identifier.")
            .if_match()
            .body::<UpdateHoneytoken>()
            .ok::<HoneytokenView>(200, "The updated token.")
            .etag(),
        update,
    );
    r.add(
        Op::post(
            "/api/v1/honeytokens/{id}/reveal",
            "revealHoneytokenValue",
            manage,
        )
        .summary("Reveal the value of a honeytoken")
        .describe(
            "Audited with its reason before the value is opened; if the audit cannot be \
                 written, nothing is revealed.",
        )
        .path_param::<HoneytokenId>("id", "Token identifier.")
        .body::<RevealRequest>()
        .ok::<RevealedToken>(200, "The value.")
        .audit_read(),
        reveal,
    );
    r.add(
        Op::get("/api/v1/honeytokens/{id}/graph", "getHoneytokenGraph", read)
            .summary("Path of a token from where it was taken to where it was used")
            .describe(
                "Nodes: the token, its placements and decoys, the sessions and sources that took \
                 it, its trips and the systems they hit. Bounded (`truncated` tells).",
            )
            .path_param::<HoneytokenId>("id", "Token identifier.")
            .ok::<TokenGraph>(200, "The graph."),
        graph,
    );
}

// --- Views and inputs ----------------------------------------------------------------------

/// A token as served (never with its value).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct HoneytokenView {
    /// The token.
    #[serde(flatten)]
    pub token: Honeytoken,
    /// Store revision.
    pub revision: u64,
    /// Entity tag (send it in `If-Match`).
    pub etag: String,
}

impl HoneytokenView {
    fn of(v: &Versioned<StoredHoneytoken>) -> Self {
        let id = v.value.token.id.to_string();
        Self {
            token: v.value.token.clone(),
            revision: v.revision,
            etag: etag(KIND, &id, v.revision),
        }
    }
}

/// A token with its placements (schema `HoneytokenWithPlacements`: `HoneytokenDetail` is the
/// event dataset's).
#[derive(Serialize, JsonSchema)]
#[schemars(rename = "HoneytokenWithPlacements")]
pub struct HoneytokenDetail {
    /// The token.
    #[serde(flatten)]
    pub token: HoneytokenView,
    /// Placements, oldest first.
    pub placements: Vec<Placement>,
    /// More placements exist than returned.
    pub placements_truncated: bool,
    /// Trips recorded.
    pub trip_count: u64,
    /// Most recent trip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_trip_at: Option<Timestamp>,
}

/// The creation response: the token and, once, its value.
#[derive(Serialize, JsonSchema)]
pub struct HoneytokenCreated {
    /// The token.
    #[serde(flatten)]
    pub token: HoneytokenView,
    /// The value. Shown once: store it where it is planted, not elsewhere.
    pub value: String,
    /// Placements recorded.
    pub placements: Vec<Placement>,
}

/// A placement given at creation.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewPlacement {
    /// Decoy it is planted on.
    #[serde(default)]
    pub decoy_id: Option<DecoyId>,
    /// Location inside the decoy (1–1024 characters).
    pub location: String,
}

/// A new token.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewHoneytoken {
    /// Name (1–200 characters).
    pub name: String,
    /// Kind.
    pub kind: HoneytokenKind,
    /// Minter descriptor (default: the minter's default for the kind; see `listTokenDescriptors`).
    #[serde(default)]
    pub descriptor: Option<String>,
    /// What it is for (at most 2000 characters).
    #[serde(default)]
    pub description: Option<String>,
    /// Planting campaign (1–200 characters).
    #[serde(default)]
    pub campaign: Option<String>,
    /// Tags (at most 32, each 1–64 characters).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Expiry (in the future).
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
    /// Where it is planted (at most 100).
    #[serde(default)]
    pub placements: Vec<NewPlacement>,
}

/// A change to a token (every field optional; at least one).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateHoneytoken {
    /// Name (1–200 characters).
    #[serde(default)]
    pub name: Option<String>,
    /// Description (at most 2000 characters; empty clears it).
    #[serde(default)]
    pub description: Option<String>,
    /// Campaign (at most 200 characters; empty clears it).
    #[serde(default)]
    pub campaign: Option<String>,
    /// Tags (replace the current ones).
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// State.
    #[serde(default)]
    pub state: Option<TokenState>,
}

/// Why a value is revealed.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevealRequest {
    /// Reason (3–500 characters), recorded in the audit log.
    pub reason: String,
}

/// A revealed value.
#[derive(Serialize, JsonSchema)]
pub struct RevealedToken {
    /// Token.
    pub id: HoneytokenId,
    /// The value.
    pub value: String,
    /// User name of a credential token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

crate::macros::api_enum! {
    /// Kind of a graph node.
    pub enum GraphNodeKind {
        /// The token.
        Token => "token",
        /// A placement.
        Placement => "placement",
        /// A decoy.
        Decoy => "decoy",
        /// A session.
        Session => "session",
        /// A source address.
        Source => "source",
        /// A trip.
        Trip => "trip",
        /// A system where the token was used.
        System => "system",
    }
}

crate::macros::api_enum! {
    /// Relation of a graph edge.
    pub enum GraphRelation {
        /// Token → placement.
        PlantedIn => "planted_in",
        /// Placement → decoy.
        PlantedOn => "planted_on",
        /// Placement → session that took the token.
        TakenBy => "taken_by",
        /// Session → its source address.
        From => "from",
        /// Token or placement → trip.
        Tripped => "tripped",
        /// Trip → system where it was used.
        UsedOn => "used_on",
        /// Source address → trip.
        UsedBy => "used_by",
        /// Trip → session in which it was used.
        SeenIn => "seen_in",
    }
}

/// A node of a token graph.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GraphNode {
    /// Node identifier (`<kind>:<object>`).
    pub id: String,
    /// Kind.
    pub kind: GraphNodeKind,
    /// Label.
    pub label: String,
    /// Time attached to the node (placement, trip).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
}

/// An edge of a token graph.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GraphEdge {
    /// Source node.
    pub from: String,
    /// Target node.
    pub to: String,
    /// Relation.
    pub relation: GraphRelation,
    /// Time of the relation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
}

/// The path of a token from where it was taken to where it was used.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TokenGraph {
    /// Token.
    pub token_id: HoneytokenId,
    /// Nodes.
    pub nodes: Vec<GraphNode>,
    /// Edges.
    pub edges: Vec<GraphEdge>,
    /// Placements, trips or nodes were left out (bounds).
    pub truncated: bool,
}

// --- Validation ----------------------------------------------------------------------------

fn check_text(field: &str, value: &str, min: usize, max: usize) -> Result<(), ApiError> {
    let n = value.trim().chars().count();
    if n < min || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            field,
            format!("{min} to {max} characters, no control characters"),
        ));
    }
    Ok(())
}

fn check_tags(tags: &[String]) -> Result<Vec<String>, ApiError> {
    if tags.len() > 32 {
        return Err(ApiError::invalid_field("tags", "at most 32 tags"));
    }
    let mut out: Vec<String> = Vec::with_capacity(tags.len());
    for t in tags {
        check_text("tags", t, 1, 64)?;
        let t = t.trim().to_owned();
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

fn optional(field: &str, v: &Option<String>, max: usize) -> Result<Option<String>, ApiError> {
    match v {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => {
            check_text(field, s, 1, max)?;
            Ok(Some(s.trim().to_owned()))
        }
    }
}

impl NewHoneytoken {
    fn validate(&self, now: Timestamp) -> Result<(), ApiError> {
        check_text("name", &self.name, 1, 200)?;
        optional("description", &self.description, 2000)?;
        optional("campaign", &self.campaign, 200)?;
        check_tags(&self.tags)?;
        if let Some(d) = &self.descriptor {
            check_text("descriptor", d, 1, 128)?;
        }
        if self.expires_at.is_some_and(|e| e <= now) {
            return Err(ApiError::invalid_field(
                "expires_at",
                "must be in the future",
            ));
        }
        if self.placements.len() > MAX_PLACEMENTS_AT_CREATION {
            return Err(ApiError::invalid_field(
                "placements",
                format!("at most {MAX_PLACEMENTS_AT_CREATION} placements"),
            ));
        }
        for p in &self.placements {
            check_text("placements.location", &p.location, 1, 1024)?;
        }
        Ok(())
    }
}

// --- Helpers -------------------------------------------------------------------------------

fn tokens(ctx: &Ctx) -> Result<Arc<dyn Repository<StoredHoneytoken>>, ApiError> {
    ctx.port::<dyn Repository<StoredHoneytoken>>()
}

fn placements_repo(ctx: &Ctx) -> Result<Arc<dyn Repository<Placement>>, ApiError> {
    ctx.port::<dyn Repository<Placement>>()
}

async fn load(ctx: &Ctx, id: HoneytokenId) -> Result<Versioned<StoredHoneytoken>, ApiError> {
    tokens(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found(KIND))
}

fn secret_unavailable() -> ApiError {
    ApiError::unavailable().detail("the secret service is unavailable")
}

/// Placements of `id`, oldest first, at most `limit`, and whether more exist.
pub async fn placements_of(
    repo: &dyn Repository<Placement>,
    id: HoneytokenId,
    limit: usize,
) -> Result<(Vec<Placement>, bool), ApiError> {
    let set = placement_fields();
    let mut query =
        ListQuery::all(set, limit).and(Filter::field_equals(set, "token", &id.to_string()));
    query.sort = crate::list::SortSpec::parse("planted_at", set)?;
    let page = repo.list(&query).await?;
    let more = page.next.is_some();
    // The filter is case-insensitive; identifiers are not. Re-check exactly.
    let items = page
        .items
        .into_iter()
        .map(|(_, v)| v.value)
        .filter(|p| p.token_id == id)
        .collect();
    Ok((items, more))
}

fn mint_error(e: MintError) -> ApiError {
    match e {
        MintError::UnknownDescriptor => ApiError::invalid_field("descriptor", "unknown descriptor"),
        MintError::WrongKind => {
            ApiError::invalid_field("descriptor", "the descriptor mints another kind of token")
        }
        MintError::Exhausted => ApiError::new(ErrorCode::PolicyViolation)
            .detail("the descriptor has no placement number left; use another descriptor"),
        MintError::Unavailable(m) => {
            tracing::error!(error = %m, "token minter unavailable");
            ApiError::unavailable().detail("the token minter is unavailable")
        }
    }
}

/// Hands a credential token to credential intelligence, which hashes the secret under its own
/// key so that a later use of it is recognised (`listHoneyCredentials`). The token exists
/// whatever happens here; a failure is logged.
async fn register_honey_credential(
    ctx: &Ctx,
    token: &Honeytoken,
    placements: &[Placement],
    secret: &[u8],
) {
    let Some(username) = token.username.clone() else {
        return;
    };
    let Ok(store) = ctx.port::<dyn HoneyCredentialStore>() else {
        tracing::warn!(token = %token.id, "no honey-credential store; credential token not registered");
        return;
    };
    let (username, domain) = match username.split_once('\\') {
        Some((d, u)) if !d.is_empty() && !u.is_empty() => (u.to_owned(), Some(d.to_owned())),
        _ => match username.rsplit_once('@') {
            Some((u, d)) if !d.is_empty() && !u.is_empty() => (u.to_owned(), Some(d.to_owned())),
            _ => (username, None),
        },
    };
    let first = placements.first();
    let credential = HoneyCredential {
        id: token.id.to_string(),
        username,
        domain,
        planted_at: first.map_or_else(|| "honeytoken".to_owned(), |p| p.location.clone()),
        planted_on: token.created_at,
        decoy_id: first.and_then(|p| p.decoy_id),
        campaign: token.campaign.clone(),
        honeytoken_id: Some(token.id),
        uses: 0,
        partial_uses: 0,
        last_used_at: None,
        used_from: Vec::new(),
        used_on: Vec::new(),
    };
    if let Err(e) = store.register(credential, secret).await {
        tracing::warn!(error = %e, token = %token.id, "credential token not registered with credential intelligence");
    }
}

// --- Handlers ------------------------------------------------------------------------------

async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = repo_source(tokens(&ctx)?, |_, v| HoneytokenView::of(&v));
    ctx.list(req, source).await
}

async fn list_trips(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let store = ctx.port::<dyn TripStore>()?;
    let source: Arc<dyn ListSource<TokenTrip>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<TokenTrip>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search(&q).await?) })
        },
    );
    ctx.list(req, source).await
}

async fn descriptors(ctx: Ctx) -> Result<Json<Vec<TokenDescriptor>>, ApiError> {
    Ok(Json(ctx.port::<dyn TokenMinter>()?.descriptors()))
}

async fn create(ctx: Ctx, ApiJson(body): ApiJson<NewHoneytoken>) -> Result<Response, ApiError> {
    let now = ctx.now();
    body.validate(now)?;
    let id = HoneytokenId::generate(ctx.env());
    let minted = ctx
        .port::<dyn TokenMinter>()?
        .mint(&MintRequest {
            kind: body.kind,
            descriptor: body.descriptor.as_ref().map(|d| d.trim().to_owned()),
            token_id: id,
        })
        .await
        .map_err(mint_error)?;
    let sbox = ctx.port::<dyn SecretBox>()?;
    let sealed = sbox
        .seal(&token_value_context(id), minted.value.as_bytes())
        .await
        .map_err(|_| secret_unavailable())?;
    let value_hash = sbox
        .keyed_hash(TOKEN_VALUE_CONTEXT, minted.value.as_bytes())
        .await
        .map_err(|_| secret_unavailable())?;
    let me = ctx.principal().id.clone();
    let placements: Vec<Placement> = body
        .placements
        .iter()
        .map(|p| Placement {
            id: PlacementId::generate(ctx.env()),
            token_id: id,
            method: PlacementMethod::Planted,
            decoy_id: p.decoy_id,
            location: p.location.trim().to_owned(),
            session_id: None,
            source_ip: None,
            planted_at: now,
        })
        .collect();
    let mut decoys: Vec<DecoyId> = placements.iter().filter_map(|p| p.decoy_id).collect();
    decoys.sort();
    decoys.dedup();
    let token = Honeytoken {
        id,
        name: body.name.trim().to_owned(),
        kind: body.kind,
        descriptor: minted.descriptor.clone(),
        class: minted.class,
        description: optional("description", &body.description, 2000)?,
        campaign: optional("campaign", &body.campaign, 200)?,
        tags: check_tags(&body.tags)?,
        state: TokenState::Active,
        username: minted.username.clone(),
        value_hash,
        value_length: u32::try_from(minted.value.chars().count()).unwrap_or(u32::MAX),
        registry_id: minted.registry_id.clone(),
        minter_placement: minted.minter_placement,
        key_id: minted.key_id,
        decoys,
        expires_at: body.expires_at,
        created_at: now,
        created_by: me.clone(),
        updated_at: now,
        updated_by: me,
    };
    ctx.audit_write(AuditEvent::object(KIND, id).after(&token).detail(json!({
        "kind": token.kind.as_str(),
        "descriptor": token.descriptor,
        "registry_id": token.registry_id,
        "placements": placements.len(),
    })))
    .await?;
    let v = tokens(&ctx)?
        .insert(
            &id.to_string(),
            StoredHoneytoken {
                token,
                sealed_value: sealed,
            },
        )
        .await?;
    let prepo = placements_repo(&ctx)?;
    for p in &placements {
        prepo.insert(&p.id.to_string(), p.clone()).await?;
    }
    if v.value.token.kind == HoneytokenKind::Credential {
        register_honey_credential(&ctx, &v.value.token, &placements, minted.value.as_bytes()).await;
    }
    let view = HoneytokenView::of(&v);
    let out = HoneytokenCreated {
        token: view,
        value: minted.value,
        placements,
    };
    Ok(tagged(StatusCode::CREATED, &out.token.etag.clone(), &out))
}

async fn get(ctx: Ctx, ApiPath(id): ApiPath<HoneytokenId>) -> Result<Response, ApiError> {
    let v = load(&ctx, id).await?;
    let (placements, placements_truncated) =
        placements_of(placements_repo(&ctx)?.as_ref(), id, MAX_DETAIL_PLACEMENTS).await?;
    let (recent, trip_count) = ctx.port::<dyn TripStore>()?.for_token(id, 1).await?;
    let out = HoneytokenDetail {
        token: HoneytokenView::of(&v),
        placements,
        placements_truncated,
        trip_count,
        last_trip_at: recent.first().map(|t| t.at),
    };
    Ok(tagged(StatusCode::OK, &out.token.etag.clone(), &out))
}

async fn update(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<HoneytokenId>,
    ApiJson(body): ApiJson<UpdateHoneytoken>,
) -> Result<Response, ApiError> {
    if body.name.is_none()
        && body.description.is_none()
        && body.campaign.is_none()
        && body.tags.is_none()
        && body.state.is_none()
    {
        return Err(ApiError::invalid_field(
            "",
            "give at least one field to change",
        ));
    }
    let cur = load(&ctx, id).await?;
    if_match.check(&etag(KIND, &id.to_string(), cur.revision))?;
    let mut next = cur.value.clone();
    let t = &mut next.token;
    if let Some(n) = &body.name {
        check_text("name", n, 1, 200)?;
        t.name = n.trim().to_owned();
    }
    if body.description.is_some() {
        t.description = optional("description", &body.description, 2000)?;
    }
    if body.campaign.is_some() {
        t.campaign = optional("campaign", &body.campaign, 200)?;
    }
    if let Some(tags) = &body.tags {
        t.tags = check_tags(tags)?;
    }
    if let Some(s) = body.state {
        t.state = s;
    }
    t.updated_at = ctx.now();
    t.updated_by = ctx.principal().id.clone();
    ctx.audit_write(
        AuditEvent::object(KIND, id)
            .before(&cur.value.token)
            .after(&next.token),
    )
    .await?;
    let v = tokens(&ctx)?
        .update(&id.to_string(), cur.revision, next)
        .await?;
    let out = HoneytokenView::of(&v);
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

async fn reveal(
    ctx: Ctx,
    ApiPath(id): ApiPath<HoneytokenId>,
    ApiJson(body): ApiJson<RevealRequest>,
) -> Result<Json<RevealedToken>, ApiError> {
    check_text("reason", &body.reason, 3, 500)?;
    let v = load(&ctx, id).await?;
    // Audit first: a reveal that cannot be recorded does not happen.
    ctx.audit(AuditEvent::object(KIND, id).detail(json!({
        "reason": body.reason.trim(),
        "registry_id": v.value.token.registry_id,
        "kind": v.value.token.kind.as_str(),
    })))
    .await?;
    let bytes = ctx
        .port::<dyn SecretBox>()?
        .open(&token_value_context(id), &v.value.sealed_value)
        .await
        .map_err(|e| crate::secrets::open_problem(&e))?;
    let value = String::from_utf8(bytes).map_err(|_| {
        tracing::error!(token = %id, "opened token value is not UTF-8");
        ApiError::internal()
    })?;
    Ok(Json(RevealedToken {
        id,
        value,
        username: v.value.token.username.clone(),
    }))
}

/// Builds the graph of a token, bounded by [`MAX_GRAPH_NODES`].
struct GraphBuilder {
    nodes: BTreeMap<String, GraphNode>,
    order: Vec<String>,
    edges: Vec<GraphEdge>,
    truncated: bool,
}

impl GraphBuilder {
    fn node(
        &mut self,
        id: String,
        kind: GraphNodeKind,
        label: String,
        at: Option<Timestamp>,
    ) -> Option<String> {
        if self.nodes.contains_key(&id) {
            return Some(id);
        }
        if self.nodes.len() >= MAX_GRAPH_NODES {
            self.truncated = true;
            return None;
        }
        self.order.push(id.clone());
        self.nodes.insert(
            id.clone(),
            GraphNode {
                id: id.clone(),
                kind,
                label,
                at,
            },
        );
        Some(id)
    }

    fn edge(
        &mut self,
        from: &Option<String>,
        to: &Option<String>,
        relation: GraphRelation,
        at: Option<Timestamp>,
    ) {
        if let (Some(f), Some(t)) = (from, to) {
            self.edges.push(GraphEdge {
                from: f.clone(),
                to: t.clone(),
                relation,
                at,
            });
        }
    }
}

async fn graph(ctx: Ctx, ApiPath(id): ApiPath<HoneytokenId>) -> Result<Json<TokenGraph>, ApiError> {
    let v = load(&ctx, id).await?;
    let (placements, more_placements) =
        placements_of(placements_repo(&ctx)?.as_ref(), id, MAX_DETAIL_PLACEMENTS).await?;
    let (trips, trip_total) = ctx
        .port::<dyn TripStore>()?
        .for_token(id, MAX_GRAPH_TRIPS)
        .await?;
    let mut g = GraphBuilder {
        nodes: BTreeMap::new(),
        order: Vec::new(),
        edges: Vec::new(),
        truncated: more_placements || trip_total > u64::try_from(trips.len()).unwrap_or(u64::MAX),
    };
    let token = g.node(
        format!("token:{id}"),
        GraphNodeKind::Token,
        v.value.token.name.clone(),
        Some(v.value.token.created_at),
    );
    let mut placement_nodes = BTreeMap::new();
    for p in &placements {
        let pn = g.node(
            format!("placement:{}", p.id),
            GraphNodeKind::Placement,
            p.location.clone(),
            Some(p.planted_at),
        );
        placement_nodes.insert(p.id, pn.clone());
        g.edge(&token, &pn, GraphRelation::PlantedIn, Some(p.planted_at));
        if let Some(d) = p.decoy_id {
            let dn = g.node(
                format!("decoy:{d}"),
                GraphNodeKind::Decoy,
                d.to_string(),
                None,
            );
            g.edge(&pn, &dn, GraphRelation::PlantedOn, None);
        }
        if let Some(s) = p.session_id {
            let sn = g.node(
                format!("session:{s}"),
                GraphNodeKind::Session,
                s.to_string(),
                None,
            );
            g.edge(&pn, &sn, GraphRelation::TakenBy, Some(p.planted_at));
            if let Some(ip) = p.source_ip {
                let ipn = g.node(
                    format!("source:{ip}"),
                    GraphNodeKind::Source,
                    ip.to_string(),
                    None,
                );
                g.edge(&sn, &ipn, GraphRelation::From, None);
            }
        }
    }
    // Oldest trip first, so the path reads in time order.
    for t in trips.iter().rev() {
        let tn = g.node(
            format!("trip:{}", t.id),
            GraphNodeKind::Trip,
            format!("{} {}", t.observed_on, t.observed_system),
            Some(t.at),
        );
        let origin = t
            .placement_id
            .and_then(|p| placement_nodes.get(&p).cloned().flatten())
            .or_else(|| token.clone());
        g.edge(&origin, &tn, GraphRelation::Tripped, Some(t.at));
        let system = g.node(
            format!("system:{}:{}", t.observed_on, t.observed_system),
            GraphNodeKind::System,
            t.observed_system.clone(),
            None,
        );
        g.edge(&tn, &system, GraphRelation::UsedOn, Some(t.at));
        if let Some(ip) = t.source_ip {
            let ipn = g.node(
                format!("source:{ip}"),
                GraphNodeKind::Source,
                ip.to_string(),
                None,
            );
            g.edge(&ipn, &tn, GraphRelation::UsedBy, Some(t.at));
        }
        if let Some(s) = t.session_id {
            let sn = g.node(
                format!("session:{s}"),
                GraphNodeKind::Session,
                s.to_string(),
                None,
            );
            g.edge(&tn, &sn, GraphRelation::SeenIn, Some(t.at));
        }
    }
    let GraphBuilder {
        mut nodes,
        order,
        edges,
        truncated,
    } = g;
    Ok(Json(TokenGraph {
        token_id: id,
        nodes: order.iter().filter_map(|k| nodes.remove(k)).collect(),
        edges,
        truncated,
    }))
}
