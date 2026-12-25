//! Intelligence sharing (docs/05 §2.14, docs/06 §9): feeds of addresses, networks, URLs,
//! domains, hashes and client fingerprints with confidence, sightings, expiry and the sessions
//! that justify them; the allow-list; disclosure packages for vendors and CERTs.
//!
//! Safety rules enforced here and by the ports:
//!
//! * **Guard rails** ([`guard`]): the publication engine itself refuses protected values
//!   (private, loopback, link-local, reserved, documentation ranges; decoy and sensor
//!   addresses; internal names) and anything on the allow-list. `addFeedEntries` answers each
//!   refused candidate with its reason.
//! * **Two people** for whatever leaves the organisation: an external feed and a disclosure
//!   are requested by one person and decided by another holding the same permission (API keys
//!   can do neither). The default ports send nothing.
//! * **Operational security** ([`opsec`], docs/07 §5): no decoy address, sensor identity or
//!   internal host name leaves unless the request says so (`include_internals`) and the caller
//!   holds `deception.manage`. Feeds have no such override: protection always wins.

pub mod edit;
pub mod guard;
pub mod keys;
pub mod model;
pub mod names;
mod needles;
pub mod net;
pub mod opsec;
pub mod ports;
pub mod publish;
pub mod serve;
mod split;
pub mod taxii;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use base64::Engine;
use http::StatusCode;
use rsh_alert::console::values;
use rsh_core::Timestamp;
use rsh_core::fleet::{Decoy, Sensor};
use rsh_core::persona::Persona;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::approvals::{ApprovalExecutor, ApprovalKind, ApprovalRequest, Prepared};
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::{AllowEntryId, DisclosureId, FeedId};
use crate::list::{ListSpec, NoParams};
use crate::modules::detection::live::lists_refusal;
use crate::modules::detection::routing::KnownScanner;
use crate::modules::shared::{check_room, repo_source};
use crate::store::{Repository, Versioned};
use guard::{GuardPolicy, canonical_allow_value};
use model::*;
use opsec::{FleetOpsecInventory, OpsecInventory, authorise_internals, filter_for};
use ports::{
    DeliveryStatus, DisclosureChannel, DisclosureContent, DisclosurePackager,
    HoldingDisclosureChannel, MemoryDisclosurePackager, MemoryPublicationEngine, PipelineFeeds,
    PublicationEngine,
};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "sharing",
    title: "Intelligence sharing",
    description: "Feeds (plain lists, STIX over TAXII, MISP) behind guard rails, the allow-list, \
                  and disclosure packages; whatever leaves the organisation needs two people \
                  and passes the operational-security filter.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const PUBLISH: Access = Access::Permission(Permission::FeedsPublish);
const INTEL: Access = Access::Permission(Permission::IntelWrite);

/// Checks a free-text field: `min` to `max` characters, no control characters except line
/// feed and tab.
pub(crate) fn check_text(field: &str, value: &str, min: usize, max: usize) -> Result<(), ApiError> {
    let n = value.trim().chars().count();
    if n < min || value.chars().count() > max {
        return Err(ApiError::invalid_field(
            field,
            format!("{min} to {max} characters"),
        ));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(ApiError::invalid_field(
            field,
            "control characters are not accepted",
        ));
    }
    Ok(())
}

/// Checks a list of short texts.
pub(crate) fn check_list(
    field: &str,
    values: &[String],
    max_items: usize,
    max_chars: usize,
) -> Result<(), ApiError> {
    if values.len() > max_items {
        return Err(ApiError::invalid_field(
            field,
            format!("at most {max_items} items"),
        ));
    }
    for v in values {
        check_text(field, v, 1, max_chars)?;
    }
    Ok(())
}

/// A two-person request filed now by the caller.
pub(crate) fn request_two_person(ctx: &Ctx, reason: &str) -> Result<TwoPerson, ApiError> {
    if !ctx.principal().is_human() {
        return Err(ApiError::new(ErrorCode::HumanRequired)
            .detail("whatever leaves the organisation is requested by a person, not an API key"));
    }
    check_text("reason", reason, 1, 1000)?;
    let now = ctx.now();
    Ok(TwoPerson {
        requested_by: ctx.principal().id.clone(),
        requested_at: now,
        reason: reason.trim().to_owned(),
        expires_at: now
            .checked_add(ctx.config().approval_ttl)
            .ok_or_else(ApiError::internal)?,
        verdict: None,
        decided_by: None,
        decided_at: None,
        comment: None,
        approval_id: None,
    })
}

/// Files the platform approval of `two` (kind `kind`, object `object_id`): the request is then
/// decided and executed through the approvals ([`SharingExecutor`]).
pub(crate) async fn file_approval(
    ctx: &Ctx,
    kind: ApprovalKind,
    object_id: &str,
    change: serde_json::Value,
    two: &mut TwoPerson,
) -> Result<(), ApiError> {
    let ttl = two
        .expires_at
        .duration_since(two.requested_at)
        .unwrap_or(ctx.config().approval_ttl);
    let a = ctx
        .state
        .approvals()
        .request(ctx, kind, object_id, &change, &two.reason, Some(ttl))
        .await?;
    two.approval_id = Some(a.value.id);
    two.expires_at = a.value.expires_at;
    Ok(())
}

/// The second person's decision of an approval, as the module records it.
fn decided_of(two: &TwoPerson, request: &ApprovalRequest, verdict: TwoPersonVerdict) -> TwoPerson {
    let mut next = two.clone();
    next.verdict = Some(verdict);
    next.decided_by = request.decided_by.clone();
    next.decided_at = request.decided_at;
    next.comment = request.decision_comment.clone();
    next
}

/// Decides a module request through its platform approval: the decision (and, approved, the
/// execution, which applies the change through [`SharingExecutor`]). Returns the decided
/// approval of a rejection, `None` once an approval was executed.
async fn decide_platform(
    ctx: &Ctx,
    aid: crate::ids::ApprovalId,
    decision: &TwoPersonDecision,
) -> Result<Option<ApprovalRequest>, ApiError> {
    if let Some(c) = &decision.comment {
        check_text("comment", c, 0, 1000)?;
    }
    let approvals = ctx.state.approvals().clone();
    let approve = decision.verdict == TwoPersonVerdict::Approve;
    let decided = approvals
        .decide(ctx, aid, approve, decision.comment.clone())
        .await?;
    if !approve {
        return Ok(Some(decided.value));
    }
    approvals.execute(ctx, aid).await?;
    Ok(None)
}

/// Executes approved external feed publications and disclosures (kinds
/// `feed.external_publication` and `intel.disclosure`): the feed becomes active and is
/// published, the disclosure is approved and handed to the disclosure channel.
pub struct SharingExecutor(pub ApprovalKind);

impl ApprovalExecutor for SharingExecutor {
    fn prepare<'a>(
        &'a self,
        _ctx: &'a Ctx,
        object_id: &'a str,
        change: &'a serde_json::Value,
    ) -> rsh_base::BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            let text = |k: &str| {
                change
                    .get(k)
                    .and_then(serde_json::Value::as_str)
                    .map(|v| crate::error::clip(v, 200))
                    .unwrap_or_default()
            };
            let (what, recipient) = (text("name"), text("recipient"));
            let summary = match self.0 {
                ApprovalKind::ExternalFeedPublication => {
                    object_id
                        .parse::<FeedId>()
                        .map_err(|_| ApiError::invalid_field("object_id", "a feed"))?;
                    format!("publish the feed {what} to {recipient}")
                }
                ApprovalKind::Disclosure => {
                    object_id
                        .parse::<DisclosureId>()
                        .map_err(|_| ApiError::invalid_field("object_id", "a disclosure"))?;
                    format!("disclose {what} to {recipient}")
                }
                _ => return Err(ApiError::internal()),
            };
            // The object is created with its request: bound by identifier and state, not by
            // revision (execution checks it is still pending under this approval).
            Ok(Prepared {
                object_revision: 0,
                change: json!({"name": what, "recipient": recipient}),
                summary,
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        request: &'a ApprovalRequest,
    ) -> rsh_base::BoxFuture<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move {
            let stale = || {
                ApiError::new(ErrorCode::ApprovalStale)
                    .detail("the object is no longer pending under this approval")
            };
            match self.0 {
                ApprovalKind::ExternalFeedPublication => {
                    let id: FeedId = request.object_id.parse().map_err(|_| stale())?;
                    let cur = load_feed(ctx, id).await?;
                    let Some(two) = cur.value.approval.clone() else {
                        return Err(stale());
                    };
                    if cur.value.publication != PublicationState::PendingApproval
                        || two.approval_id != Some(request.id)
                    {
                        return Err(stale());
                    }
                    let decided = decided_of(&two, request, TwoPersonVerdict::Approve);
                    let v = apply_feed_decision(
                        ctx,
                        cur,
                        decided,
                        TwoPersonVerdict::Approve,
                        Some(request.id),
                    )
                    .await?;
                    Ok(serde_json::to_value(&v.value).unwrap_or_default())
                }
                ApprovalKind::Disclosure => {
                    let id: DisclosureId = request.object_id.parse().map_err(|_| stale())?;
                    let cur = load_disclosure(ctx, id).await?;
                    if cur.value.state != DisclosureState::PendingApproval
                        || cur.value.approval.approval_id != Some(request.id)
                    {
                        return Err(stale());
                    }
                    let decided =
                        decided_of(&cur.value.approval, request, TwoPersonVerdict::Approve);
                    let v = apply_disclosure_decision(
                        ctx,
                        cur,
                        decided,
                        TwoPersonVerdict::Approve,
                        Some(request.id),
                    )
                    .await?;
                    Ok(serde_json::to_value(&v.value).unwrap_or_default())
                }
                _ => Err(ApiError::internal()),
            }
        })
    }
}

/// Applies a second person's decision to a pending request.
pub(crate) fn decide_two_person(
    ctx: &Ctx,
    request: &TwoPerson,
    decision: &TwoPersonDecision,
) -> Result<TwoPerson, ApiError> {
    if !ctx.principal().is_human() {
        return Err(ApiError::new(ErrorCode::HumanRequired)
            .detail("the second person is a person, not an API key"));
    }
    if ctx.principal().id == request.requested_by {
        return Err(ApiError::new(ErrorCode::SelfApprovalForbidden)
            .detail("the requester cannot decide their own request"));
    }
    if request.verdict.is_some() {
        return Err(ApiError::new(ErrorCode::ApprovalNotPending));
    }
    let now = ctx.now();
    if now >= request.expires_at {
        return Err(ApiError::new(ErrorCode::ApprovalExpired));
    }
    if let Some(c) = &decision.comment {
        check_text("comment", c, 0, 1000)?;
    }
    let mut next = request.clone();
    next.verdict = Some(decision.verdict);
    next.decided_by = Some(ctx.principal().id.clone());
    next.decided_at = Some(now);
    next.comment = decision.comment.as_ref().map(|c| c.trim().to_owned());
    Ok(next)
}

/// A feed as listed.
#[derive(Clone, Serialize, JsonSchema)]
pub struct FeedView {
    /// The feed.
    #[serde(flatten)]
    pub feed: Feed,
    /// Publication state now (an undecided request past its expiry reads `expired`).
    pub effective_publication: PublicationState,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
    /// Why the workers hold values back from the feeds they deliver (those of origin
    /// `pipeline`): part of the known-scanner and allow lists cannot be read. This server
    /// goes on serving what was published through it. Absent when the workers read the lists,
    /// or when nothing can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

impl FeedView {
    fn of(v: Versioned<Feed>, now: Timestamp, refused: Option<String>) -> Self {
        Self {
            refused,
            effective_publication: v.value.effective_publication(now),
            etag: etag("feed", &v.value.id.to_string(), v.revision),
            revision: v.revision,
            feed: v.value,
        }
    }
}

/// A feed with its entry count and delivery state.
#[derive(Serialize, JsonSchema)]
pub struct FeedDetail {
    /// The feed.
    #[serde(flatten)]
    pub feed: Feed,
    /// Publication state now.
    pub effective_publication: PublicationState,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
    /// Entries in the feed.
    pub entry_count: u64,
    /// Delivery outside the organisation.
    pub delivery: DeliveryStatus,
    /// Why the workers hold values back from the feeds they deliver (those of origin
    /// `pipeline`): part of the known-scanner and allow lists cannot be read. This server
    /// goes on serving what was published through it. Absent when the workers read the lists,
    /// or when nothing can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// An allow-list entry as served.
#[derive(Serialize, JsonSchema)]
pub struct AllowView {
    /// The entry.
    #[serde(flatten)]
    pub entry: AllowEntry,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
    /// Why the workers hold values back from their feeds: part of the known-scanner and
    /// allow lists cannot be read; the entry at fault is named (not necessarily this one).
    /// Absent when they read them, or when nothing can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

impl AllowView {
    fn of(v: Versioned<AllowEntry>, refused: Option<String>) -> Self {
        Self {
            refused,
            etag: etag("allow_entry", &v.value.id.to_string(), v.revision),
            revision: v.revision,
            entry: v.value,
        }
    }
}

/// A disclosure as served.
#[derive(Serialize, JsonSchema)]
pub struct DisclosureView {
    /// The disclosure.
    #[serde(flatten)]
    pub disclosure: Disclosure,
    /// State now (an undecided request past its expiry reads `expired`).
    pub effective_state: DisclosureState,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl DisclosureView {
    fn of(v: Versioned<Disclosure>, now: Timestamp) -> Self {
        Self {
            effective_state: v.value.effective_state(now),
            etag: etag("disclosure", &v.value.id.to_string(), v.revision),
            revision: v.revision,
            disclosure: v.value,
        }
    }
}

/// The feed repository and the publication engine (with the allow-list and the opsec inventory
/// it reads), registered once whichever module asks first: the sessions module's blocking action
/// publishes through the same engine.
pub fn publication(r: &mut Registrar) -> (Arc<dyn Repository<Feed>>, Arc<dyn PublicationEngine>) {
    let feeds = r.repository::<Feed>("feed", 10_000);
    let allow = r.repository::<AllowEntry>("allow_entry", ports::MAX_ALLOW_ENTRIES);
    let decoys = r.resource_repository::<Decoy>(100_000);
    let sensors = r.resource_repository::<Sensor>(10_000);
    let personas = r.resource_repository::<Persona>(100_000);
    let inventory = r.port(|| {
        Arc::new(FleetOpsecInventory::new(decoys, sensors, personas)) as Arc<dyn OpsecInventory>
    });
    let scanners = r.resource_repository::<KnownScanner>(10_000);
    let entries = r.repository::<PublishedEntry>("feed_entry", 1_000_000);
    let tombstones = r.repository::<ports::Tombstone>("feed_tombstone", ports::MAX_TOMBSTONES);
    let engine = r.port(|| {
        Arc::new(
            MemoryPublicationEngine::with_entries(
                allow,
                inventory,
                GuardPolicy::default(),
                entries,
            )
            .with_scanners(scanners)
            .with_tombstones(tombstones),
        ) as Arc<dyn PublicationEngine>
    });
    (feeds, engine)
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    publication(r);
    taxii::register(r);
    keys::register(r);
    edit::register(r);
    for kind in [
        ApprovalKind::ExternalFeedPublication,
        ApprovalKind::Disclosure,
    ] {
        r.approval_executor(kind, Arc::new(SharingExecutor(kind)));
    }
    r.repository::<names::PartnerNames>("partner_names", 4);
    r.repository::<Disclosure>("disclosure", 10_000);
    r.port(|| Arc::new(MemoryDisclosurePackager::default()) as Arc<dyn DisclosurePackager>);
    r.port(|| Arc::new(HoldingDisclosureChannel::default()) as Arc<dyn DisclosureChannel>);

    let fid = "Feed identifier.";
    r.add(
        Op::get("/api/v1/feeds", "listFeeds", READ)
            .summary("List feeds")
            .list::<FeedView, NoParams>(ListSpec {
                fields: feed_fields,
                default_sort: "-created_at",
            }),
        list_feeds,
    );
    r.add(
        Op::post("/api/v1/feeds", "createFeed", PUBLISH)
            .summary("Create a feed")
            .describe(
                "An internal feed is active at once. An external feed (`audience: external`) is \
                 created pending: a different person holding `feeds.publish` must approve it \
                 (`decideFeedPublication`) before anything is delivered outside. People only \
                 for external feeds.",
            )
            .body::<NewFeed>()
            .body_example(json!({
                "name": "Firewall block list",
                "purpose": "blocking",
                "kinds": ["address", "network"],
                "format": "plain"
            }))
            .ok::<FeedDetail>(201, "The feed.")
            .etag()
            .error(ErrorCode::HumanRequired),
        create_feed,
    );
    r.add(
        Op::get("/api/v1/feeds/{id}", "getFeed", READ)
            .summary("Get a feed")
            .path_param::<FeedId>("id", fid)
            .ok::<FeedDetail>(200, "The feed.")
            .etag(),
        get_feed,
    );
    r.add(
        Op::post(
            "/api/v1/feeds/{id}/decision",
            "decideFeedPublication",
            PUBLISH,
        )
        .summary("Approve or reject publishing a feed outside the organisation")
        .describe(
            "The second person of the two-person rule: a different person holding \
                 `feeds.publish`, before the request expires. Approval switches on delivery to \
                 the recipient through the publication engine.",
        )
        .path_param::<FeedId>("id", fid)
        .if_match()
        .body::<TwoPersonDecision>()
        .ok::<FeedDetail>(200, "The feed.")
        .etag()
        .errors(&[
            ErrorCode::HumanRequired,
            ErrorCode::SelfApprovalForbidden,
            ErrorCode::ApprovalNotPending,
            ErrorCode::ApprovalExpired,
        ]),
        decide_feed,
    );
    r.add(
        Op::get("/api/v1/feeds/{id}/entries", "listFeedEntries", READ)
            .summary("List the entries of a feed")
            .path_param::<FeedId>("id", fid)
            .list::<PublishedEntry, NoParams>(ListSpec {
                fields: entry_fields,
                default_sort: "-last_seen",
            }),
        list_entries,
    );
    r.add(
        Op::post("/api/v1/feeds/{id}/entries", "addFeedEntries", PUBLISH)
            .summary("Publish entries to a feed")
            .describe(
                "Each candidate passes the guard rails of docs/06 §9 (protected ranges, the \
                 allow-list, justification, expiry, evidence strength on blocking feeds, caps) \
                 and is accepted, merged into an existing entry, or refused with its reason. \
                 Nothing is dropped silently.",
            )
            .path_param::<FeedId>("id", fid)
            .body::<AddFeedEntries>()
            .body_example(json!({"entries": [{
                "indicator": {"kind": "address", "value": "203.0.113.7"},
                "confidence": 90,
                "first_seen": "2026-01-01T10:00:00Z",
                "last_seen": "2026-01-01T10:05:00Z",
                "expires": "2026-01-08T10:05:00Z",
                "source_class": "exploit_sprayer",
                "evidence": [{"session_id": "ses_0kf8x2c7m3t9q4v6w1y5z8b2nd",
                              "observed_at": "2026-01-01T10:05:00Z", "stage": "execution"}]
            }]}))
            .ok::<SubmitReport>(200, "What was accepted and what was refused, and why.")
            .error(ErrorCode::Conflict),
        add_entries,
    );
    r.add(
        Op::get("/api/v1/allow-list", "listAllowEntries", READ)
            .summary("List allow-list entries")
            .list::<AllowView, NoParams>(ListSpec {
                fields: allow_fields,
                default_sort: "-created_at",
            }),
        list_allow,
    );
    r.add(
        Op::post("/api/v1/allow-list", "createAllowEntry", PUBLISH)
            .summary("Add an allow-list entry")
            .describe(
                "Research scanners, content-delivery networks, shared egress, the organisation's \
                 own and partner addresses and names. This server never publishes an allow-listed \
                 value. Workers on the same state store read this list within one reload (their \
                 `store.console` settings) and publish nothing on it to a blocking feed, \
                 whoever wrote the entry. An entry silences no alert, whatever its category: \
                 it only labels the source. To collapse a scanner's alerts, declare it as a \
                 known scanner (`addKnownScanner`). A network or a name is stored in its one \
                 form (`192.0.2.0/24`, lower case); at most 10,000 entries are taken.",
            )
            .errors(&[ErrorCode::PolicyViolation])
            .body::<NewAllowEntry>()
            .body_example(json!({"category": "partner", "kind": "network",
                                 "value": "192.0.2.0/24", "note": "Partner VPN egress"}))
            .ok::<AllowView>(201, "The entry.")
            .etag(),
        create_allow,
    );
    let did = "Disclosure identifier.";
    r.add(
        Op::get("/api/v1/disclosures", "listDisclosures", READ)
            .summary("List disclosure packages")
            .list::<DisclosureView, NoParams>(ListSpec {
                fields: disclosure_fields,
                default_sort: "-requested_at",
            }),
        list_disclosures,
    );
    r.add(
        Op::post("/api/v1/disclosures", "createDisclosure", INTEL)
            .summary("Build a disclosure package")
            .describe(
                "Builds the package (scrubbed by the operational-security filter unless \
                 `include_internals` is set by a caller holding `deception.manage`) and files a \
                 two-person request. Nothing is sent until a different person approves it \
                 (`decideDisclosure`). People only.",
            )
            .body::<NewDisclosure>()
            .ok::<DisclosureView>(201, "The pending disclosure.")
            .etag()
            .error(ErrorCode::HumanRequired),
        create_disclosure,
    );
    r.add(
        Op::get("/api/v1/disclosures/{id}", "getDisclosure", READ)
            .summary("Get a disclosure package")
            .path_param::<DisclosureId>("id", did)
            .ok::<DisclosureView>(200, "The disclosure.")
            .etag(),
        get_disclosure,
    );
    r.add(
        Op::post(
            "/api/v1/disclosures/{id}/decision",
            "decideDisclosure",
            INTEL,
        )
        .summary("Approve or reject a disclosure as the second person")
        .describe(
            "A different person holding `intel.write`, before the request expires. An \
                 approved package is handed to the disclosure channel; the default channel \
                 sends nothing and records it as held.",
        )
        .path_param::<DisclosureId>("id", did)
        .if_match()
        .body::<TwoPersonDecision>()
        .ok::<DisclosureView>(200, "The disclosure.")
        .etag()
        .errors(&[
            ErrorCode::HumanRequired,
            ErrorCode::SelfApprovalForbidden,
            ErrorCode::ApprovalNotPending,
            ErrorCode::ApprovalExpired,
        ]),
        decide_disclosure,
    );
}

fn feeds(ctx: &Ctx) -> Result<Arc<dyn Repository<Feed>>, ApiError> {
    ctx.port::<dyn Repository<Feed>>()
}

fn engine(ctx: &Ctx) -> Result<Arc<dyn PublicationEngine>, ApiError> {
    ctx.port::<dyn PublicationEngine>()
}

fn port_down(e: String) -> ApiError {
    tracing::error!(error = %e, "sharing port failed");
    ApiError::unavailable()
}

/// The pipeline's feeds, when the back end has them (the store back end).
fn pipeline(ctx: &Ctx) -> Option<Arc<dyn PipelineFeeds>> {
    ctx.state.port::<dyn PipelineFeeds>()
}

/// Revision reported for a pipeline feed (it is not changed through the API).
const PIPELINE_REVISION: u64 = 1;

async fn pipeline_feeds(ctx: &Ctx) -> Result<Vec<Feed>, ApiError> {
    match pipeline(ctx) {
        Some(p) => p.feeds().await.map_err(port_down),
        None => Ok(Vec::new()),
    }
}

/// The feed `id`, among the API's feeds and the pipeline's.
async fn find_feed(ctx: &Ctx, id: FeedId) -> Result<Option<Versioned<Feed>>, ApiError> {
    if let Some(v) = feeds(ctx)?.get(&id.to_string()).await? {
        return Ok(Some(v));
    }
    Ok(pipeline_feeds(ctx)
        .await?
        .into_iter()
        .find(|f| f.id == id)
        .map(|value| Versioned {
            revision: PIPELINE_REVISION,
            value,
        }))
}

async fn load_feed(ctx: &Ctx, id: FeedId) -> Result<Versioned<Feed>, ApiError> {
    find_feed(ctx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("feed"))
}

/// Refuses a change to a feed the pipeline writes.
fn not_pipeline(feed: &Feed) -> Result<(), ApiError> {
    if feed.origin == FeedOrigin::Pipeline {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("this feed is written by the pipeline and is read-only through the API"));
    }
    Ok(())
}

async fn detail(ctx: &Ctx, v: Versioned<Feed>, status: StatusCode) -> Result<Response, ApiError> {
    let (entry_count, delivery) = match (v.value.origin, pipeline(ctx)) {
        (FeedOrigin::Pipeline, Some(p)) => (
            p.count(v.value.id).await.map_err(port_down)?,
            DeliveryStatus {
                enabled: false,
                sent: 0,
                detail: "written by the pipeline; delivered by the workers to the destinations \
                         their configuration names, not by the API"
                    .to_owned(),
            },
        ),
        _ => {
            let eng = engine(ctx)?;
            (
                eng.count(v.value.id).await.map_err(port_down)?,
                eng.delivery(v.value.id).await.map_err(port_down)?,
            )
        }
    };
    let now = ctx.now();
    let d = FeedDetail {
        effective_publication: v.value.effective_publication(now),
        etag: etag("feed", &v.value.id.to_string(), v.revision),
        revision: v.revision,
        feed: v.value,
        entry_count,
        delivery,
        refused: lists_refusal(ctx).await,
    };
    Ok(tagged(status, &d.etag.clone(), &d))
}

async fn list_feeds(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let env = ctx.state.env().clone();
    let refused = lists_refusal(&ctx).await;
    let Some(pipe) = pipeline(&ctx) else {
        let source = repo_source(feeds(&ctx)?, move |_, v| {
            FeedView::of(v, Timestamp::now(env.as_ref()), refused.clone())
        });
        return ctx.list(req, source).await;
    };
    // The API's feeds and the pipeline's, evaluated together.
    let repo = feeds(&ctx)?;
    let source: Arc<dyn crate::list::export::ListSource<FeedView>> =
        Arc::new(
            move |q: crate::list::ListQuery| -> rsh_base::BoxFuture<
                'static,
                Result<crate::list::PageOut<FeedView>, ApiError>,
            > {
                let (repo, pipe, env) = (repo.clone(), pipe.clone(), env.clone());
                let refused = refused.clone();
                Box::pin(async move {
                    let now = Timestamp::now(env.as_ref());
                    let mut rows: Vec<(String, FeedView)> = repo
                        .scan(MAX_FEEDS)
                        .await?
                        .into_iter()
                        .map(|(k, v)| (k, FeedView::of(v, now, refused.clone())))
                        .collect();
                    for f in pipe.feeds().await.map_err(port_down)? {
                        let v = Versioned {
                            revision: PIPELINE_REVISION,
                            value: f,
                        };
                        rows.push((
                            v.value.id.to_string(),
                            FeedView::of(v, now, refused.clone()),
                        ));
                    }
                    Ok(crate::modules::credentials::rows::select_rows(rows, &q))
                })
            },
        );
    ctx.list(req, source).await
}

/// Most API feeds listed together with the pipeline's.
const MAX_FEEDS: usize = 10_000;

async fn create_feed(ctx: Ctx, ApiJson(body): ApiJson<NewFeed>) -> Result<Response, ApiError> {
    check_text("name", &body.name, 1, 200)?;
    if let Some(d) = &body.description {
        check_text("description", d, 0, 2000)?;
    }
    if body.kinds.is_empty() {
        return Err(ApiError::invalid_field("kinds", "at least one kind"));
    }
    if body.min_confidence > 100 {
        return Err(ApiError::invalid_field("min_confidence", "0 to 100"));
    }
    if !(3600..=90 * 86_400).contains(&body.max_ttl_secs) {
        return Err(ApiError::invalid_field(
            "max_ttl_secs",
            "1 hour to 90 days, in seconds",
        ));
    }
    if !(1..=1_000_000).contains(&body.max_entries) {
        return Err(ApiError::invalid_field("max_entries", "1 to 1 000 000"));
    }
    let (publication, approval, recipient) = match body.audience {
        Audience::Internal => {
            if body.recipient.is_some() {
                return Err(ApiError::invalid_field(
                    "recipient",
                    "only external feeds have a recipient",
                ));
            }
            (PublicationState::Active, None, None)
        }
        Audience::External => {
            let Some(rcpt) = &body.recipient else {
                return Err(ApiError::invalid_field(
                    "recipient",
                    "an external feed names its recipient",
                ));
            };
            check_text("recipient", rcpt, 1, 200)?;
            let reason = body.reason.as_deref().unwrap_or("");
            let req = request_two_person(&ctx, reason)?;
            (
                PublicationState::PendingApproval,
                Some(req),
                Some(rcpt.trim().to_owned()),
            )
        }
    };
    let feed_id = FeedId::generate(ctx.env());
    let mut approval = approval;
    if let Some(two) = approval.as_mut() {
        file_approval(
            &ctx,
            ApprovalKind::ExternalFeedPublication,
            &feed_id.to_string(),
            json!({"name": body.name.trim(), "recipient": recipient}),
            two,
        )
        .await?;
    }
    let feed = Feed {
        id: feed_id,
        name: body.name.trim().to_owned(),
        description: body.description.map(|d| d.trim().to_owned()),
        purpose: body.purpose,
        kinds: body.kinds,
        format: body.format,
        audience: body.audience,
        recipient,
        min_confidence: body.min_confidence,
        max_ttl_secs: body.max_ttl_secs,
        max_entries: body.max_entries,
        publication,
        approval,
        created_by: ctx.principal().id.clone(),
        created_at: ctx.now(),
        tlp: body.tlp,
        origin: FeedOrigin::Api,
    };
    let key = feed.id.to_string();
    let mut ev = AuditEvent::object("feed", &key).after(&feed);
    if feed.audience == Audience::External {
        // The operation's own record (`createFeed`) is the approval request `file_approval`
        // filed; the pending feed is recorded under its own action, so the request is audited
        // once.
        ev = ev
            .action("sharing.feed.request_external")
            .detail(json!({"two_person": "requested", "recipient": feed.recipient}));
        if let Some(a) = feed.approval.as_ref().and_then(|t| t.approval_id) {
            ev = ev.approval(a);
        }
    }
    // Decided before the first feed is stored (see `names`).
    let mount = ctx.port::<taxii::TaxiiMount>()?;
    names::fingerprint_type(&ctx, mount.fingerprint_type()).await?;
    ctx.audit_write(ev).await?;
    let v = feeds(&ctx)?.insert(&key, feed).await?;
    detail(&ctx, v, StatusCode::CREATED).await
}

async fn get_feed(ctx: Ctx, ApiPath(id): ApiPath<FeedId>) -> Result<Response, ApiError> {
    let v = load_feed(&ctx, id).await?;
    detail(&ctx, v, StatusCode::OK).await
}

async fn decide_feed(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<FeedId>,
    ApiJson(body): ApiJson<TwoPersonDecision>,
) -> Result<Response, ApiError> {
    let cur = load_feed(&ctx, id).await?;
    let key = id.to_string();
    if_match.check(&etag("feed", &key, cur.revision))?;
    let Some(request) = &cur.value.approval else {
        return Err(ApiError::new(ErrorCode::ApprovalNotPending)
            .detail("an internal feed has no two-person request"));
    };
    if cur.value.publication != PublicationState::PendingApproval {
        return Err(ApiError::new(ErrorCode::ApprovalNotPending));
    }
    let decided = match request.approval_id {
        Some(aid) => match decide_platform(&ctx, aid, &body).await? {
            // Approved and executed through the approvals.
            None => return detail(&ctx, load_feed(&ctx, id).await?, StatusCode::OK).await,
            Some(rejected) => decided_of(request, &rejected, TwoPersonVerdict::Reject),
        },
        None => decide_two_person(&ctx, request, &body)?,
    };
    let v = apply_feed_decision(&ctx, cur, decided, body.verdict, None).await?;
    detail(&ctx, v, StatusCode::OK).await
}

/// Records a decided external-feed request and, approved, publishes the feed.
async fn apply_feed_decision(
    ctx: &Ctx,
    cur: Versioned<Feed>,
    decided: TwoPerson,
    verdict: TwoPersonVerdict,
    approval: Option<crate::ids::ApprovalId>,
) -> Result<Versioned<Feed>, ApiError> {
    let key = cur.value.id.to_string();
    let mut next = cur.value.clone();
    next.publication = match verdict {
        TwoPersonVerdict::Approve => PublicationState::Active,
        TwoPersonVerdict::Reject => PublicationState::Rejected,
    };
    next.approval = Some(decided);
    let mut ev = AuditEvent::object("feed", &key)
        .before(&cur.value)
        .after(&next)
        .action(match verdict {
            TwoPersonVerdict::Approve => "sharing.feed.approve_external",
            TwoPersonVerdict::Reject => "sharing.feed.reject_external",
        });
    if let Some(a) = approval {
        ev = ev.approval(a);
    }
    ctx.audit_write(ev).await?;
    let v = feeds(ctx)?.update(&key, cur.revision, next).await?;
    if verdict == TwoPersonVerdict::Approve {
        engine(ctx)?
            .enable_external(&v.value)
            .await
            .map_err(port_down)?;
    }
    Ok(v)
}

async fn list_entries(
    ctx: Ctx,
    ApiPath(id): ApiPath<FeedId>,
    ListReq(req): ListReq,
) -> Result<Response, ApiError> {
    let feed = load_feed(&ctx, id).await?.value;
    if feed.origin == FeedOrigin::Pipeline
        && let Some(pipe) = pipeline(&ctx)
    {
        let source: Arc<dyn crate::list::export::ListSource<PublishedEntry>> = Arc::new(
            move |q: crate::list::ListQuery| -> rsh_base::BoxFuture<
                'static,
                Result<crate::list::PageOut<PublishedEntry>, ApiError>,
            > {
                let pipe = pipe.clone();
                Box::pin(async move { pipe.entries(id, &q).await.map_err(port_down) })
            },
        );
        return ctx.list(req, source).await;
    }
    let eng = engine(&ctx)?;
    let source: Arc<dyn crate::list::export::ListSource<PublishedEntry>> = Arc::new(
        move |q: crate::list::ListQuery| -> rsh_base::BoxFuture<
            'static,
            Result<crate::list::PageOut<PublishedEntry>, ApiError>,
        > {
            let eng = eng.clone();
            Box::pin(async move { eng.entries(id, &q).await.map_err(port_down) })
        },
    );
    ctx.list(req, source).await
}

async fn add_entries(
    ctx: Ctx,
    ApiPath(id): ApiPath<FeedId>,
    ApiJson(body): ApiJson<AddFeedEntries>,
) -> Result<Response, ApiError> {
    if body.entries.is_empty() || body.entries.len() > MAX_CANDIDATES {
        return Err(ApiError::invalid_field(
            "entries",
            format!("1 to {MAX_CANDIDATES} candidates per request"),
        ));
    }
    let feed = load_feed(&ctx, id).await?.value;
    not_pipeline(&feed)?;
    match feed.effective_publication(ctx.now()) {
        PublicationState::Active | PublicationState::PendingApproval => {}
        PublicationState::Rejected | PublicationState::Expired => {
            return Err(ApiError::new(ErrorCode::Conflict)
                .detail("publication of this feed was refused or not decided in time"));
        }
    }
    let eng = engine(&ctx)?;
    let now = ctx.now();
    let preview = eng
        .preview(&feed, &body.entries, now)
        .await
        .map_err(port_down)?;
    let mut codes: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &preview.rejected {
        let c = codes.entry(r.reason.as_str()).or_insert(0);
        *c = c.saturating_add(1);
    }
    ctx.audit(
        AuditEvent::object("feed", id)
            .after(&body.entries)
            .action("sharing.feed.publish")
            .detail(json!({
                "candidates": body.entries.len(),
                "accepted": preview.accepted.len(),
                "rejected": preview.rejected.len(),
                "rejections": codes,
            })),
    )
    .await?;
    let report = eng
        .publish(&feed, &body.entries, &ctx.principal().id, now)
        .await
        .map_err(port_down)?;
    Ok((StatusCode::OK, axum::Json(report)).into_response())
}

fn allow_repo(ctx: &Ctx) -> Result<Arc<dyn Repository<AllowEntry>>, ApiError> {
    ctx.port::<dyn Repository<AllowEntry>>()
}

async fn list_allow(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let refused = lists_refusal(&ctx).await;
    let source = repo_source(allow_repo(&ctx)?, move |_, v| {
        AllowView::of(v, refused.clone())
    });
    ctx.list(req, source).await
}

async fn create_allow(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewAllowEntry>,
) -> Result<Response, ApiError> {
    check_text("note", &body.note, 0, 1000)?;
    let value = canonical_allow_value(
        body.kind,
        &body.value,
        body.algorithm,
        body.method.as_deref(),
        &GuardPolicy::default(),
    )
    .map_err(|m| ApiError::invalid_field("value", m))?;
    let held = allow_repo(&ctx)?
        .scan_readable(values::MAX_LIST_ENTRIES)
        .await?
        .len();
    check_room(held, values::MAX_LIST_ENTRIES, "allow_entry")?;
    let entry = AllowEntry {
        id: AllowEntryId::generate(ctx.env()),
        category: body.category,
        kind: body.kind,
        value,
        algorithm: body.algorithm,
        method: body.method.map(|m| m.to_ascii_lowercase()),
        note: body.note.trim().to_owned(),
        created_by: ctx.principal().id.clone(),
        created_at: ctx.now(),
        updated_at: None,
    };
    let key = entry.id.to_string();
    ctx.audit_write(AuditEvent::object("allow_entry", &key).after(&entry))
        .await?;
    let stored = allow_repo(&ctx)?.insert(&key, entry).await?;
    let v = AllowView::of(stored, lists_refusal(&ctx).await);
    Ok(tagged(StatusCode::CREATED, &v.etag.clone(), &v))
}

fn disclosures(ctx: &Ctx) -> Result<Arc<dyn Repository<Disclosure>>, ApiError> {
    ctx.port::<dyn Repository<Disclosure>>()
}

async fn list_disclosures(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let env = ctx.state.env().clone();
    let source = repo_source(disclosures(&ctx)?, move |_, v| {
        DisclosureView::of(v, Timestamp::now(env.as_ref()))
    });
    ctx.list(req, source).await
}

/// Largest raw request in a disclosure.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

fn validate_disclosure(b: &NewDisclosure) -> Result<Vec<u8>, ApiError> {
    check_text("recipient", &b.recipient, 1, 200)?;
    check_text("title", &b.title, 1, 300)?;
    check_text("summary", &b.summary, 1, 20_000)?;
    check_text("product", &b.product, 1, 200)?;
    check_list("affected_builds", &b.affected_builds, 100, 200)?;
    check_list("unaffected_builds", &b.unaffected_builds, 100, 200)?;
    check_list("related", &b.related, 50, 200)?;
    check_text("lab_result", &b.lab_result, 1, 20_000)?;
    check_text("contact", &b.contact, 1, 300)?;
    if b.protocol.is_empty()
        || b.protocol.len() > 32
        || !b
            .protocol
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(ApiError::invalid_field(
            "protocol",
            "1 to 32 characters `[a-z0-9-]`",
        ));
    }
    if b.sessions.len() > 100 {
        return Err(ApiError::invalid_field("sessions", "at most 100 sessions"));
    }
    match &b.request_base64 {
        None => Ok(Vec::new()),
        Some(s) => {
            // 4 base64 characters carry 3 bytes.
            if s.len() > MAX_REQUEST_BYTES.saturating_mul(4) / 3 + 4 {
                return Err(ApiError::invalid_field(
                    "request_base64",
                    "at most 256 KiB once decoded",
                ));
            }
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|_| ApiError::invalid_field("request_base64", "not standard base64"))
        }
    }
}

async fn create_disclosure(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewDisclosure>,
) -> Result<Response, ApiError> {
    let request = validate_disclosure(&body)?;
    let mut approval = request_two_person(&ctx, &body.reason)?;
    authorise_internals(&ctx, body.include_internals).await?;
    let filter = if body.include_internals {
        None
    } else {
        Some(filter_for(&ctx).await?)
    };
    let id = DisclosureId::generate(ctx.env());
    let content = DisclosureContent {
        reference: id.to_string(),
        title: body.title.trim().to_owned(),
        summary: body.summary,
        product: body.product.trim().to_owned(),
        affected_builds: body.affected_builds,
        unaffected_builds: body.unaffected_builds,
        protocol: body.protocol,
        request,
        lab_result: body.lab_result,
        first_seen: body.first_seen,
        sources: body.sources,
        related: body.related,
        contact: body.contact,
    };
    let now = ctx.now();
    let built = ctx
        .port::<dyn DisclosurePackager>()?
        .build(&content, filter.as_ref(), &ctx.principal().id, now)
        .await
        .map_err(port_down)?;
    file_approval(
        &ctx,
        ApprovalKind::Disclosure,
        &id.to_string(),
        json!({"name": built.title, "recipient": body.recipient.trim()}),
        &mut approval,
    )
    .await?;
    let d = Disclosure {
        id,
        recipient: body.recipient.trim().to_owned(),
        recipient_kind: body.recipient_kind,
        title: built.title,
        product: built.product,
        protocol: content.protocol.clone(),
        sessions: body.sessions,
        novelty_candidate: body.novelty_candidate,
        include_internals: body.include_internals,
        redactions: built.redactions,
        package: built.manifest,
        state: DisclosureState::PendingApproval,
        delivery: DeliveryState::NotSent,
        delivery_detail: None,
        approval,
        tlp: body.tlp,
    };
    let key = id.to_string();
    // The operation's own record (`createDisclosure`) is the approval request `file_approval`
    // filed; the disclosure is recorded under its own action, so the request is audited once.
    let approval_id = d.approval.approval_id;
    let mut ev = AuditEvent::object("disclosure", &key)
        .after(&d)
        .action("sharing.disclosure.request");
    if let Some(a) = approval_id {
        ev = ev.approval(a);
    }
    ctx.audit_write(ev.detail(json!({
        "two_person": "requested",
        "recipient": d.recipient,
        "include_internals": d.include_internals,
        "redactions": d.redactions,
        "manifest_sha256": d.package.manifest_sha256,
    })))
    .await?;
    let v = DisclosureView::of(disclosures(&ctx)?.insert(&key, d).await?, now);
    Ok(tagged(StatusCode::CREATED, &v.etag.clone(), &v))
}

async fn load_disclosure(ctx: &Ctx, id: DisclosureId) -> Result<Versioned<Disclosure>, ApiError> {
    disclosures(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("disclosure"))
}

async fn get_disclosure(
    ctx: Ctx,
    ApiPath(id): ApiPath<DisclosureId>,
) -> Result<Response, ApiError> {
    let v = DisclosureView::of(load_disclosure(&ctx, id).await?, ctx.now());
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

async fn decide_disclosure(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<DisclosureId>,
    ApiJson(body): ApiJson<TwoPersonDecision>,
) -> Result<Response, ApiError> {
    let cur = load_disclosure(&ctx, id).await?;
    let key = id.to_string();
    if_match.check(&etag("disclosure", &key, cur.revision))?;
    if cur.value.state != DisclosureState::PendingApproval {
        return Err(ApiError::new(ErrorCode::ApprovalNotPending));
    }
    let decided = match cur.value.approval.approval_id {
        Some(aid) => match decide_platform(&ctx, aid, &body).await? {
            None => {
                let view = DisclosureView::of(load_disclosure(&ctx, id).await?, ctx.now());
                return Ok(tagged(StatusCode::OK, &view.etag.clone(), &view));
            }
            Some(rejected) => decided_of(&cur.value.approval, &rejected, TwoPersonVerdict::Reject),
        },
        None => decide_two_person(&ctx, &cur.value.approval, &body)?,
    };
    let v = apply_disclosure_decision(&ctx, cur, decided, body.verdict, None).await?;
    let view = DisclosureView::of(v, ctx.now());
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

/// Records a decided disclosure request and, approved, hands the package to the channel.
async fn apply_disclosure_decision(
    ctx: &Ctx,
    cur: Versioned<Disclosure>,
    decided: TwoPerson,
    verdict: TwoPersonVerdict,
    approval: Option<crate::ids::ApprovalId>,
) -> Result<Versioned<Disclosure>, ApiError> {
    let key = cur.value.id.to_string();
    let mut next = cur.value.clone();
    next.approval = decided;
    next.state = match verdict {
        TwoPersonVerdict::Approve => DisclosureState::Approved,
        TwoPersonVerdict::Reject => DisclosureState::Rejected,
    };
    let mut ev = AuditEvent::object("disclosure", &key)
        .before(&cur.value)
        .after(&next)
        .action(match verdict {
            TwoPersonVerdict::Approve => "sharing.disclosure.approve",
            TwoPersonVerdict::Reject => "sharing.disclosure.reject",
        });
    if let Some(a) = approval {
        ev = ev.approval(a);
    }
    ctx.audit(ev).await?;
    let repo = disclosures(ctx)?;
    let mut v = repo.update(&key, cur.revision, next).await?;
    if verdict == TwoPersonVerdict::Approve {
        let outcome = ctx.port::<dyn DisclosureChannel>()?.deliver(&v.value).await;
        let mut delivered = v.value.clone();
        match outcome {
            Ok(o) => {
                delivered.delivery = o.state;
                delivered.delivery_detail = Some(crate::error::clip(&o.detail, 500));
            }
            Err(e) => {
                tracing::error!(error = %e, disclosure = %key, "disclosure channel failed");
                delivered.delivery = DeliveryState::Failed;
                delivered.delivery_detail = Some("the disclosure channel failed".to_owned());
            }
        }
        ctx.audit_write(
            AuditEvent::object("disclosure", &key)
                .before(&v.value)
                .after(&delivered)
                .action("sharing.disclosure.deliver")
                .detail(json!({"delivery": delivered.delivery.as_str()})),
        )
        .await?;
        v = repo.update(&key, v.revision, delivered).await?;
    }
    Ok(v)
}
