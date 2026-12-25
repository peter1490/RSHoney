//! Profile studio and fidelity lab (docs/05 §2.11, docs/03 §7, §9, §10): the profile list
//! (registered versions beside the registry's bundles), fidelity scorecards and diffs from the
//! lab, probe corpora, the miss queue (replay in the lab, close), the release pipeline and the
//! vuln packs of a decoy.
//!
//! Safety rules:
//! - `promoteProfileVersion` moves a version only from `development` to `canary` and from
//!   `canary` to `fleet`, and refuses a version whose fidelity gate has not passed or whose
//!   bundle signature is not verified unless a gate override is used; an override is requested
//!   by one person and executed by another (both human, distinct, within the approval time to
//!   live, against the same version revision and the same blockers). A rejected signature or a
//!   digest that differs from the registry's cannot be overridden.
//! - `setDecoyVulnPacks` goes through the fleet's checked, audited and signed publication path
//!   ([`crate::modules::fleet::exposure::commit`]).

pub mod counted;
pub mod lab;
pub mod model;
pub mod ports;
pub mod registry;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::fleet::Decoy;
use rsh_core::{ProfileRef, Sha256Digest};
use serde::Serialize;
use serde_json::{Value, json};

use crate::app::{ApiJson, ApiPath, ApiQuery, Ctx, ListReq, Registrar, tagged};
use crate::audit::{AuditEvent, digest_of};
use crate::authz::approvals::{
    ApprovalExecutor, ApprovalKind, ApprovalRequest, ApprovalStatus, Prepared,
};
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::{IfMatch, etag};
use crate::ids::{ApprovalId, LabReplayId, MissId};
use crate::inventory::FIDELITY_LAB;
use crate::list::eval::select;
use crate::list::export::ListSource;
use crate::list::{ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::fleet::delivery::{BundleObjects, BundleRelease};
use crate::modules::fleet::exposure::{self, DecoyChange};
use crate::modules::fleet::model::{ProfileVersion, ReleaseChannel, publish_channel_change};
use crate::modules::sessions::marks;
use crate::modules::shared::{Resource, Stored, View, load, repo_of, repo_source};
use crate::store::{Repository, StoreError, Versioned};
use lab::model::{DriftSummary, LabPresence};
use lab::settlement_entry;
use model::{
    BundleRecord, CloseMiss, CorpusSet, DiffQuery, GateOverride, GateState, GateStatus, LabJob,
    LabJobState, Miss, MissClosure, MissResolution, MissStats, MissStatus, MissView, NotReplayable,
    OverrideInput, OverrideStatus, ProfileDiff, ProfileScorecard, ProfileSummary, PromoteVersion,
    PromotionOutcome, PromotionStatus, ReplayAccepted, ReplayMiss, ScorecardQuery, SetVulnPacks,
    SignatureStatus, VersionScore, VersionSummary,
};
use ports::{FidelityLab, MemoryLab, ProfileRegistry};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "profiles",
    title: "Profile studio and fidelity lab",
    description: "Profile registry, fidelity scorecards, difference viewer, corpora, miss queue, vuln packs, release pipeline.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const MANAGE: Access = Access::Permission(Permission::DeceptionManage);
const SCAN: usize = 100_000;
/// Most versions shown per profile on a scorecard.
const MAX_VERSIONS: usize = 200;
/// Most lab replays kept on a miss.
const MAX_REPLAYS: usize = 20;
/// Most packs per binding.
pub const MAX_PACKS: usize = 64;

/// Registers the routes and ports.
pub fn register(r: &mut Registrar) {
    // The registry is the uploaded releases, read as they are stored.
    let releases = r.repository::<BundleRelease>("bundle_release", 100_000);
    let objects = r.port(|| Arc::new(BundleObjects::memory()));
    let trust = r.port(|| Arc::new(registry::BundleTrust::default()));
    let derived = r.repository::<registry::Derived>("profile_record", 10_000);
    r.port(move || {
        Arc::new(registry::ReleaseRegistry::new(
            releases, derived, objects, trust,
        )) as Arc<dyn ProfileRegistry>
    });
    r.port(|| Arc::new(MemoryLab::default()) as Arc<dyn FidelityLab>);
    r.repository::<CorpusSet>("corpus_set", 10_000);
    r.repository::<Miss>("miss", 100_000);
    r.repository::<GateOverride>("gate_override", 10_000);
    r.approval_executor(
        ApprovalKind::ProfileGateOverride,
        Arc::new(GateOverrideExecutor),
    );
    lab::register(r);

    r.add(
        Op::get("/api/v1/profiles", "listProfiles", READ)
            .summary("List profiles with versions")
            .describe(
                "One row per profile name: every version registered for deployment (with its \
                 channel) or known to the profile registry (with its signature and gate), the \
                 decoys bound and the open misses.",
            )
            .list::<ProfileSummary, NoParams>(ListSpec {
                fields: model::profile_fields,
                default_sort: "name",
            }),
        list_profiles,
    );
    r.add(
        Op::get(
            "/api/v1/profiles/{name}/scorecard",
            "getFidelityScorecard",
            READ,
        )
        .summary("Fidelity scorecard per layer")
        .describe(
            "Per version (most advanced channel first): the registry's gate and signature and \
                 the lab's latest scorecard (layers: bytes, tools, timing, fingerprints, \
                 detectors, consistency; corpus sets), plus the profile's miss statistics.",
        )
        .path_param::<String>("name", "Profile name.")
        .query::<ScorecardQuery>()
        .ok::<ProfileScorecard>(200, "The scorecard.")
        .error(crate::error::ErrorCode::NotConfigured),
        scorecard,
    );
    r.add(
        Op::get("/api/v1/profiles/{name}/diff", "getProfileDiff", READ)
            .summary("Reference bytes beside decoy bytes")
            .describe(
                "The lab's latest comparison of a version (default: the version on the most \
                 advanced channel) with its reference: per probe, each difference with the \
                 reference's bytes (`expected`) beside the decoy's (`actual`).",
            )
            .path_param::<String>("name", "Profile name.")
            .query::<DiffQuery>()
            .ok::<ProfileDiff>(200, "The diff.")
            .error(crate::error::ErrorCode::NotConfigured),
        diff,
    );
    r.add(
        Op::get("/api/v1/corpora", "listCorpora", READ)
            .summary("List probe corpora")
            .list::<CorpusSet, NoParams>(ListSpec {
                fields: model::corpus_fields,
                default_sort: "set",
            }),
        list_corpora,
    );
    r.add(
        Op::get("/api/v1/misses", "listMisses", READ)
            .summary("Miss queue")
            .describe("Requests that had no exact answer, aggregated by profile version and request shape.")
            .list::<MissView, NoParams>(ListSpec {
                fields: model::miss_fields,
                default_sort: "-last_seen",
            }),
        list_misses,
    );
    r.add(
        Op::post("/api/v1/misses/{id}/replay", "replayMiss", MANAGE)
            .summary("Replay a miss in the lab")
            .describe(
                "Queues a replay of the raw request against the reference in the lab (no egress, \
                 reverted afterwards) and returns the job. Refused with `conflict` for a closed \
                 miss or while a replay is queued, and with `policy_violation` when no request \
                 that can be replayed was kept (`not_replayable` of the miss says why). A kept \
                 request marked `credential` needs `credentials.cleartext` as well, and \
                 the replay is recorded as a reveal.",
            )
            .path_param::<MissId>("id", "Miss identifier.")
            .body::<ReplayMiss>()
            .body_example(json!({"reference": "unpatched"}))
            .ok::<ReplayAccepted>(202, "The queued job and the miss.")
            .errors(&[
                ErrorCode::Conflict,
                ErrorCode::PolicyViolation,
                ErrorCode::GrantRequired,
            ])
            .error(crate::error::ErrorCode::NotConfigured),
        replay_miss,
    );
    r.add(
        Op::post("/api/v1/misses/{id}/close", "closeMiss", MANAGE)
            .summary("Close a miss")
            .describe(
                "`fixed` names the version that answers it (same profile, registered, not the \
                 version that missed); `duplicate` names the other miss.",
            )
            .path_param::<MissId>("id", "Miss identifier.")
            .if_match()
            .body::<CloseMiss>()
            .body_example(json!({"resolution": "fixed", "fixed_in": "acme-portal@1.4.3"}))
            .ok::<MissView>(200, "The closed miss.")
            .etag()
            .error(ErrorCode::Conflict),
        close_miss,
    );
    r.add(
        Op::post(
            "/api/v1/profile-versions/{id}/promote",
            "promoteProfileVersion",
            MANAGE,
        )
        .summary("Promote a profile version (development, canary, fleet)")
        .describe(
            "Moves a version from `development` to `canary` or from `canary` to `fleet`. \
                 Refused with `policy_violation` (each blocker in `errors`) when the fidelity \
                 gate has not passed or the bundle signature is not verified, unless a gate \
                 override is used: a first person sends `override.reason` (202, \
                 `pending_approval`, the request in `gate_override`), a second person sends \
                 `override.request` with that identifier (200, `promoted`). Both must be human \
                 and distinct; the request expires after the approval time to live and goes \
                 stale when the version or its blockers change. A rejected signature, or a \
                 registry digest that differs from the registered one, cannot be overridden.",
        )
        .path_param::<String>("id", "Profile version key (`name@version`).")
        .if_match()
        .body::<PromoteVersion>()
        .body_example(json!({"channel": "canary"}))
        .ok::<PromotionOutcome>(200, "Promoted.")
        .ok::<PromotionOutcome>(
            202,
            "A gate override was requested; a second person must execute it.",
        )
        .etag()
        .errors(&[
            ErrorCode::Conflict,
            ErrorCode::PolicyViolation,
            ErrorCode::HumanRequired,
            ErrorCode::SelfApprovalForbidden,
            ErrorCode::ApprovalExpired,
            ErrorCode::ApprovalNotPending,
            ErrorCode::ApprovalAlreadyExecuted,
            ErrorCode::ApprovalStale,
        ]),
        promote,
    );
    r.add(
        Op::put("/api/v1/decoys/{id}/vuln-packs", "setDecoyVulnPacks", MANAGE)
            .summary("Enable or disable vuln packs on a decoy")
            .describe(
                "Sets the packs of the listed bindings (other bindings keep theirs). Each pack \
                 must exist in the registry's bundle of that version. A deployed decoy's change \
                 is checked against the desired-state validation and the world rules before \
                 anything is written, then carried to the nodes by a new signed desired state.",
            )
            .path_param::<rsh_core::DecoyId>("id", "Decoy identifier.")
            .if_match()
            .body::<SetVulnPacks>()
            .body_example(json!({"profiles": [{"profile": "acme-portal@1.4.2", "vuln_packs": ["cve-2099-0001"]}]}))
            .ok::<DecoyChange>(200, "The decoy and the publication.")
            .etag()
            .errors(&[ErrorCode::PolicyViolation, ErrorCode::Conflict]),
        set_vuln_packs,
    );
}

// ---------------------------------------------------------------------------------------------
// Helpers

fn registry(ctx: &Ctx) -> Result<Arc<dyn ProfileRegistry>, ApiError> {
    ctx.port::<dyn ProfileRegistry>()
}

fn misses(ctx: &Ctx) -> Result<Arc<dyn Repository<Miss>>, ApiError> {
    ctx.port::<dyn Repository<Miss>>()
}

fn overrides(ctx: &Ctx) -> Result<Arc<dyn Repository<GateOverride>>, ApiError> {
    ctx.port::<dyn Repository<GateOverride>>()
}

/// A list source over rows computed for one request.
fn rows_source<T: Serialize + Clone + Send + Sync + 'static>(
    rows: Vec<(String, T)>,
) -> Arc<dyn ListSource<T>> {
    let rows: Arc<Vec<(String, T, Value)>> = Arc::new(
        rows.into_iter()
            .map(|(id, t)| {
                let j = serde_json::to_value(&t).unwrap_or(Value::Null);
                (id, t, j)
            })
            .collect(),
    );
    Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<T>, ApiError>> {
            let rows = rows.clone();
            Box::pin(async move {
                let sel = select(rows.iter().map(|(id, _, j)| (id.as_str(), j)), &q);
                let index: HashMap<&str, &T> =
                    rows.iter().map(|(id, t, _)| (id.as_str(), t)).collect();
                Ok(PageOut {
                    items: sel
                        .ids
                        .iter()
                        .filter_map(|id| index.get(id.as_str()).map(|t| (*t).clone()))
                        .collect(),
                    next: sel.next,
                    total: Some(sel.total),
                })
            })
        },
    )
}

/// Validates a profile name from the path.
fn profile_name(name: &str) -> Result<(), ApiError> {
    ProfileRef::new(name, "0").map(|_| ()).map_err(|_| {
        ApiError::invalid_param(
            Location::Path,
            "name",
            "1–128 characters of lowercase letters, digits, `.`, `_`, `-`",
        )
    })
}

/// Order of channels, most advanced first (registry-only versions after development).
fn channel_rank(c: Option<ReleaseChannel>) -> u8 {
    match c {
        Some(ReleaseChannel::Fleet) => 0,
        Some(ReleaseChannel::Canary) => 1,
        Some(ReleaseChannel::Development) => 2,
        None => 3,
        Some(ReleaseChannel::Withdrawn) => 4,
    }
}

/// Every version of `name` (or of every profile when `name` is `None`): registered versions and
/// registry bundles, keyed `name@version`.
struct Known {
    registered: BTreeMap<String, Versioned<Stored<ProfileVersion>>>,
    bundles: BTreeMap<String, BundleRecord>,
}

async fn known(ctx: &Ctx, name: Option<&str>) -> Result<Known, ApiError> {
    let keep = |p: &ProfileRef| name.is_none_or(|n| p.name() == n);
    let registered = repo_of::<ProfileVersion>(ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .filter(|(_, v)| keep(&v.value.spec.profile))
        .collect();
    let bundles = registry(ctx)?
        .list(SCAN)
        .await?
        .into_iter()
        .filter(|b| keep(&b.profile))
        .map(|b| (b.profile.to_string(), b))
        .collect();
    Ok(Known {
        registered,
        bundles,
    })
}

impl Known {
    fn refs(&self) -> Vec<ProfileRef> {
        let mut out: BTreeMap<String, ProfileRef> = BTreeMap::new();
        for v in self.registered.values() {
            out.insert(
                v.value.spec.profile.to_string(),
                v.value.spec.profile.clone(),
            );
        }
        for b in self.bundles.values() {
            out.insert(b.profile.to_string(), b.profile.clone());
        }
        out.into_values().collect()
    }
    fn channel(&self, p: &ProfileRef) -> Option<ReleaseChannel> {
        self.registered
            .get(&p.to_string())
            .map(|v| v.value.spec.channel)
    }
    /// Versions, most advanced channel first, then newest version string first.
    fn ordered(&self) -> Vec<ProfileRef> {
        let mut refs = self.refs();
        refs.sort_by(|a, b| {
            channel_rank(self.channel(a))
                .cmp(&channel_rank(self.channel(b)))
                .then_with(|| b.version().cmp(a.version()))
        });
        refs
    }
}

fn miss_stats(misses: &[Miss]) -> MissStats {
    let mut s = MissStats::default();
    let mut hours = Vec::new();
    for m in misses {
        match m.status {
            MissStatus::Open => s.open = s.open.saturating_add(1),
            MissStatus::Replaying | MissStatus::Replayed => s.in_lab = s.in_lab.saturating_add(1),
            MissStatus::Closed => s.closed = s.closed.saturating_add(1),
        }
        s.requests = s.requests.saturating_add(m.count);
        if let Some(c) = &m.closure {
            let secs = c
                .closed_at
                .unix_seconds()
                .saturating_sub(m.first_seen.unix_seconds());
            hours.push(u64::try_from(secs.max(0)).unwrap_or(0) / 3600);
        }
    }
    hours.sort_unstable();
    s.median_hours_to_close = hours.get(hours.len() / 2).copied();
    s
}

fn miss_view(id: &str, v: Versioned<Miss>) -> MissView {
    MissView {
        etag: etag("miss", id, v.revision),
        revision: v.revision,
        not_replayable: v.value.request.not_replayable(),
        miss: v.value,
    }
}

/// The gate of a bundle the registry does not know: nothing measured.
fn unknown_gate() -> GateState {
    GateState {
        status: GateStatus::NotMeasured,
        reasons: vec!["the profile registry does not know this bundle".to_owned()],
        measured_at: None,
    }
}

/// `v` with what its platform approval has since decided: an override rejected or withdrawn
/// through `/api/v1/approvals` (which knows nothing of this record) is closed the first time
/// anything reads it, so that a new one can be requested.
async fn settle_override(
    ctx: &Ctx,
    v: Versioned<GateOverride>,
) -> Result<Versioned<GateOverride>, ApiError> {
    if v.value.status != OverrideStatus::Pending {
        return Ok(v);
    }
    let id = v.value.id;
    let Some(approval) = ctx.state.approvals().repo().get(&id.to_string()).await? else {
        return Ok(v);
    };
    let status = match approval.value.status {
        ApprovalStatus::Rejected => OverrideStatus::Rejected,
        ApprovalStatus::Cancelled => OverrideStatus::Cancelled,
        _ => return Ok(v),
    };
    let mut next = v.value.clone();
    next.status = status;
    next.comment = approval.value.decision_comment.clone();
    let mut entry = settlement_entry(
        &ctx.state,
        ctx.now(),
        "profiles.version.override_settle",
        "gate_override",
        id.to_string(),
        id,
    );
    entry.detail = Some(json!({
        "status": status.as_str(),
        "decided_by": approval.value.decided_by,
    }));
    if let Err(e) = ctx.state.audit_log().append(entry).await {
        tracing::error!(error = %e, "audit write failed: override left pending");
        return Err(ApiError::new(ErrorCode::AuditUnavailable));
    }
    let repo = overrides(ctx)?;
    match repo.update(&id.to_string(), v.revision, next).await {
        Ok(v) => Ok(v),
        // Settled meanwhile by another read.
        Err(StoreError::Conflict { .. }) => Ok(repo.get(&id.to_string()).await?.unwrap_or(v)),
        Err(e) => Err(e.into()),
    }
}

/// Every gate override, those decided through the platform approval closed.
async fn settled_overrides(ctx: &Ctx) -> Result<Vec<Versioned<GateOverride>>, ApiError> {
    let mut out = Vec::new();
    for (_, v) in overrides(ctx)?.scan(SCAN).await? {
        out.push(settle_override(ctx, v).await?);
    }
    Ok(out)
}

/// The latest gate override of each version, by `name@version`.
async fn latest_overrides(ctx: &Ctx) -> Result<HashMap<String, GateOverride>, ApiError> {
    let mut out: HashMap<String, GateOverride> = HashMap::new();
    for o in settled_overrides(ctx).await? {
        let o = o.value;
        let key = o.version.to_string();
        if out
            .get(&key)
            .is_none_or(|p| (p.requested_at, p.id) < (o.requested_at, o.id))
        {
            out.insert(key, o);
        }
    }
    Ok(out)
}

/// The fidelity gate the registry records for `profile`.
async fn gate_of(ctx: &Ctx, profile: &ProfileRef) -> Result<GateStatus, ApiError> {
    Ok(registry(ctx)?
        .get(profile)
        .await?
        .map_or(GateStatus::NotMeasured, |b| b.gate.status))
}

// ---------------------------------------------------------------------------------------------
// Profiles, scorecards, diffs, corpora

async fn list_profiles(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let k = known(&ctx, None).await?;
    let decoys = repo_of::<Decoy>(&ctx)?.scan(SCAN).await?;
    let mut bound: HashMap<String, u64> = HashMap::new();
    let mut bound_by_name: HashMap<String, u64> = HashMap::new();
    for (_, d) in &decoys {
        let mut names = std::collections::BTreeSet::new();
        for b in &d.value.spec.profiles {
            let c = bound.entry(b.profile.to_string()).or_default();
            *c = c.saturating_add(1);
            names.insert(b.profile.name().to_owned());
        }
        for n in names {
            let c = bound_by_name.entry(n).or_default();
            *c = c.saturating_add(1);
        }
    }
    let overrides = latest_overrides(&ctx).await?;
    let mut open: HashMap<String, u64> = HashMap::new();
    for (_, m) in misses(&ctx)?.scan(SCAN).await? {
        if m.value.status != MissStatus::Closed {
            let c = open.entry(m.value.profile.name().to_owned()).or_default();
            *c = c.saturating_add(1);
        }
    }
    let mut rows: BTreeMap<String, ProfileSummary> = BTreeMap::new();
    for p in k.refs() {
        let key = p.to_string();
        let reg = k.registered.get(&key).map(|v| &v.value.spec);
        let bundle = k.bundles.get(&key);
        let summary = rows
            .entry(p.name().to_owned())
            .or_insert_with(|| ProfileSummary {
                name: p.name().to_owned(),
                versions: Vec::new(),
                fleet: None,
                canary: None,
                decoys: bound_by_name.get(p.name()).copied().unwrap_or(0),
                open_misses: open.get(p.name()).copied().unwrap_or(0),
            });
        match reg.map(|r| r.channel) {
            Some(ReleaseChannel::Fleet) => summary.fleet = Some(p.version().to_owned()),
            Some(ReleaseChannel::Canary) => summary.canary = Some(p.version().to_owned()),
            _ => {}
        }
        summary.versions.push(VersionSummary {
            version: p.version().to_owned(),
            channel: reg.map(|r| r.channel),
            bundle_sha256: reg.map(|r| r.bundle_sha256),
            signature: bundle.map(|b| b.signature.status),
            gate: bundle.map(|b| b.gate.status),
            digest_matches: reg
                .zip(bundle)
                .map(|(r, b)| r.bundle_sha256 == b.bundle_sha256),
            decoys: bound.get(&key).copied().unwrap_or(0),
            gate_override: overrides.get(&key).cloned(),
            profile: p,
        });
    }
    let rows = rows.into_iter().collect();
    ctx.list(req, rows_source(rows)).await
}

async fn scorecard(
    ctx: Ctx,
    ApiPath(name): ApiPath<String>,
    ApiQuery(q): ApiQuery<ScorecardQuery>,
) -> Result<Json<ProfileScorecard>, ApiError> {
    profile_name(&name)?;
    let only = match q.version.as_deref() {
        Some(v) => Some(ProfileRef::new(&name, v).map_err(|_| {
            ApiError::invalid_param(Location::Query, "version", "not a valid version")
        })?),
        None => None,
    };
    let k = known(&ctx, Some(&name)).await?;
    let refs: Vec<ProfileRef> = k
        .ordered()
        .into_iter()
        .filter(|p| only.as_ref().is_none_or(|o| o == p))
        .take(MAX_VERSIONS)
        .collect();
    if refs.is_empty() {
        return Err(ApiError::not_found("profile version"));
    }
    let lab = ctx.port::<dyn FidelityLab>()?;
    let drifts = ctx.port::<dyn Repository<DriftSummary>>()?;
    let mut overrides = latest_overrides(&ctx).await?;
    let mut versions = Vec::with_capacity(refs.len());
    for p in refs {
        let key = p.to_string();
        let bundle = k.bundles.get(&key);
        versions.push(VersionScore {
            channel: k.channel(&p),
            gate: bundle.map_or_else(unknown_gate, |b| b.gate.clone()),
            signature: bundle.map(|b| b.signature.clone()),
            scorecard: lab.scorecard(&p).await?,
            drift: drifts.get(&key).await?.map(|v| v.value),
            gate_override: overrides.remove(&key),
            profile: p,
        });
    }
    let all: Vec<Miss> = misses(&ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value)
        .filter(|m| m.profile.name() == name)
        .collect();
    Ok(Json(ProfileScorecard {
        profile: name,
        versions,
        misses: miss_stats(&all),
    }))
}

async fn diff(
    ctx: Ctx,
    ApiPath(name): ApiPath<String>,
    ApiQuery(q): ApiQuery<DiffQuery>,
) -> Result<Json<ProfileDiff>, ApiError> {
    profile_name(&name)?;
    let limit = q.limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(ApiError::invalid_param(
            Location::Query,
            "limit",
            "1 to 500",
        ));
    }
    if q.probe
        .as_ref()
        .is_some_and(|p| p.is_empty() || p.len() > 300)
    {
        return Err(ApiError::invalid_param(
            Location::Query,
            "probe",
            "1 to 300 characters",
        ));
    }
    let version = match q.version.as_deref() {
        Some(v) => ProfileRef::new(&name, v).map_err(|_| {
            ApiError::invalid_param(Location::Query, "version", "not a valid version")
        })?,
        None => {
            let k = known(&ctx, Some(&name)).await?;
            let mut ordered = k.ordered();
            if ordered.is_empty() {
                return Err(ApiError::not_found("profile version"));
            }
            ordered.swap_remove(0)
        }
    };
    let mut report = ctx
        .port::<dyn FidelityLab>()?
        .diff(&version)
        .await?
        .ok_or_else(|| ApiError::not_found("diff"))?;
    let total = report.probes.len();
    let failed_only = q.failed_only.unwrap_or(false);
    report
        .probes
        .retain(|p| q.probe.as_ref().is_none_or(|w| &p.probe == w) && (!failed_only || !p.passed));
    report
        .probes
        .truncate(usize::try_from(limit).unwrap_or(100));
    let omitted = u64::try_from(total.saturating_sub(report.probes.len())).unwrap_or(u64::MAX);
    Ok(Json(ProfileDiff { report, omitted }))
}

async fn list_corpora(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = ctx.port::<dyn Repository<CorpusSet>>()?;
    ctx.list(req, repo_source(repo, |_, v| v.value)).await
}

// ---------------------------------------------------------------------------------------------
// Misses

async fn list_misses(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = misses(&ctx)?;
    ctx.list(req, repo_source(repo, |id, v| miss_view(&id, v)))
        .await
}

fn reference_ok(r: &str) -> bool {
    (1..=64).contains(&r.len())
        && r.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

async fn load_miss(ctx: &Ctx, key: &str) -> Result<Versioned<Miss>, ApiError> {
    misses(ctx)?
        .get(key)
        .await?
        .ok_or_else(|| ApiError::not_found("miss"))
}

async fn replay_miss(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
    ApiJson(body): ApiJson<ReplayMiss>,
) -> Result<Response, ApiError> {
    if body.reference.as_deref().is_some_and(|r| !reference_ok(r)) {
        return Err(ApiError::invalid_field(
            "reference",
            "1–64 characters of lowercase letters, digits, `.`, `_`, `-`",
        ));
    }
    let cur = load_miss(&ctx, &key).await?;
    let m = &cur.value;
    if m.status == MissStatus::Closed {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the miss is closed"));
    }
    if m.replays
        .iter()
        .any(|j| matches!(j.state, LabJobState::Queued | LabJobState::Running))
    {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("a replay of this miss is already queued or running"));
    }
    let not_replayable = m.request.not_replayable();
    let (Some(request_sha256), None) = (m.request.request_sha256, not_replayable) else {
        let why = match not_replayable {
            Some(NotReplayable::Rebuilt) => {
                "the kept request was rebuilt (HTTP/2 has no such bytes on the wire): it is not \
                 the client's request"
            }
            Some(NotReplayable::Cut) => {
                "the kept request is cut: a replay would not be the client's request"
            }
            Some(NotReplayable::NotKept) | None => {
                "the raw request of this miss was not kept: there is nothing to replay"
            }
        };
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(why));
    };
    let job = LabJob {
        id: LabReplayId::generate(ctx.env()),
        miss: m.id,
        profile: m.profile.clone(),
        reference: body.reference.clone(),
        request_sha256,
        state: LabJobState::Queued,
        queued_at: ctx.now(),
        queued_by: ctx.principal().id.clone(),
        worker: None,
        response: None,
        provenance: None,
        detail: None,
    };
    let mut next = m.clone();
    next.status = MissStatus::Replaying;
    next.replays.push(job.clone());
    let excess = next.replays.len().saturating_sub(MAX_REPLAYS);
    next.replays.drain(..excess);
    let lab = ctx.port::<dyn FidelityLab>()?;
    if !lab.available().await? {
        return Err(ApiError::not_configured(FIDELITY_LAB));
    }
    // The lab is handed the bytes: with a credential in them, that is reading it.
    if m.request.access.as_deref() == Some("credential") {
        let decision = ctx
            .require(Permission::CleartextPasswords)
            .await
            .map_err(|e| {
                e.detail("the kept request holds a credential: replaying it hands it to the lab")
            })?;
        marks::reveal(
            &ctx,
            &decision,
            "miss",
            &key,
            json!({ "replay": true, "request_sha256": request_sha256.to_string() }),
        )
        .await?;
    }
    ctx.audit(
        AuditEvent::object("miss", &key)
            .before(m)
            .after(&next)
            .action("profiles.miss.replay")
            .detail(json!({"job": job.id.to_string(), "profile": m.profile.to_string()})),
    )
    .await?;
    // Queued first, held back, then written on the miss, then offered to the lab: no miss
    // waits for a job that is not queued, and the lab's sweep finishes a request cut short
    // (see `lab::queue`).
    let job = lab.enqueue_replay(job).await?;
    let v = match misses(&ctx)?.update(&key, cur.revision, next).await {
        Ok(v) => v,
        Err(e) => {
            if let Err(err) = lab.drop_replay(job.id).await {
                tracing::warn!(error = %err.code.as_str(), job = %job.id,
                               "held replay not dropped: the sweep does it");
            }
            return Err(match e {
                StoreError::Conflict { .. } => {
                    ApiError::new(ErrorCode::Conflict).detail("the miss changed; retry")
                }
                e => e.into(),
            });
        }
    };
    if let Err(e) = lab.release_replay(job.id).await {
        tracing::warn!(error = %e.code.as_str(), job = %job.id,
                       "replay not released yet: the sweep does it");
    }
    let out = ReplayAccepted {
        job,
        miss: miss_view(&key, v),
        lab: LabPresence {
            worker_last_seen: lab.worker_last_seen().await?,
        },
    };
    Ok((StatusCode::ACCEPTED, Json(out)).into_response())
}

async fn close_miss(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(body): ApiJson<CloseMiss>,
) -> Result<Response, ApiError> {
    let cur = load_miss(&ctx, &key).await?;
    if_match.check(&etag("miss", &key, cur.revision))?;
    let m = &cur.value;
    if m.status == MissStatus::Closed {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the miss is already closed"));
    }
    let note = body
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > 2000) {
        return Err(ApiError::invalid_field("note", "at most 2000 characters"));
    }
    match (body.resolution, &body.fixed_in) {
        (MissResolution::Fixed, None) => {
            return Err(ApiError::invalid_field(
                "fixed_in",
                "required when the resolution is `fixed`",
            ));
        }
        (MissResolution::Fixed, Some(f)) => {
            if f.name() != m.profile.name() {
                return Err(ApiError::invalid_field(
                    "fixed_in",
                    "a version of the profile that missed",
                ));
            }
            if f == &m.profile {
                return Err(ApiError::invalid_field(
                    "fixed_in",
                    "the version that missed cannot be the fix",
                ));
            }
            let registered = repo_of::<ProfileVersion>(&ctx)?
                .get(&f.to_string())
                .await?
                .is_some();
            if !registered && registry(&ctx)?.get(f).await?.is_none() {
                return Err(ApiError::invalid_field(
                    "fixed_in",
                    "no such profile version",
                ));
            }
        }
        (_, Some(_)) => {
            return Err(ApiError::invalid_field(
                "fixed_in",
                "only for the resolution `fixed`",
            ));
        }
        (_, None) => {}
    }
    match (body.resolution, body.duplicate_of) {
        (MissResolution::Duplicate, None) => {
            return Err(ApiError::invalid_field(
                "duplicate_of",
                "required when the resolution is `duplicate`",
            ));
        }
        (MissResolution::Duplicate, Some(d)) => {
            if d == m.id {
                return Err(ApiError::invalid_field(
                    "duplicate_of",
                    "a miss cannot duplicate itself",
                ));
            }
            if misses(&ctx)?.get(&d.to_string()).await?.is_none() {
                return Err(ApiError::invalid_field("duplicate_of", "no such miss"));
            }
        }
        (_, Some(_)) => {
            return Err(ApiError::invalid_field(
                "duplicate_of",
                "only for the resolution `duplicate`",
            ));
        }
        (_, None) => {}
    }
    let mut next = m.clone();
    next.status = MissStatus::Closed;
    next.closure = Some(MissClosure {
        resolution: body.resolution,
        fixed_in: body.fixed_in.clone(),
        duplicate_of: body.duplicate_of,
        note: note.map(str::to_owned),
        closed_by: ctx.principal().id.clone(),
        closed_at: ctx.now(),
    });
    ctx.audit_write(
        AuditEvent::object("miss", &key)
            .before(m)
            .after(&next)
            .action("profiles.miss.close")
            .detail(json!({"resolution": body.resolution.as_str()})),
    )
    .await?;
    let v = misses(&ctx)?.update(&key, cur.revision, next).await?;
    let out = miss_view(&key, v);
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

// ---------------------------------------------------------------------------------------------
// Release pipeline

/// What stands between a version and promotion.
struct Blockers {
    /// Overridable with two persons.
    soft: Vec<String>,
    /// Never overridable.
    hard: Vec<String>,
}

fn blockers(spec: &ProfileVersion, bundle: Option<&BundleRecord>) -> Blockers {
    let mut soft = Vec::new();
    let mut hard = Vec::new();
    let Some(b) = bundle else {
        soft.push(
            "registry: the profile registry does not know this bundle (gate and signature unknown)"
                .to_owned(),
        );
        return Blockers { soft, hard };
    };
    if b.bundle_sha256 != spec.bundle_sha256 {
        hard.push(format!(
            "digest: the registry's bundle digest {} differs from the registered {}",
            b.bundle_sha256.to_hex(),
            spec.bundle_sha256.to_hex()
        ));
    }
    match b.signature.status {
        SignatureStatus::Verified => {}
        SignatureStatus::Rejected => hard.push("signature: rejected".to_owned()),
        s => soft.push(format!("signature: {}", s.as_str())),
    }
    match b.gate.status {
        GateStatus::Passed => {}
        GateStatus::NotMeasured => soft.push("gate: not measured".to_owned()),
        GateStatus::Failed => {
            soft.push("gate: failed".to_owned());
            soft.extend(
                b.gate
                    .reasons
                    .iter()
                    .take(20)
                    .map(|r| format!("gate: {}", crate::error::clip(r, 300))),
            );
        }
    }
    Blockers { soft, hard }
}

fn blockers_digest(b: &[String]) -> Sha256Digest {
    digest_of(&b).unwrap_or_else(|| Sha256Digest::of(&[]))
}

fn blocker_problems(b: &[String]) -> impl Iterator<Item = FieldProblem> + '_ {
    b.iter()
        .take(50)
        .map(|m| FieldProblem::new(Location::Path, "id", m.clone()))
}

fn check_transition(from: ReleaseChannel, to: ReleaseChannel) -> Result<(), ApiError> {
    if from == to {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail(format!("the version is already on `{}`", to.as_str())));
    }
    match (from, to) {
        (ReleaseChannel::Development, ReleaseChannel::Canary)
        | (ReleaseChannel::Canary, ReleaseChannel::Fleet) => Ok(()),
        (ReleaseChannel::Development, ReleaseChannel::Fleet) => {
            Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail("a version goes to `canary` before `fleet`"))
        }
        (ReleaseChannel::Withdrawn, _) => Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("a withdrawn version cannot be promoted; register a new version")),
        _ => Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "promotion goes forward only (`development` → `canary` → `fleet`), not `{}` → `{}`",
            from.as_str(),
            to.as_str()
        ))),
    }
}

async fn promote(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(body): ApiJson<PromoteVersion>,
) -> Result<Response, ApiError> {
    let cur = load::<ProfileVersion>(&ctx, &key).await?;
    if_match.check(&etag(ProfileVersion::KIND, &key, cur.revision))?;
    let spec = &cur.value.spec;
    let from = spec.channel;
    let to = body.channel;
    check_transition(from, to)?;
    let bundle = registry(&ctx)?.get(&spec.profile).await?;
    let b = blockers(spec, bundle.as_ref());
    if !b.hard.is_empty() {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("this version cannot be promoted, even with a gate override")
            .fields(blocker_problems(&b.hard)));
    }
    match (b.soft.is_empty(), body.gate_override) {
        (true, None) => promote_now(&ctx, &key, &cur, to, None).await,
        (true, Some(_)) => Err(ApiError::invalid_field(
            "override",
            "the gate passed and the signature is verified: promote without an override",
        )),
        (false, None) => Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail(
                "the fidelity gate has not passed or the bundle signature is not verified; \
                 promoting anyway needs a two-person gate override (`override.reason`)",
            )
            .fields(blocker_problems(&b.soft))),
        (false, Some(o)) => match (&o.reason, o.request) {
            (Some(_), None) => request_override(&ctx, &key, &cur, to, b.soft, o).await,
            (None, Some(id)) => execute_override(&ctx, &key, &cur, to, &b.soft, id, o).await,
            _ => Err(ApiError::invalid_field(
                "override",
                "give `reason` to request an override, or `request` to execute one",
            )),
        },
    }
}

async fn promote_now(
    ctx: &Ctx,
    key: &str,
    cur: &Versioned<Stored<ProfileVersion>>,
    to: ReleaseChannel,
    executed: Option<GateOverride>,
) -> Result<Response, ApiError> {
    let out = promote_record(ctx, key, cur, to, executed).await?;
    Ok(tagged(StatusCode::OK, &out.version.meta.etag.clone(), &out))
}

async fn promote_record(
    ctx: &Ctx,
    key: &str,
    cur: &Versioned<Stored<ProfileVersion>>,
    to: ReleaseChannel,
    executed: Option<GateOverride>,
) -> Result<PromotionOutcome, ApiError> {
    let from = cur.value.spec.channel;
    let mut next = cur.value.clone();
    next.spec.channel = to;
    next.meta.touch(ctx.now(), &ctx.principal().id);
    let mut event = AuditEvent::object(ProfileVersion::KIND, key)
        .before(&cur.value)
        .after(&next)
        .action(if executed.is_some() {
            "profiles.version.promote_override"
        } else {
            "profiles.version.promote"
        })
        .detail(json!({
            "from": from.as_str(),
            "to": to.as_str(),
            "override": executed.as_ref().map(|o| json!({
                "id": o.id.to_string(), "requested_by": o.requested_by,
                "approved_by": o.approved_by, "blockers": o.blockers,
            })),
        }));
    if let Some(o) = &executed {
        event = event.approval(o.id);
    }
    ctx.audit(event).await?;
    let gate = gate_of(ctx, &cur.value.spec.profile).await?;
    let repo = repo_of::<ProfileVersion>(ctx)?;
    let v = match repo.update(key, cur.revision, next).await {
        Ok(v) => v,
        Err(e) => {
            if let Some(o) = &executed {
                let mut failed = o.clone();
                failed.status = OverrideStatus::Failed;
                let ov = overrides(ctx)?;
                if let Ok(Some(c)) = ov.get(&o.id.to_string()).await
                    && let Err(err) = ov.update(&o.id.to_string(), c.revision, failed).await
                {
                    tracing::warn!(error = %err, "could not record a failed gate override");
                }
                return Err(ApiError::new(ErrorCode::ApprovalStale)
                    .detail("the version changed while the override executed; request a new one")
                    .approval(o.id));
            }
            return Err(e.into());
        }
    };
    publish_channel_change(ctx, &v.value.spec).await;
    let version = View::of(ProfileVersion::KIND, key, &v);
    let out = PromotionOutcome {
        status: PromotionStatus::Promoted,
        from,
        to,
        blockers: executed
            .as_ref()
            .map(|o| o.blockers.clone())
            .unwrap_or_default(),
        gate_override: executed,
        gate,
        version,
    };
    Ok(out)
}

async fn request_override(
    ctx: &Ctx,
    key: &str,
    cur: &Versioned<Stored<ProfileVersion>>,
    to: ReleaseChannel,
    blockers: Vec<String>,
    o: OverrideInput,
) -> Result<Response, ApiError> {
    if !ctx.principal().is_human() {
        return Err(ApiError::new(ErrorCode::HumanRequired)
            .detail("a gate override is requested by a person"));
    }
    let reason = o.reason.as_deref().map(str::trim).unwrap_or_default();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::invalid_field(
            "override.reason",
            "give a reason of 1 to 1000 characters",
        ));
    }
    if o.comment.is_some() {
        return Err(ApiError::invalid_field(
            "override.comment",
            "only the second person comments",
        ));
    }
    let now = ctx.now();
    let version = &cur.value.spec.profile;
    let repo = overrides(ctx)?;
    for p in settled_overrides(ctx).await? {
        let p = p.value;
        if p.status == OverrideStatus::Pending
            && p.expires_at > now
            && &p.version == version
            && p.to == to
        {
            return Err(ApiError::new(ErrorCode::Conflict)
                .detail(format!(
                    "override request {} is already pending for this promotion",
                    p.id
                ))
                .approval(p.id));
        }
    }
    // The request is a platform approval (`profile.gate_override`, in `/api/v1/approvals`)
    // bound to the version's revision; the override record shares its identifier.
    let approval = ctx
        .state
        .approvals()
        .request(
            ctx,
            ApprovalKind::ProfileGateOverride,
            key,
            &json!({
                "from": cur.value.spec.channel.as_str(),
                "to": to.as_str(),
                "blockers_sha256": blockers_digest(&blockers).to_hex(),
            }),
            reason,
            None,
        )
        .await?;
    let expires_at = approval.value.expires_at;
    let ov = GateOverride {
        id: approval.value.id,
        version: version.clone(),
        from: cur.value.spec.channel,
        to,
        version_revision: cur.revision,
        blockers_sha256: blockers_digest(&blockers),
        blockers: blockers.clone(),
        reason: reason.to_owned(),
        requested_by: ctx.principal().id.clone(),
        requested_at: now,
        expires_at,
        status: OverrideStatus::Pending,
        approved_by: None,
        approved_at: None,
        comment: None,
    };
    ctx.audit_write(
        AuditEvent::object("gate_override", ov.id)
            .after(&ov)
            .approval(ov.id)
            .action("profiles.version.override_request")
            .detail(json!({"version": key, "from": ov.from.as_str(), "to": to.as_str()})),
    )
    .await?;
    let ov = repo.insert(&ov.id.to_string(), ov.clone()).await?.value;
    let out = PromotionOutcome {
        status: PromotionStatus::PendingApproval,
        from: cur.value.spec.channel,
        to,
        version: View::of(ProfileVersion::KIND, key, cur),
        blockers,
        gate_override: Some(ov),
        gate: gate_of(ctx, version).await?,
    };
    Ok(tagged(
        StatusCode::ACCEPTED,
        &out.version.meta.etag.clone(),
        &out,
    ))
}

async fn execute_override(
    ctx: &Ctx,
    key: &str,
    cur: &Versioned<Stored<ProfileVersion>>,
    to: ReleaseChannel,
    blockers: &[String],
    id: ApprovalId,
    o: OverrideInput,
) -> Result<Response, ApiError> {
    let repo = overrides(ctx)?;
    let Some(req) = repo.get(&id.to_string()).await? else {
        return Err(ApiError::invalid_field(
            "override.request",
            "no such override request",
        ));
    };
    let req = settle_override(ctx, req).await?;
    let ov = &req.value;
    if ov.version != cur.value.spec.profile || ov.to != to {
        return Err(ApiError::invalid_field(
            "override.request",
            "this request is for another version or channel",
        ));
    }
    match ov.status {
        OverrideStatus::Pending => {}
        OverrideStatus::Executed => {
            return Err(ApiError::new(ErrorCode::ApprovalAlreadyExecuted).approval(id));
        }
        OverrideStatus::Failed | OverrideStatus::Rejected | OverrideStatus::Cancelled => {
            return Err(ApiError::new(ErrorCode::ApprovalNotPending).approval(id));
        }
    }
    let now = ctx.now();
    if now >= ov.expires_at {
        return Err(ApiError::new(ErrorCode::ApprovalExpired).approval(id));
    }
    if !ctx.principal().is_human() {
        return Err(ApiError::new(ErrorCode::HumanRequired)
            .detail("a gate override is executed by a person"));
    }
    if ctx.principal().id == ov.requested_by {
        return Err(ApiError::new(ErrorCode::SelfApprovalForbidden)
            .detail("the person who requested the override cannot execute it")
            .approval(id));
    }
    if cur.revision != ov.version_revision || cur.value.spec.channel != ov.from {
        return Err(ApiError::new(ErrorCode::ApprovalStale)
            .detail("the version changed after the request; request a new override")
            .approval(id));
    }
    if blockers_digest(blockers) != ov.blockers_sha256 {
        return Err(ApiError::new(ErrorCode::ApprovalStale)
            .detail("the gate or the signature changed after the request; request a new override")
            .approval(id));
    }
    let comment = o
        .comment
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    if comment.is_some_and(|c| c.chars().count() > 500) {
        return Err(ApiError::invalid_field(
            "override.comment",
            "at most 500 characters",
        ));
    }
    let approvals = ctx.state.approvals().clone();
    if approvals.repo().get(&id.to_string()).await?.is_some() {
        // Decided and executed through the platform approval ([`GateOverrideExecutor`]).
        approvals
            .decide(ctx, id, true, comment.map(str::to_owned))
            .await?;
        approvals.execute(ctx, id).await?;
        let v = load::<ProfileVersion>(ctx, key).await?;
        let done = repo.get(&id.to_string()).await?.map(|r| r.value);
        let out = PromotionOutcome {
            status: PromotionStatus::Promoted,
            from: ov.from,
            to,
            blockers: ov.blockers.clone(),
            gate_override: done,
            gate: gate_of(ctx, &ov.version).await?,
            version: View::of(ProfileVersion::KIND, key, &v),
        };
        return Ok(tagged(StatusCode::OK, &out.version.meta.etag.clone(), &out));
    }
    let mut claimed = ov.clone();
    claimed.status = OverrideStatus::Executed;
    claimed.approved_by = Some(ctx.principal().id.clone());
    claimed.approved_at = Some(now);
    claimed.comment = comment.map(str::to_owned);
    ctx.audit_write(
        AuditEvent::object("gate_override", id)
            .before(ov)
            .after(&claimed)
            .approval(id)
            .action("profiles.version.override_execute")
            .detail(json!({"version": key, "requested_by": ov.requested_by})),
    )
    .await?;
    let claimed = repo
        .update(&id.to_string(), req.revision, claimed)
        .await
        .map_err(|e| match e {
            StoreError::Conflict { .. } => {
                ApiError::new(ErrorCode::ApprovalNotPending).approval(id)
            }
            e => e.into(),
        })?
        .value;
    promote_now(ctx, key, cur, to, Some(claimed)).await
}

/// Executes approved `profile.gate_override` approvals: the override record sharing the
/// approval's identifier is claimed and the version promoted, once, while the version, its gate
/// and its signature are as they were when the override was requested.
pub struct GateOverrideExecutor;

impl ApprovalExecutor for GateOverrideExecutor {
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        object_id: &'a str,
        change: &'a serde_json::Value,
    ) -> rsh_base::BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            let cur = load::<ProfileVersion>(ctx, object_id).await?;
            let to: ReleaseChannel = change
                .get("to")
                .and_then(serde_json::Value::as_str)
                .and_then(|t| t.parse().ok())
                .ok_or_else(|| ApiError::invalid_field("change.to", "a release channel"))?;
            check_transition(cur.value.spec.channel, to)?;
            let digest = change
                .get("blockers_sha256")
                .and_then(serde_json::Value::as_str)
                .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| ApiError::invalid_field("change.blockers_sha256", "a digest"))?;
            Ok(Prepared {
                object_revision: cur.revision,
                change: json!({
                    "from": cur.value.spec.channel.as_str(),
                    "to": to.as_str(),
                    "blockers_sha256": digest.to_ascii_lowercase(),
                }),
                summary: format!(
                    "promote {} from {} to {} past its fidelity gate",
                    crate::error::clip(object_id, 200),
                    cur.value.spec.channel.as_str(),
                    to.as_str()
                ),
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        request: &'a ApprovalRequest,
    ) -> rsh_base::BoxFuture<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move {
            let id = request.id;
            let stale = |m: &str| {
                ApiError::new(ErrorCode::ApprovalStale)
                    .detail(m.to_owned())
                    .approval(id)
            };
            let key = request.object_id.as_str();
            let cur = load::<ProfileVersion>(ctx, key).await?;
            if cur.revision != request.object_revision {
                return Err(stale(
                    "the version changed after the request; request a new override",
                ));
            }
            let repo = overrides(ctx)?;
            let Some(req) = repo.get(&id.to_string()).await? else {
                return Err(stale("the override record is missing"));
            };
            let ov = &req.value;
            if ov.status != OverrideStatus::Pending
                || ov.version != cur.value.spec.profile
                || cur.value.spec.channel != ov.from
            {
                return Err(stale("the override is no longer pending for this version"));
            }
            let bundle = registry(ctx)?.get(&cur.value.spec.profile).await?;
            let b = blockers(&cur.value.spec, bundle.as_ref());
            if !b.hard.is_empty() {
                return Err(ApiError::new(ErrorCode::PolicyViolation)
                    .detail("this version cannot be promoted, even with a gate override")
                    .fields(blocker_problems(&b.hard)));
            }
            if blockers_digest(&b.soft) != ov.blockers_sha256 {
                return Err(stale(
                    "the gate or the signature changed after the request; request a new override",
                ));
            }
            let mut claimed = ov.clone();
            claimed.status = OverrideStatus::Executed;
            claimed.approved_by = request.decided_by.clone();
            claimed.approved_at = request.decided_at;
            claimed.comment = request
                .decision_comment
                .as_deref()
                .map(|c| crate::error::clip(c, 500));
            ctx.audit_write(
                AuditEvent::object("gate_override", id)
                    .before(ov)
                    .after(&claimed)
                    .approval(id)
                    .action("profiles.version.override_execute")
                    .detail(json!({"version": key, "requested_by": ov.requested_by})),
            )
            .await?;
            let claimed = repo
                .update(&id.to_string(), req.revision, claimed)
                .await
                .map_err(|e| match e {
                    StoreError::Conflict { .. } => {
                        ApiError::new(ErrorCode::ApprovalNotPending).approval(id)
                    }
                    e => e.into(),
                })?
                .value;
            let to = claimed.to;
            let out = promote_record(ctx, key, &cur, to, Some(claimed)).await?;
            Ok(serde_json::to_value(&out).unwrap_or_default())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Vuln packs

/// Checks a list of vuln packs for `profile`: at most [`MAX_PACKS`], distinct, and each in the
/// registry's bundle of that version (`path` names the list in errors).
pub async fn check_packs(
    ctx: &Ctx,
    profile: &ProfileRef,
    packs: &[String],
    path: &str,
) -> Result<(), ApiError> {
    if packs.len() > MAX_PACKS {
        return Err(ApiError::invalid_field(
            path,
            format!("at most {MAX_PACKS} packs"),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, p) in packs.iter().enumerate() {
        if p.is_empty() || p.len() > 128 {
            return Err(ApiError::invalid_field(
                format!("{path}.{i}"),
                "1 to 128 characters",
            ));
        }
        if !seen.insert(p.as_str()) {
            return Err(ApiError::invalid_field(
                format!("{path}.{i}"),
                "listed twice",
            ));
        }
    }
    if packs.is_empty() {
        return Ok(());
    }
    let Some(bundle) = registry(ctx)?.get(profile).await? else {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "the profile registry does not know {profile}: its packs cannot be checked"
        )));
    };
    for (i, p) in packs.iter().enumerate() {
        if !bundle.vuln_packs.iter().any(|v| &v.id == p) {
            return Err(ApiError::invalid_field(
                format!("{path}.{i}"),
                format!("{profile} has no pack `{}`", crate::error::clip(p, 128)),
            ));
        }
    }
    Ok(())
}

async fn set_vuln_packs(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(body): ApiJson<SetVulnPacks>,
) -> Result<Response, ApiError> {
    let cur = load::<Decoy>(&ctx, &key).await?;
    if_match.check(&etag("decoy", &key, cur.revision))?;
    if body.profiles.is_empty() || body.profiles.len() > 64 {
        return Err(ApiError::invalid_field("profiles", "1 to 64 bindings"));
    }
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty());
    if reason.is_some_and(|r| r.chars().count() > 1000) {
        return Err(ApiError::invalid_field("reason", "at most 1000 characters"));
    }
    let mut next = cur.value.spec.clone();
    let mut seen = std::collections::BTreeSet::new();
    let mut changes = Vec::new();
    for (i, b) in body.profiles.iter().enumerate() {
        if !seen.insert(b.profile.to_string()) {
            return Err(ApiError::invalid_field(
                format!("profiles.{i}.profile"),
                "listed twice",
            ));
        }
        let Some(binding) = next.profiles.iter_mut().find(|x| x.profile == b.profile) else {
            return Err(ApiError::invalid_field(
                format!("profiles.{i}.profile"),
                "this version is not bound to the decoy",
            ));
        };
        check_packs(
            &ctx,
            &b.profile,
            &b.vuln_packs,
            &format!("profiles.{i}.vuln_packs"),
        )
        .await?;
        changes.push(json!({
            "profile": b.profile.to_string(),
            "from": binding.vuln_packs,
            "to": b.vuln_packs,
        }));
        binding.vuln_packs = b.vuln_packs.clone();
    }
    let detail = json!({"changes": changes, "reason": reason});
    let change =
        exposure::commit(&ctx, &key, &cur, next, "profiles.decoy.vuln_packs", detail).await?;
    let tag = change.decoy.meta.etag.clone();
    Ok(tagged(StatusCode::OK, &tag, &change))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::profiles::model::{GateState, MissBasis, MissRequest, SignatureState};

    fn version(digest: u8) -> ProfileVersion {
        ProfileVersion {
            profile: ProfileRef::new("example-portal", "1.0.0").unwrap(),
            bundle_sha256: Sha256Digest([digest; 32]),
            signed_by: None,
            channel: ReleaseChannel::Development,
            notes: None,
        }
    }

    fn bundle(
        digest: u8,
        sig: SignatureStatus,
        gate: GateStatus,
        reasons: &[&str],
    ) -> BundleRecord {
        BundleRecord {
            profile: ProfileRef::new("example-portal", "1.0.0").unwrap(),
            bundle_sha256: Sha256Digest([digest; 32]),
            product: None,
            product_version: None,
            platform_build: None,
            captured: None,
            corpus: Vec::new(),
            signature: SignatureState {
                status: sig,
                key_id: None,
                algorithm: None,
            },
            gate: GateState {
                status: gate,
                reasons: reasons.iter().map(|r| (*r).to_owned()).collect(),
                measured_at: None,
            },
            vuln_packs: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn transitions_go_forward_one_step() {
        use ReleaseChannel::*;
        assert!(check_transition(Development, Canary).is_ok());
        assert!(check_transition(Canary, Fleet).is_ok());
        for (from, to, code) in [
            (Development, Fleet, ErrorCode::PolicyViolation),
            (Fleet, Canary, ErrorCode::PolicyViolation),
            (Withdrawn, Canary, ErrorCode::PolicyViolation),
            (Canary, Withdrawn, ErrorCode::PolicyViolation),
            (Canary, Canary, ErrorCode::Conflict),
        ] {
            assert_eq!(
                check_transition(from, to).map_err(|e| e.code),
                Err(code),
                "{from:?} → {to:?}"
            );
        }
    }

    #[test]
    fn blockers_split_overridable_from_final() {
        let v = version(1);
        let ok = blockers(
            &v,
            Some(&bundle(
                1,
                SignatureStatus::Verified,
                GateStatus::Passed,
                &[],
            )),
        );
        assert!(ok.soft.is_empty() && ok.hard.is_empty());
        let missing = blockers(&v, None);
        assert_eq!(missing.soft.len(), 1);
        let failed = blockers(
            &v,
            Some(&bundle(
                1,
                SignatureStatus::Unverified,
                GateStatus::Failed,
                &["bytes", "timing"],
            )),
        );
        assert_eq!(
            failed.soft,
            [
                "signature: unverified",
                "gate: failed",
                "gate: bytes",
                "gate: timing"
            ]
        );
        assert!(failed.hard.is_empty());
        let absent = blockers(
            &v,
            Some(&bundle(
                1,
                SignatureStatus::Absent,
                GateStatus::NotMeasured,
                &[],
            )),
        );
        assert_eq!(absent.soft, ["signature: absent", "gate: not measured"]);
        let rejected = blockers(
            &v,
            Some(&bundle(
                1,
                SignatureStatus::Rejected,
                GateStatus::Passed,
                &[],
            )),
        );
        assert_eq!(rejected.hard, ["signature: rejected"]);
        let swapped = blockers(
            &v,
            Some(&bundle(
                2,
                SignatureStatus::Verified,
                GateStatus::Passed,
                &[],
            )),
        );
        assert_eq!(swapped.hard.len(), 1);
        assert!(swapped.hard[0].starts_with("digest:"));
        // Blocker digests change when the blockers do (an override goes stale).
        assert_ne!(blockers_digest(&failed.soft), blockers_digest(&absent.soft));
        assert_eq!(
            blockers_digest(&failed.soft),
            blockers_digest(&failed.soft.clone())
        );
        let many: Vec<&str> = std::iter::repeat_n("r", 100).collect();
        let capped = blockers(
            &v,
            Some(&bundle(
                1,
                SignatureStatus::Verified,
                GateStatus::Failed,
                &many,
            )),
        );
        assert_eq!(capped.soft.len(), 21);
    }

    #[test]
    fn miss_statistics() {
        let t = |s: i64| rsh_core::Timestamp::from_unix_seconds(s).unwrap();
        let miss = |status: MissStatus, count: u64, closed_after_h: Option<i64>| Miss {
            id: MissId::generate(&rsh_base::TestEnv::new(1_767_225_600, count)),
            profile: ProfileRef::new("example-portal", "1.0.0").unwrap(),
            reason: "no_route".into(),
            basis: MissBasis::Degraded,
            first_seen: t(1_000_000),
            last_seen: t(1_000_000),
            count,
            decoys: Vec::new(),
            sessions: Vec::new(),
            request: MissRequest {
                protocol: "https".into(),
                method: None,
                target: None,
                excerpt: String::new(),
                request_sha256: None,
                access: None,
                form: None,
                truncated: None,
            },
            near_route: None,
            proposed: None,
            status,
            replays: Vec::new(),
            closure: closed_after_h.map(|h| MissClosure {
                resolution: MissResolution::Accepted,
                fixed_in: None,
                duplicate_of: None,
                note: None,
                closed_by: "user:dee".into(),
                closed_at: t(1_000_000 + h * 3600),
            }),
        };
        let s = miss_stats(&[
            miss(MissStatus::Open, 3, None),
            miss(MissStatus::Replaying, 4, None),
            miss(MissStatus::Closed, u64::MAX, Some(2)),
            miss(MissStatus::Closed, 1, Some(10)),
            miss(MissStatus::Closed, 1, Some(30)),
        ]);
        assert_eq!((s.open, s.in_lab, s.closed), (1, 1, 3));
        assert_eq!(s.requests, u64::MAX, "saturates");
        assert_eq!(s.median_hours_to_close, Some(10));
        assert_eq!(miss_stats(&[]).median_hours_to_close, None);
    }

    #[test]
    fn names_and_references() {
        assert!(profile_name("example-portal").is_ok());
        assert!(profile_name("Example").is_err());
        assert!(profile_name("").is_err());
        assert!(profile_name(&"a".repeat(200)).is_err());
        assert!(reference_ok("unpatched"));
        assert!(reference_ok("build-1.2_a"));
        assert!(!reference_ok(""));
        assert!(!reference_ok("Upper"));
        assert!(!reference_ok(&"a".repeat(65)));
        assert!(
            channel_rank(Some(ReleaseChannel::Fleet)) < channel_rank(Some(ReleaseChannel::Canary))
        );
        assert!(channel_rank(None) < channel_rank(Some(ReleaseChannel::Withdrawn)));
    }
}
