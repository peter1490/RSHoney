//! What a farm node pulls besides the desired state: the signed node catalogue, the content it
//! names (personas and the files of profile releases) and the report the node sends back. The
//! control plane never connects to a node (docs/02 §2). Wire format and refusal rules: the
//! `rsh-core` README.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{HeaderMap, StatusCode, header};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use rsh_core::fleet::catalogue::{
    MAX_ENTRIES, MAX_MANIFEST_BYTES, MAX_PERSONA_BYTES, MAX_SIGNATURE_BYTES, MAX_WORLD_BYTES,
    NodeCatalogue, NodeReport, ObjectRef, PersonaEntry, ReleaseEntry, WorldEntry, world_of,
};
use rsh_core::fleet::signing::SignedDocument;
use rsh_core::fleet::{DesiredState, FarmNode, NodeState};
use rsh_core::persona::Persona;
use rsh_core::ports::ObjectStore;
use rsh_core::ports::memory::MemoryObjectStore;
use rsh_core::{PersonaId, ProfileRef, Sha256Digest, Timestamp};
use rsh_profile::{Bundle, LoadOptions, SignatureStatus};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::model::{DEVELOPMENT_RELEASES_LABEL, ProfileVersion, ReleaseChannel};
use super::state::{self, PublicationSummary};
use super::{doc_response, exposure, leaving};
use crate::app::{ApiJson, ApiPath, AppState, Ctx, parse_json};
use crate::audit::AuditEvent;
use crate::auth::node::NodeRef;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::modules::shared::{load, repo_of};
use crate::modules::world::model::{GeneratedWorld, WorldDefinition, WorldSeverity};
use crate::store::{Repository, Versioned};

/// An unchanged node report is written again after this long.
const REPORT_REFRESH: Duration = Duration::from_secs(60);
/// A node's changing reports make at most one audit record in this long: a node that talks
/// nonsense does not fill the log. The next record counts what was not recorded.
const RECORD_EVERY: Duration = Duration::from_secs(60);
/// Diagnostics of a refused bundle given back to the caller.
const MAX_DIAGNOSTICS: usize = 20;
/// Most node reports read at once.
const SCAN: usize = 100_000;

/// Holds the files of uploaded profile bundles by content hash (the profiles bucket).
pub struct BundleObjects(pub Arc<dyn ObjectStore>);

impl BundleObjects {
    /// In memory (tests and development).
    pub fn memory() -> Self {
        Self(Arc::new(MemoryObjectStore::default()))
    }
}

/// Limits of a bundle upload.
#[derive(Clone, Copy, Debug)]
pub struct BundleLimits {
    /// Largest request body.
    pub body_bytes: usize,
    /// Largest sum of the decoded files.
    pub total_bytes: u64,
    /// Largest decoded file.
    pub file_bytes: usize,
    /// Most files.
    pub files: usize,
}

impl Default for BundleLimits {
    fn default() -> Self {
        Self {
            body_bytes: 32 << 20,
            total_bytes: 24 << 20,
            file_bytes: 16 << 20,
            files: 2_000,
        }
    }
}

/// The files of an uploaded release.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BundleRelease {
    /// Profile at a version.
    pub profile: ProfileRef,
    /// `manifest.yaml`.
    pub manifest: ObjectRef,
    /// `signature.yaml`, if the bundle has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ObjectRef>,
    /// Every other file.
    pub files: Vec<ObjectRef>,
    /// When.
    pub uploaded_at: Timestamp,
    /// By whom.
    pub uploaded_by: String,
}

/// What a farm node last reported.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NodeContent {
    /// Farm node.
    pub node: String,
    /// When.
    pub reported_at: Timestamp,
    /// What it said.
    pub report: NodeReport,
    /// When a change of its report was last written to the audit log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<Timestamp>,
    /// Changes since then that have no record of their own.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unrecorded: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// The JSON of a persona as a node receives it; the catalogue names its hash.
pub fn persona_bytes(p: &Persona) -> Option<Vec<u8>> {
    serde_json::to_vec(p).ok()
}

/// The frozen worlds the content roots in `slugs` name, when generated and kept.
async fn worlds(ctx: &Ctx, slugs: &BTreeSet<String>) -> Result<Vec<WorldEntry>, ApiError> {
    let mut out = Vec::new();
    // Only a deployment that runs the world builder has generated worlds.
    let Ok(generated) = ctx.port::<dyn Repository<GeneratedWorld>>() else {
        return Ok(out);
    };
    if slugs.is_empty() {
        return Ok(out);
    }
    for (key, definition) in repo_of::<WorldDefinition>(ctx)?.scan(SCAN).await? {
        let slug = &definition.value.spec.slug;
        if !slugs.contains(slug) || out.len() >= MAX_ENTRIES {
            continue;
        }
        let Some(output) = generated.get(&key).await? else {
            continue;
        };
        // A world with a real person or domain in it never goes out, however it got published.
        let blocked = output
            .value
            .findings
            .iter()
            .any(|f| f.severity == WorldSeverity::Error);
        if blocked {
            tracing::warn!(world = %slug, "frozen world has error findings; not delivered");
            continue;
        }
        // The size is the record's: a publication never reads the object store.
        match output.value.frozen_bytes {
            Some(size) if size <= MAX_WORLD_BYTES => out.push(WorldEntry {
                id: slug.clone(),
                sha256: output.value.frozen_sha256,
                size,
            }),
            _ => tracing::warn!(world = %slug, "frozen world not kept; not delivered"),
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

/// Whether farm node `node` was set to take releases still in `development`.
async fn takes_development(ctx: &Ctx, node: &str) -> Result<bool, ApiError> {
    Ok(repo_of::<FarmNode>(ctx)?
        .get(node)
        .await?
        .is_some_and(|n| n.value.spec.labels.contains_key(DEVELOPMENT_RELEASES_LABEL)))
}

/// A node catalogue and what the publication keeps so that what it names can be fetched
/// for as long as it stands.
#[derive(Debug)]
pub struct BuiltCatalogue {
    /// The catalogue.
    pub catalogue: NodeCatalogue,
    /// Persona documents by the hex SHA-256 of their bytes.
    pub personas: BTreeMap<String, String>,
    /// Files of each release by the hex SHA-256 of its manifest.
    pub release_files: BTreeMap<String, Vec<Sha256Digest>>,
}

/// What the decoys of `state` refer to and this server can give: personas by the hash of their
/// JSON, releases whose bundle was uploaded and still matches the registered version, and the
/// generated worlds those personas take content from. What is not named is left to the node's
/// own files.
pub async fn catalogue(
    ctx: &Ctx,
    state: &DesiredState,
    node: &str,
) -> Result<BuiltCatalogue, ApiError> {
    let mut documents = BTreeMap::new();
    let mut release_files = BTreeMap::new();
    let mut out = NodeCatalogue::empty(state.generation, state.issued_at);
    let personas: BTreeSet<PersonaId> = state.decoys.iter().map(|d| d.persona).collect();
    let records = repo_of::<Persona>(ctx)?;
    let mut roots = BTreeSet::new();
    for id in personas.into_iter().take(MAX_ENTRIES) {
        let Some(found) = records.get(&id.to_string()).await? else {
            continue;
        };
        let Some(bytes) = persona_bytes(&found.value.spec) else {
            continue;
        };
        let object = ObjectRef::of(&bytes);
        if object.size > MAX_PERSONA_BYTES {
            tracing::warn!(persona = %id, "persona too large to deliver; nodes use their files");
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        documents.insert(object.sha256.to_hex(), text);
        out.personas.push(PersonaEntry {
            id,
            sha256: object.sha256,
            size: object.size,
        });
        let sources = found.value.spec.content_roots.iter().map(|r| &r.source);
        roots.extend(sources.filter_map(|s| world_of(s)).map(str::to_owned));
    }
    out.worlds = worlds(ctx, &roots).await?;
    let refs: BTreeSet<&ProfileRef> = state
        .decoys
        .iter()
        .flat_map(|d| d.profiles.iter().map(|b| &b.profile))
        .collect();
    let releases = ctx.port::<dyn Repository<BundleRelease>>()?;
    let versions = repo_of::<ProfileVersion>(ctx)?;
    let takes_development = takes_development(ctx, node).await?;
    for profile in refs.into_iter().take(MAX_ENTRIES) {
        let key = profile.to_string();
        let (Some(release), Some(version)) = (releases.get(&key).await?, versions.get(&key).await?)
        else {
            continue;
        };
        // Promotion decides what runs: an upload alone brings nothing to a node.
        match version.value.spec.channel {
            ReleaseChannel::Canary | ReleaseChannel::Fleet => {}
            ReleaseChannel::Development if takes_development => {}
            ReleaseChannel::Development | ReleaseChannel::Withdrawn => continue,
        }
        if version.value.spec.bundle_sha256 != release.value.manifest.sha256 {
            tracing::warn!(%profile, "uploaded bundle is not the registered one; not delivered");
            continue;
        }
        release_files.insert(
            release.value.manifest.sha256.to_hex(),
            release.value.files.iter().map(|f| f.sha256).collect(),
        );
        out.releases.push(ReleaseEntry {
            profile: profile.clone(),
            manifest: release.value.manifest,
            signature: release.value.signature,
        });
    }
    Ok(BuiltCatalogue {
        catalogue: out,
        personas: documents,
        release_files,
    })
}

/// The object `sha` if the published catalogue of farm node `node` names it, directly or as a
/// file of one of its releases: the bytes it named when it was published.
async fn object_of_catalogue(
    ctx: &Ctx,
    node: &str,
    sha: Sha256Digest,
) -> Result<Option<Bytes>, ApiError> {
    let Some((catalogue, published)) = state::published_catalogue(ctx, node).await? else {
        return Ok(None);
    };
    if catalogue.personas.iter().any(|p| p.sha256 == sha) {
        return Ok(published
            .personas
            .get(&sha.to_hex())
            .map(|p| Bytes::from(p.clone().into_bytes())));
    }
    let named = catalogue.releases.iter().any(|r| {
        r.manifest.sha256 == sha
            || r.signature.is_some_and(|s| s.sha256 == sha)
            || published
                .release_files
                .get(&r.manifest.sha256.to_hex())
                .is_some_and(|files| files.contains(&sha))
    }) || catalogue.worlds.iter().any(|w| w.sha256 == sha);
    if !named {
        return Ok(None);
    }
    let objects = ctx.port::<BundleObjects>()?;
    objects
        .0
        .get(&sha)
        .await
        .map_err(|e| ApiError::unavailable().detail(e.to_string()))
}

/// Which farm node is calling.
pub(super) enum Caller {
    /// A registered node that is not retired.
    Member(String),
    /// A machine of a removed node that has not stopped yet ([`leaving`]).
    Leaving(Box<leaving::Leaving>),
}

/// The farm node making the request; 403 for anything else, and for one that is retired or
/// no longer registered and that nothing tells to stop: it keeps what it holds.
pub(super) async fn farm_caller(ctx: &Ctx) -> Result<Caller, ApiError> {
    let Some(NodeRef::FarmNode { name }) = &ctx.principal().node else {
        return Err(ApiError::new(ErrorCode::Forbidden));
    };
    if let Some(l) = leaving::of_caller(ctx).await? {
        return Ok(Caller::Leaving(Box::new(l)));
    }
    let registered = repo_of::<FarmNode>(ctx)?
        .get(name)
        .await?
        .is_some_and(|n| n.value.spec.state != NodeState::Retired);
    if !registered {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    Ok(Caller::Member(name.clone()))
}

/// `GET /api/v1/nodes/catalogue`.
pub async fn pull_catalogue(ctx: Ctx, headers: HeaderMap) -> Result<Response, ApiError> {
    let key = match farm_caller(&ctx).await? {
        Caller::Member(node) => {
            state::documents_for_new_node(&ctx, &node).await?;
            node
        }
        Caller::Leaving(l) => state::leaving_audience(&l.1.value.node),
    };
    let doc: SignedDocument = state::catalogue_document(&ctx, &key).await?;
    Ok(doc_response(&headers, &doc))
}

/// `GET /api/v1/nodes/objects/{sha256}`.
pub async fn pull_object(ctx: Ctx, ApiPath(sha): ApiPath<String>) -> Result<Response, ApiError> {
    // A node that is leaving is given nothing more.
    let Caller::Member(node) = farm_caller(&ctx).await? else {
        return Err(ApiError::not_found("object"));
    };
    let sha = Sha256Digest::parse(&sha).map_err(|_| ApiError::not_found("object"))?;
    let bytes = object_of_catalogue(&ctx, &node, sha)
        .await?
        .ok_or_else(|| ApiError::not_found("object"))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

/// `POST /api/v1/nodes/report`.
pub async fn post_report(
    ctx: Ctx,
    ApiJson(report): ApiJson<NodeReport>,
) -> Result<Response, ApiError> {
    let caller = farm_caller(&ctx).await?;
    report
        .check()
        .map_err(|e| ApiError::invalid_field("report", e.to_string()))?;
    let (node, leaving) = match caller {
        Caller::Member(node) => (node, None),
        Caller::Leaving(l) => {
            let (key, l) = *l;
            (l.value.node, Some((key, l.value.content)))
        }
    };
    let repo = ctx.port::<dyn Repository<NodeContent>>()?;
    // What a leaving node says is kept with its record: its name may be another node's.
    let current = match &leaving {
        Some((_, content)) => content
            .clone()
            .map(|value| Versioned { revision: 0, value }),
        None => repo.get(&node).await?,
    };
    let now = ctx.now();
    let unchanged = current.as_ref().is_some_and(|c| c.value.report == report);
    let mut recorded_at = current.as_ref().and_then(|c| c.value.recorded_at);
    let mut unrecorded = current.as_ref().map_or(0, |c| c.value.unrecorded);
    if unchanged && !overdue(recorded_at, unrecorded, now) {
        // It only says that the node is still there: its time is refreshed now and then, and
        // there is nothing to audit.
        ctx.nothing_to_audit();
        let reported = current.as_ref().map(|c| c.value.reported_at);
        if within(reported, REPORT_REFRESH, now) {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
    } else if !unchanged && within(recorded_at, RECORD_EVERY, now) {
        ctx.nothing_to_audit();
        unrecorded = unrecorded.saturating_add(1);
    } else {
        // Unchanged, it is the last of those that were not recorded.
        record(
            &ctx,
            &node,
            &report,
            unrecorded.saturating_sub(u32::from(unchanged)),
        )
        .await?;
        recorded_at = Some(now);
        unrecorded = 0;
    }
    let next = NodeContent {
        node: node.clone(),
        reported_at: now,
        report,
        recorded_at,
        unrecorded,
    };
    if let Some((key, _)) = leaving {
        leaving::note_content(&ctx, &key, next).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    match current {
        Some(c) => repo.update(&node, c.revision, next).await?,
        None => repo.insert(&node, next).await?,
    };
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn within(since: Option<Timestamp>, long: Duration, now: Timestamp) -> bool {
    since.is_some_and(|t| now.duration_since(t).is_some_and(|d| d < long))
}

/// Whether changes are left unrecorded and the minute that held them back is over.
fn overdue(recorded_at: Option<Timestamp>, unrecorded: u32, now: Timestamp) -> bool {
    unrecorded > 0 && !within(recorded_at, RECORD_EVERY, now)
}

/// The record of a report, after `unrecorded` changes that have none.
async fn record(
    ctx: &Ctx,
    node: &str,
    report: &NodeReport,
    unrecorded: u32,
) -> Result<(), ApiError> {
    ctx.audit_write(
        AuditEvent::object("node_release_report", node)
            .action("nodes.content.report")
            .detail(json!({
                "desired_generation": report.desired_generation,
                "catalogue_generation": report.catalogue_generation,
                "releases": report.releases.len(),
                "problems": report.problems.len(),
                "failed": report.failed.len(),
                "unrecorded_changes": unrecorded,
            })),
    )
    .await
}

/// Records what a node's reports left unrecorded, although it says nothing new: its last
/// change, and how often it was refused.
pub(super) async fn record_overdue(ctx: &Ctx, node: &str) -> Result<(), ApiError> {
    ctx.record_counted_refusals(
        AuditEvent::object("node_release_report", node).action("reportNodeContent"),
    )
    .await;
    let repo = ctx.port::<dyn Repository<NodeContent>>()?;
    let Some(current) = repo.get(node).await? else {
        return Ok(());
    };
    let mut next = current.value;
    let now = ctx.now();
    if !overdue(next.recorded_at, next.unrecorded, now) {
        return Ok(());
    }
    record(ctx, node, &next.report, next.unrecorded.saturating_sub(1)).await?;
    next.recorded_at = Some(now);
    next.unrecorded = 0;
    repo.update(node, current.revision, next).await?;
    Ok(())
}

/// What the farm nodes last reported, by node.
pub async fn reports(ctx: &Ctx) -> Result<BTreeMap<String, NodeContent>, ApiError> {
    Ok(ctx
        .port::<dyn Repository<NodeContent>>()?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect())
}

/// The files of a profile bundle, by their path inside it (`/` separated), base64.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleUpload {
    /// `manifest.yaml`, `profile.yaml`, `blobs/<sha256>`…
    pub files: BTreeMap<String, String>,
}

/// An accepted upload.
#[derive(Debug, Serialize, JsonSchema)]
pub struct BundleUploaded {
    /// Profile at a version.
    pub profile: ProfileRef,
    /// SHA-256 of `manifest.yaml`.
    pub bundle_sha256: Sha256Digest,
    /// Files stored.
    pub files: usize,
    /// Their size.
    pub bytes: u64,
    /// Key id of `signature.yaml`, when the bundle has one. The nodes check the signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_key_id: Option<String>,
    /// The publication that carries the release to the nodes, when a deployed decoy uses it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationSummary>,
    /// Why that publication failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication_error: Option<String>,
}

/// The JSON body of an upload, bounded by [`BundleLimits`] rather than by the API's usual
/// body limit.
pub struct BundleBody(pub BundleUpload);

impl FromRequest<AppState> for BundleBody {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, ApiError> {
        let limit = state
            .port::<BundleLimits>()
            .ok_or_else(ApiError::internal)?
            .body_bytes;
        let json_body = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json_body {
            return Err(ApiError::new(ErrorCode::UnsupportedMediaType)
                .detail("send the body as application/json"));
        }
        let bytes = match Limited::new(req.into_body(), limit).collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) if e.is::<LengthLimitError>() => {
                return Err(ApiError::new(ErrorCode::PayloadTooLarge));
            }
            Err(_) => {
                return Err(
                    ApiError::new(ErrorCode::BadRequest).detail("the body could not be read")
                );
            }
        };
        parse_json(&bytes).map(BundleBody)
    }
}

fn refused(path: &str, message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed).fields([FieldProblem::new(
        Location::Body,
        path,
        message.into(),
    )])
}

/// The decoded files, within `limits`.
fn decode(
    upload: BundleUpload,
    limits: &BundleLimits,
) -> Result<BTreeMap<String, Bytes>, ApiError> {
    if upload.files.len() > limits.files {
        return Err(refused(
            "files",
            format!("more than {} files", limits.files),
        ));
    }
    let mut out = BTreeMap::new();
    let mut total = 0u64;
    for (path, encoded) in upload.files {
        if encoded.len() / 4 > limits.file_bytes / 3 + 1 {
            return Err(refused("files", format!("`{path}` is too large")));
        }
        let data = STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| refused("files", format!("`{path}` is not base64")))?;
        total = total.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if data.len() > limits.file_bytes || total > limits.total_bytes {
            return Err(refused("files", "the bundle is too large"));
        }
        out.insert(path, Bytes::from(data));
    }
    Ok(out)
}

/// The bundle must load (layout, manifest, parsing and compilation) and be the registered one.
/// Signature and gate are the node's policy: it holds the pinned keys.
fn check_bundle(
    version: &ProfileVersion,
    files: BTreeMap<String, Bytes>,
) -> Result<SignatureStatus, ApiError> {
    let Some(manifest) = files.get("manifest.yaml") else {
        return Err(refused("files", "manifest.yaml is required"));
    };
    if Sha256Digest::of(manifest) != version.bundle_sha256 {
        return Err(refused(
            "files",
            "the SHA-256 of manifest.yaml is not the registered bundle_sha256",
        ));
    }
    if u64::try_from(manifest.len()).is_ok_and(|n| n > MAX_MANIFEST_BYTES)
        || files
            .get("signature.yaml")
            .is_some_and(|s| u64::try_from(s.len()).is_ok_and(|n| n > MAX_SIGNATURE_BYTES))
    {
        return Err(refused(
            "files",
            "manifest.yaml or signature.yaml is too large",
        ));
    }
    let bundle = Bundle::from_files(files, &LoadOptions::default()).map_err(|e| {
        let found: Vec<FieldProblem> = e
            .diagnostics
            .iter()
            .take(MAX_DIAGNOSTICS)
            .map(|d| {
                FieldProblem::new(
                    Location::Body,
                    format!("files.{}", d.location.file),
                    d.message.clone(),
                )
            })
            .collect();
        ApiError::new(ErrorCode::ValidationFailed).fields(found)
    })?;
    let product = &bundle.spec().product;
    let wanted = &version.profile;
    if bundle.id() != wanted.name()
        || (product.version != wanted.version() && product.build != wanted.version())
    {
        return Err(refused(
            "files",
            format!(
                "the bundle is `{}` {}, not `{wanted}`",
                bundle.id(),
                product.version
            ),
        ));
    }
    Ok(bundle.signature().clone())
}

/// Whether any farm node gets a release of a version in `channel`.
async fn delivered_somewhere(ctx: &Ctx, channel: ReleaseChannel) -> Result<bool, ApiError> {
    if matches!(channel, ReleaseChannel::Canary | ReleaseChannel::Fleet) {
        return Ok(true);
    }
    Ok(repo_of::<FarmNode>(ctx)?
        .scan(SCAN)
        .await?
        .iter()
        .any(|(_, n)| {
            n.value.spec.state != NodeState::Retired
                && n.value.spec.labels.contains_key(DEVELOPMENT_RELEASES_LABEL)
        }))
}

/// `PUT /api/v1/profile-versions/{id}/bundle`.
pub async fn upload_bundle(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
    BundleBody(upload): BundleBody,
) -> Result<Response, ApiError> {
    let version = load::<ProfileVersion>(&ctx, &key).await?.value.spec;
    if version.channel == ReleaseChannel::Withdrawn {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail("this version is withdrawn"));
    }
    let limits = *ctx.port::<BundleLimits>()?;
    let files = decode(upload, &limits)?;
    let signature = {
        let version = version.clone();
        let files = files.clone();
        tokio::task::spawn_blocking(move || check_bundle(&version, files))
            .await
            .map_err(|_| ApiError::internal())??
    };
    let signature_key_id = match signature {
        SignatureStatus::Absent => None,
        SignatureStatus::Unverified { key_id, .. } | SignatureStatus::Verified { key_id, .. } => {
            Some(key_id)
        }
    };
    if let (Some(said), Some(found)) = (&version.signed_by, &signature_key_id)
        && said != found
    {
        return Err(refused(
            "files",
            format!("signature.yaml is by key `{found}`, the record says `{said}`"),
        ));
    }

    let mut release = BundleRelease {
        profile: version.profile.clone(),
        manifest: ObjectRef::of(&[]),
        signature: None,
        files: Vec::new(),
        uploaded_at: ctx.now(),
        uploaded_by: ctx.principal().id.clone(),
    };
    let objects = ctx.port::<BundleObjects>()?;
    let mut bytes = 0u64;
    let count = files.len();
    for (path, data) in files {
        let object = ObjectRef::of(&data);
        bytes = bytes.saturating_add(object.size);
        let stored = objects
            .0
            .put(data)
            .await
            .map_err(|e| ApiError::unavailable().detail(e.to_string()))?;
        if stored.sha256 != object.sha256 {
            return Err(ApiError::internal());
        }
        match path.as_str() {
            "manifest.yaml" => release.manifest = object,
            "signature.yaml" => release.signature = Some(object),
            _ => release.files.push(object),
        }
    }

    let releases = ctx.port::<dyn Repository<BundleRelease>>()?;
    let current = releases.get(&key).await?;
    ctx.audit_write(
        AuditEvent::object("profile_bundle", &key)
            .action("profiles.bundle.upload")
            .detail(json!({
                "bundle_sha256": release.manifest.sha256,
                "files": count,
                "bytes": bytes,
                "signed_by": signature_key_id,
            })),
    )
    .await?;
    match current {
        Some(c) => releases.update(&key, c.revision, release).await?,
        None => releases.insert(&key, release).await?,
    };

    // Decoys already deployed with this version get it now.
    let used = state::assemble(&ctx)
        .await?
        .decoys
        .iter()
        .any(|d| d.profiles.iter().any(|b| b.profile == version.profile));
    let (publication, mut publication_error) = if used {
        exposure::publish(&ctx).await
    } else {
        (None, None)
    };
    if used && publication_error.is_none() && !delivered_somewhere(&ctx, version.channel).await? {
        publication_error = Some(format!(
            "the version is in `{}`: no farm node gets it until it is promoted, or labelled \
             `{DEVELOPMENT_RELEASES_LABEL}`",
            version.channel.as_str()
        ));
    }
    Ok(axum::Json(BundleUploaded {
        profile: version.profile,
        bundle_sha256: version.bundle_sha256,
        files: count,
        bytes,
        signature_key_id,
        publication,
        publication_error,
    })
    .into_response())
}
