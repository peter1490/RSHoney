//! Cases (docs/05 §2.13): a light case object grouping alerts, sessions, artifacts, token trips
//! and notes; evidence export with hashes and a custody record; two-way synchronisation with
//! the organisation's case tool. Detection links alerts to cases through [`CaseDirectory`].
//!
//! * A legal hold keeps what a case refers to from retention and erasure; one administrator sets
//!   it (`holdCase`), two lift it (an admin change of kind `legal_hold_release`).
//! * Every write is audited with the case before and after (without its items and timeline,
//!   which only grow); attaching an item audits the item.
//! * Exporting evidence and reading an export are audited sensitive reads (`download`).
//! * Long work (packaging evidence) runs through the [`ports::EvidencePackager`] port and
//!   answers with a job reference.

pub mod archive;
pub mod model;
pub mod ports;
pub mod sync;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::{AlertId, CaseId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Value, json};

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::{CaseItemId, EvidenceExportId, NoteId, TokenTripId};
use crate::list::eval::select;
use crate::list::{ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::admin::settings::{
    AlertSessionCoverage, RetentionGuard, Shield, settings_in_force,
};
use crate::modules::detection::alerts::Alert;
use crate::modules::sessions::model::SessionStore;
use crate::modules::shared::repo_source;
use crate::modules::sharing::check_text;
use crate::modules::sharing::opsec::OpsecInventory;
use crate::store::{Repository, StoreError, Versioned};
use model::*;
use ports::{
    ArtifactNames, CaseToolSync, EvidenceItem, EvidenceJob, EvidencePackager, EvidenceRequest,
    MemoryCaseTool, MemoryEvidencePackager, RemoteCase,
};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "cases",
    title: "Cases",
    description: "Cases grouping alerts, sessions, artifacts and notes; evidence export with \
                  hashes and custody; synchronisation with the existing case tool.",
    status: ModuleStatus::Complete,
};

/// A case another module opens (a session action): it starts `open`, with its first item
/// attached and `opened` and `item_added` on its timeline. The caller validates the text and
/// audits the change.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenCase {
    /// Identifier chosen by the caller (named in its audit record).
    pub id: CaseId,
    /// Title (1–300 characters).
    pub title: String,
    /// Description.
    pub description: Option<String>,
    /// First item: kind and referenced object.
    pub item: Option<(CaseItemKind, String)>,
    /// Who opens it.
    pub by: String,
    /// When.
    pub at: Timestamp,
}

/// Which cases exist, and opening one (the case module or the external case tool).
pub trait CaseDirectory: Send + Sync + 'static {
    /// Whether `id` names an open case.
    fn exists(&self, id: CaseId) -> BoxFuture<'_, Result<bool, String>>;
    /// Opens a case; returns its identifier.
    fn create(&self, case: OpenCase) -> BoxFuture<'_, Result<CaseId, String>>;
}

/// In-memory [`CaseDirectory`] (bounded).
#[derive(Default)]
pub struct MemoryCaseDirectory {
    /// Known cases.
    pub cases: RwLock<BTreeSet<CaseId>>,
}

impl CaseDirectory for MemoryCaseDirectory {
    fn exists(&self, id: CaseId) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move { Ok(self.cases.read().contains(&id)) })
    }
    fn create(&self, case: OpenCase) -> BoxFuture<'_, Result<CaseId, String>> {
        Box::pin(async move {
            let mut c = self.cases.write();
            if c.len() >= 100_000 {
                return Err("case directory full".into());
            }
            c.insert(case.id);
            Ok(case.id)
        })
    }
}

/// [`CaseDirectory`] over the case repository (the default): a case exists while it is not
/// closed.
pub struct RepoCaseDirectory {
    repo: Arc<dyn Repository<Case>>,
    env: Arc<dyn rsh_base::Env>,
}

impl RepoCaseDirectory {
    /// A directory over `repo` (`env` names the items it attaches).
    pub fn new(repo: Arc<dyn Repository<Case>>, env: Arc<dyn rsh_base::Env>) -> Self {
        Self { repo, env }
    }
}

impl CaseDirectory for RepoCaseDirectory {
    fn exists(&self, id: CaseId) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move {
            let key = id.to_string();
            match self.repo.get(&key).await {
                Ok(Some(v)) => Ok(v.value.status != CaseStatus::Closed),
                Ok(None) => Ok(false),
                Err(e) => Err(e.to_string()),
            }
        })
    }
    fn create(&self, case: OpenCase) -> BoxFuture<'_, Result<CaseId, String>> {
        Box::pin(async move {
            let title = case.title.trim();
            let n = title.chars().count();
            if n == 0 || n > 300 || title.chars().any(char::is_control) {
                return Err("a case title has 1 to 300 characters".into());
            }
            let mut c = Case {
                id: case.id,
                title: title.to_owned(),
                description: case
                    .description
                    .map(|d| crate::error::clip(d.trim(), 20_000)),
                status: CaseStatus::Open,
                severity: None,
                assignee: None,
                tags: BTreeSet::new(),
                items: Vec::new(),
                timeline: Vec::new(),
                timeline_truncated: false,
                external: None,
                resolution: None,
                closed_at: None,
                retain_until: None,
                legal_hold: None,
                created_by: case.by.clone(),
                created_at: case.at,
                updated_by: case.by.clone(),
                updated_at: case.at,
            };
            c.record(case.at, &case.by, "opened", None);
            if let Some((kind, ref_id)) = case.item {
                c.items.push(CaseItem {
                    id: CaseItemId::generate(self.env.as_ref()),
                    kind,
                    ref_id: Some(ref_id.clone()),
                    note_id: None,
                    text: None,
                    added_by: case.by.clone(),
                    added_at: case.at,
                    sessions_total: None,
                });
                c.record(
                    case.at,
                    &case.by,
                    "item_added",
                    Some(format!("{} {ref_id}", kind.as_str())),
                );
            }
            self.repo
                .insert(&case.id.to_string(), c)
                .await
                .map_err(|e| e.to_string())?;
            Ok(case.id)
        })
    }
}

const READ: Access = Access::Permission(Permission::Read);
const WRITE: Access = Access::Permission(Permission::CasesWrite);
const DOWNLOAD: Access = Access::Permission(Permission::Download);
const HOLD: Access = Access::Permission(Permission::AdminManage);

/// A case as served.
#[derive(Serialize, JsonSchema)]
pub struct CaseView {
    /// The case.
    #[serde(flatten)]
    pub case: Case,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl CaseView {
    fn of(v: Versioned<Case>) -> Self {
        Self {
            etag: etag("case", &v.value.id.to_string(), v.revision),
            revision: v.revision,
            case: v.value,
        }
    }
}

/// A case as listed (without its items and timeline).
#[derive(Serialize, JsonSchema)]
pub struct CaseRow {
    /// Identifier.
    pub id: CaseId,
    /// Title.
    pub title: String,
    /// State.
    pub status: CaseStatus,
    /// Severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<rsh_core::Severity>,
    /// Assignee.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Tags.
    pub tags: BTreeSet<String>,
    /// Attached items.
    pub item_count: usize,
    /// Link to the external case tool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalLink>,
    /// Creator.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last change.
    pub updated_at: Timestamp,
    /// Closing time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<Timestamp>,
    /// Legal hold, when one is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legal_hold: Option<LegalHold>,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl CaseRow {
    fn of(v: Versioned<Case>) -> Self {
        let c = v.value;
        Self {
            etag: etag("case", &c.id.to_string(), v.revision),
            revision: v.revision,
            id: c.id,
            title: c.title,
            status: c.status,
            severity: c.severity,
            assignee: c.assignee,
            tags: c.tags,
            item_count: c.items.len(),
            external: c.external,
            created_by: c.created_by,
            created_at: c.created_at,
            updated_at: c.updated_at,
            closed_at: c.closed_at,
            legal_hold: c.legal_hold,
        }
    }
}

/// An evidence export with the state of its packaging job.
#[derive(Serialize, JsonSchema)]
pub struct EvidenceExportView {
    /// The export.
    #[serde(flatten)]
    pub export: EvidenceExport,
    /// The packaging job (absent when the packager no longer knows it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<EvidenceJob>,
}

/// The answer to `syncCase`.
#[derive(Serialize, JsonSchema)]
pub struct SyncResult {
    /// The case afterwards.
    pub case: CaseView,
    /// The case in the external tool afterwards.
    pub remote: RemoteCase,
    /// Fields taken from the case tool (`status`, `assignee`), when it changed last.
    pub applied: Vec<String>,
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let cases = r.repository::<Case>("case", 100_000);
    let env = r.env();
    r.port(|| Arc::new(RepoCaseDirectory::new(cases, env)) as Arc<dyn CaseDirectory>);
    r.repository::<EvidenceExport>("evidence_export", 100_000);
    r.repository::<sync::CaseSyncState>(sync::SYNC_STATE, 100_000);
    r.port(|| Arc::new(MemoryCaseTool::default()) as Arc<dyn CaseToolSync>);
    r.port(|| Arc::new(MemoryEvidencePackager::default()) as Arc<dyn EvidencePackager>);

    let id = "Case identifier.";
    r.add(
        Op::get("/api/v1/cases", "listCases", READ)
            .summary("List cases")
            .list::<CaseRow, NoParams>(ListSpec {
                fields: case_fields,
                default_sort: "-updated_at",
            }),
        list_cases,
    );
    r.add(
        Op::post("/api/v1/cases", "createCase", WRITE)
            .summary("Open a case")
            .body::<NewCase>()
            .body_example(json!({
                "title": "Exploit sprayer against the VPN decoys",
                "severity": "high",
                "assignee": "team:soc",
                "tags": ["vpn"]
            }))
            .ok::<CaseView>(201, "The case.")
            .etag(),
        create_case,
    );
    r.add(
        Op::get("/api/v1/cases/{id}", "getCase", READ)
            .summary("Get a case")
            .path_param::<CaseId>("id", id)
            .ok::<CaseView>(200, "The case, with its items and timeline.")
            .etag(),
        get_case,
    );
    r.add(
        Op::patch("/api/v1/cases/{id}", "updateCase", WRITE)
            .summary("Update a case (status, assignee, title)")
            .describe(
                "Absent fields are left as they are; `assignee: null` unassigns. Closing needs a \
                 `resolution`; reopening clears it. Every change lands in the timeline.",
            )
            .path_param::<CaseId>("id", id)
            .if_match()
            .body::<UpdateCase>()
            .body_example(json!({"status": "closed", "resolution": "Blocked at the edge."}))
            .ok::<CaseView>(200, "The case.")
            .etag(),
        update_case,
    );
    r.add(
        Op::post("/api/v1/cases/{id}/items", "addCaseItem", WRITE)
            .summary("Attach an alert, session, artifact or note")
            .describe(
                "Alerts and sessions must exist; artifacts are named by their SHA-256 (or the \
                 `art_` id of a stored file event, kept as its SHA-256), token \
                 trips by `trp_…`. The same object is attached once. A closed case takes no item.",
            )
            .path_param::<CaseId>("id", id)
            .body::<AddCaseItem>()
            .body_example(json!({"kind": "note", "text": "Same payload as last week."}))
            .ok::<CaseItemAdded>(201, "The item.")
            .errors(&[ErrorCode::AlreadyExists, ErrorCode::Conflict]),
        add_item,
    );
    r.add(
        Op::post("/api/v1/cases/{id}/legal-hold", "holdCase", HOLD)
            .summary("Set a legal hold on a case")
            .describe(
                "What the case refers to (events, stored objects, captures) is exempt from \
                 retention and erasure until the hold is lifted. Lifting takes two people: \
                 request an admin change of kind `legal_hold_release`. Repeating the request on \
                 a held case marks the stored objects again.",
            )
            .path_param::<CaseId>("id", id)
            .body::<NewLegalHold>()
            .body_example(json!({"reason": "Police complaint: keep until the ruling."}))
            .ok::<CaseView>(200, "The case, held.")
            .etag()
            .error(ErrorCode::Conflict)
            .error(ErrorCode::NotConfigured),
        hold_case,
    );
    r.add(
        Op::post(
            "/api/v1/cases/{id}/evidence-exports",
            "exportCaseEvidence",
            DOWNLOAD,
        )
        .summary("Export evidence with hashes and a custody record")
        .describe(
            "Packages the case and the objects it references (session summaries with their \
             capture digests, alerts) with a SHA-256 manifest and a custody record, through the \
             evidence packager. An audited sensitive read. `redact_internals` scrubs decoy \
             addresses, sensor identities and internal host names from the documents. When the \
             package is stored, `status.archive_sha256` names the archive (the documents, \
             `custody.json` and `manifest.json`), served by `downloadObject`.",
        )
        .path_param::<CaseId>("id", id)
        .body::<NewEvidenceExport>()
        .body_example(json!({"reason": "Requested by legal for the police complaint."}))
        .ok::<EvidenceExportView>(202, "The export job."),
        export_evidence,
    );
    r.add(
        Op::get(
            "/api/v1/cases/{id}/evidence-exports",
            "listCaseEvidenceExports",
            DOWNLOAD,
        )
        .summary("List a case's evidence exports")
        .describe(
            "Every export of the case, newest first by default: who asked, why, whether the \
             documents were scrubbed and the case revision exported. The manifests stay behind \
             `getCaseEvidenceExport`, an audited read.",
        )
        .path_param::<CaseId>("id", id)
        .list::<EvidenceExport, NoParams>(ListSpec {
            fields: export_fields,
            default_sort: "-requested_at",
        }),
        list_exports,
    );
    r.add(
        Op::get(
            "/api/v1/cases/{id}/evidence-exports/{export_id}",
            "getCaseEvidenceExport",
            DOWNLOAD,
        )
        .summary("Get an evidence export and its manifest")
        .path_param::<CaseId>("id", id)
        .path_param::<EvidenceExportId>("export_id", "Evidence export identifier.")
        .ok::<EvidenceExportView>(200, "The export, with the manifest once packaged.")
        .audit_read(),
        get_export,
    );
    r.add(
        Op::post("/api/v1/cases/{id}/sync", "syncCase", WRITE)
            .summary("Synchronise with the external case tool")
            .describe(
                "Two-way: when the case changed last in the case tool, its status and assignee \
                 are taken from there; then the case is pushed and linked.",
            )
            .path_param::<CaseId>("id", id)
            .ok::<SyncResult>(202, "The case and its state in the case tool.")
            .etag()
            .error(ErrorCode::Conflict)
            .error(crate::error::ErrorCode::NotConfigured),
        sync_case,
    );
}

fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<Case>>, ApiError> {
    ctx.port::<dyn Repository<Case>>()
}

fn exports(ctx: &Ctx) -> Result<Arc<dyn Repository<EvidenceExport>>, ApiError> {
    ctx.port::<dyn Repository<EvidenceExport>>()
}

fn port_down(e: String) -> ApiError {
    tracing::error!(error = %e, "cases port failed");
    ApiError::unavailable()
}

/// A revision conflict on a route without `If-Match`.
fn changed(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict { .. } => ApiError::new(ErrorCode::Conflict)
            .detail("the case changed meanwhile; read it again and retry"),
        other => other.into(),
    }
}

async fn load(ctx: &Ctx, id: CaseId) -> Result<Versioned<Case>, ApiError> {
    repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("case"))
}

/// The case without the parts that only grow (for audit records).
fn head(c: &Case) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("items");
        o.remove("timeline");
        o.insert("item_count".into(), json!(c.items.len()));
    }
    v
}

fn check_assignee(v: &str) -> Result<(), ApiError> {
    let rest = v.strip_prefix("user:").or_else(|| v.strip_prefix("team:"));
    match rest {
        Some(r)
            if (1..=128).contains(&r.len())
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.@:-".contains(&b)) =>
        {
            Ok(())
        }
        _ => Err(ApiError::invalid_field(
            "assignee",
            "`user:<subject>` or `team:<name>` (1 to 128 of `[A-Za-z0-9_.@:-]`)",
        )),
    }
}

/// Most tags on a case.
pub const MAX_TAGS: usize = 32;

fn check_tags(tags: &BTreeSet<String>) -> Result<(), ApiError> {
    if tags.len() > MAX_TAGS {
        return Err(ApiError::invalid_field(
            "tags",
            format!("at most {MAX_TAGS} tags"),
        ));
    }
    for t in tags {
        if t.is_empty()
            || t.len() > 64
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:/=-".contains(&b))
        {
            return Err(ApiError::invalid_field(
                "tags",
                "1 to 64 of `[A-Za-z0-9_.:/=-]` each",
            ));
        }
    }
    Ok(())
}

async fn list_cases(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = repo_source(repo(&ctx)?, |_, v| CaseRow::of(v));
    ctx.list(req, source).await
}

async fn create_case(ctx: Ctx, ApiJson(body): ApiJson<NewCase>) -> Result<Response, ApiError> {
    check_text("title", &body.title, 1, 300)?;
    if let Some(d) = &body.description {
        check_text("description", d, 0, 20_000)?;
    }
    if let Some(a) = &body.assignee {
        check_assignee(a)?;
    }
    check_tags(&body.tags)?;
    let now = ctx.now();
    let by = ctx.principal().id.clone();
    let mut case = Case {
        id: CaseId::generate(ctx.env()),
        title: body.title.trim().to_owned(),
        description: body.description.map(|d| d.trim().to_owned()),
        status: CaseStatus::Open,
        severity: body.severity,
        assignee: body.assignee,
        tags: body.tags,
        items: Vec::new(),
        timeline: Vec::new(),
        timeline_truncated: false,
        external: None,
        resolution: None,
        closed_at: None,
        retain_until: None,
        legal_hold: None,
        created_by: by.clone(),
        created_at: now,
        updated_by: by.clone(),
        updated_at: now,
    };
    case.record(now, &by, "opened", None);
    let key = case.id.to_string();
    ctx.audit_write(AuditEvent::object("case", &key).after(&head(&case)))
        .await?;
    let v = CaseView::of(repo(&ctx)?.insert(&key, case).await?);
    Ok(tagged(StatusCode::CREATED, &v.etag.clone(), &v))
}

async fn get_case(ctx: Ctx, ApiPath(id): ApiPath<CaseId>) -> Result<Response, ApiError> {
    let mut v = CaseView::of(load(&ctx, id).await?);
    // An alert that grew since it was attached may list only some of its sessions now.
    for item in &mut v.case.items {
        if item.kind == CaseItemKind::Alert
            && let Some(r) = item.ref_id.as_deref()
            && let Some(alert) = alert_of(&ctx, r).await?
            && alert.sessions_total.is_some()
        {
            item.sessions_total = alert.sessions_total;
        }
    }
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

/// The alert `id`, where this server keeps alerts.
async fn alert_of(ctx: &Ctx, id: &str) -> Result<Option<Alert>, ApiError> {
    let Some(alerts) = ctx.state.port::<dyn Repository<Alert>>() else {
        return Ok(None);
    };
    Ok(alerts.get(id).await?.map(|v| v.value))
}

/// What a case keeps of the sessions of `alert`, to say when the alert lists only some of them.
pub(crate) async fn session_coverage(ctx: &Ctx, alert: &Alert) -> Option<AlertSessionCoverage> {
    if alert.sessions_cut != Some(true) {
        return None;
    }
    let listed = u64::try_from(alert.sessions.len()).unwrap_or(u64::MAX);
    // What is known without asking: the listed ones are kept, the rest may not be.
    let listed_only = AlertSessionCoverage {
        sessions_total: alert.sessions_total.unwrap_or(listed).max(listed),
        sessions_kept: listed,
        complete: false,
    };
    let Some(guard) = ctx.state.port::<dyn RetentionGuard>() else {
        return Some(listed_only);
    };
    Some(match guard.alert_sessions(alert.id).await {
        Ok(found) => found.unwrap_or(listed_only),
        Err(e) => {
            tracing::warn!(error = %e, "the sessions of an alert cannot be counted");
            listed_only
        }
    })
}

/// Why the case `id` keeps its evidence whatever one person says: on legal hold, or closed and
/// inside its legal period.
pub(crate) async fn kept_evidence(ctx: &Ctx, id: CaseId) -> Result<Option<&'static str>, ApiError> {
    let Some(case) = repo(ctx)?.get(&id.to_string()).await?.map(|v| v.value) else {
        return Ok(None);
    };
    if case.legal_hold.is_some() {
        return Ok(Some("on legal hold"));
    }
    if case.status != CaseStatus::Closed {
        return Ok(None);
    }
    let until = match (case.retain_until, case.closed_at) {
        (Some(until), _) => Some(until),
        // Closed before the date was recorded: the period runs from the closure.
        (None, Some(closed)) => kept_until(closed, settings_in_force(ctx).await?.case_legal_days),
        (None, None) => None,
    };
    Ok(until
        .is_none_or(|until| until > ctx.now())
        .then_some("closed and inside its legal period"))
}

/// Until when the evidence of a case closed at `closed` is kept.
fn kept_until(closed: Timestamp, legal_days: u32) -> Option<Timestamp> {
    let period = std::time::Duration::from_secs(u64::from(legal_days).saturating_mul(86_400));
    closed.checked_add(period)
}

/// Applies `body` to `case`, recording each change; whether anything changed. A case closed
/// here records that its evidence is kept `legal_days` more.
fn apply_update(
    case: &mut Case,
    body: UpdateCase,
    now: Timestamp,
    by: &str,
    legal_days: u32,
) -> Result<bool, ApiError> {
    let before = case.clone();
    if let Some(t) = body.title {
        check_text("title", &t, 1, 300)?;
        case.title = t.trim().to_owned();
    }
    if let Some(d) = body.description {
        check_text("description", &d, 0, 20_000)?;
        case.description = Some(d.trim().to_owned()).filter(|d| !d.is_empty());
    }
    if let Some(s) = body.severity {
        case.severity = Some(s);
    }
    if let Some(a) = body.assignee {
        if let Some(a) = &a {
            check_assignee(a)?;
        }
        case.assignee = a;
    }
    if let Some(t) = body.tags {
        check_tags(&t)?;
        case.tags = t;
    }
    let status = body.status.unwrap_or(case.status);
    if let Some(r) = &body.resolution {
        if status != CaseStatus::Closed {
            return Err(ApiError::invalid_field(
                "resolution",
                "only a closed case has a resolution",
            ));
        }
        check_text("resolution", r, 1, 2000)?;
    }
    match (case.status, status) {
        (CaseStatus::Closed, CaseStatus::Closed) => {
            if let Some(r) = body.resolution {
                case.resolution = Some(r.trim().to_owned());
            }
        }
        (_, CaseStatus::Closed) => {
            let Some(r) = body.resolution else {
                return Err(ApiError::invalid_field(
                    "resolution",
                    "closing a case needs a resolution",
                ));
            };
            case.resolution = Some(r.trim().to_owned());
            case.closed_at = Some(now);
            case.retain_until = kept_until(now, legal_days);
        }
        (_, s) => {
            case.resolution = None;
            case.closed_at = None;
            case.retain_until = None;
            case.status = s;
        }
    }
    case.status = status;
    let mut changes: Vec<(&str, Option<String>)> = Vec::new();
    if before.status != case.status {
        changes.push(("status", Some(case.status.as_str().to_owned())));
    }
    if before.assignee != case.assignee {
        changes.push(("assigned", case.assignee.clone()));
    }
    if before.title != case.title {
        changes.push(("retitled", None));
    }
    if before.description != case.description {
        changes.push(("described", None));
    }
    if before.severity != case.severity {
        changes.push(("severity", case.severity.map(|s| s.as_str().to_owned())));
    }
    if before.tags != case.tags {
        changes.push(("tagged", None));
    }
    if before.resolution != case.resolution && case.status == before.status {
        changes.push(("resolution", None));
    }
    let changed = !changes.is_empty();
    for (action, detail) in changes {
        case.record(now, by, action, detail);
    }
    Ok(changed)
}

async fn update_case(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<CaseId>,
    ApiJson(body): ApiJson<UpdateCase>,
) -> Result<Response, ApiError> {
    let cur = load(&ctx, id).await?;
    let key = id.to_string();
    if_match.check(&etag("case", &key, cur.revision))?;
    let mut next = cur.value.clone();
    let legal_days = settings_in_force(&ctx).await?.case_legal_days;
    if !apply_update(&mut next, body, ctx.now(), &ctx.principal().id, legal_days)? {
        return Err(ApiError::invalid_field("body", "nothing to change"));
    }
    // A case reopened is evidence again. A case closed releases nothing now.
    let reopened = cur.value.status == CaseStatus::Closed && next.status != CaseStatus::Closed;
    let shielded = if reopened { shield(&ctx).await? } else { None };
    ctx.audit_write(
        AuditEvent::object("case", &key)
            .before(&head(&cur.value))
            .after(&head(&next)),
    )
    .await?;
    let v = CaseView::of(repo(&ctx)?.update(&key, cur.revision, next).await?);
    cover(shielded, id).await?;
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

/// What keeps the stores from deleting while evidence is being recorded.
pub(crate) type Shielded = Option<(Arc<dyn RetentionGuard>, Shield)>;

/// Before a change that makes data a case's evidence is stored: from here on no rule of a
/// store deletes it. `None` where nothing can delete (no store behind this server). On an
/// error nothing is to be stored.
pub(crate) async fn shield(ctx: &Ctx) -> Result<Shielded, ApiError> {
    let Some(guard) = ctx.state.port::<dyn RetentionGuard>() else {
        return Ok(None);
    };
    match guard.shield().await {
        Ok(shield) => Ok(Some((guard, shield))),
        Err(e) => {
            tracing::error!(error = %e, "the stores cannot be told to keep evidence");
            Err(ApiError::unavailable()
                .detail("the stores could not be told to keep this evidence: nothing changed"))
        }
    }
}

/// Once the change of `case` is stored: the holds and tags of its stored files.
pub(crate) async fn cover(shielded: Shielded, case: CaseId) -> Result<(), ApiError> {
    let Some((guard, _shield)) = shielded else {
        return Ok(());
    };
    guard.cover(case).await.map_err(|e| {
        tracing::error!(error = %e, %case, "a change of a case is stored but not fully protected");
        let what = e.detail.map(|d| format!(": {d}")).unwrap_or_default();
        ApiError::unavailable().detail(format!(
            "the change is recorded and the passes keep the evidence, but the {} failed while \
             protecting it{what}; `holdCase` does that again for a case on hold",
            e.store
        ))
    })
}

async fn hold_case(
    ctx: Ctx,
    ApiPath(id): ApiPath<CaseId>,
    ApiJson(body): ApiJson<NewLegalHold>,
) -> Result<Response, ApiError> {
    check_text("reason", &body.reason, 1, 1000)?;
    // Before the record says so: nothing would carry it to the stores.
    ctx.port::<dyn RetentionGuard>()?;
    let cur = load(&ctx, id).await?;
    let key = id.to_string();
    // Said again on a held case: the hold stays as it is, its objects are marked again.
    let held = cur.value.legal_hold.is_some();
    let now = ctx.now();
    let by = ctx.principal().id.clone();
    let mut next = cur.value.clone();
    if !held {
        next.legal_hold = Some(LegalHold {
            set_by: by.clone(),
            set_at: now,
            reason: body.reason.trim().to_owned(),
        });
        next.record(
            now,
            &by,
            "legal_hold_set",
            Some(body.reason.trim().to_owned()),
        );
    }
    let shielded = shield(&ctx).await?;
    ctx.audit_write(
        AuditEvent::object("case", &key)
            .action("cases.hold.set")
            .after(&next.legal_hold)
            .detail(json!({ "reason": body.reason.trim() })),
    )
    .await?;
    let v = if held {
        cur
    } else {
        repo(&ctx)?
            .update(&key, cur.revision, next)
            .await
            .map_err(changed)?
    };
    cover(shielded, id).await?;
    let v = CaseView::of(v);
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

/// The revision of the hold of case `id` (the time it was set), for the request that lifts it.
pub(crate) async fn hold_revision(ctx: &Ctx, id: CaseId) -> Result<Option<u64>, ApiError> {
    Ok(repo(ctx)?
        .get(&id.to_string())
        .await?
        .and_then(|c| c.value.legal_hold)
        .map(|h| u64::try_from(h.set_at.unix_millis()).unwrap_or(0)))
}

/// Lifts the hold of revision `hold` on case `id`; the caller has had it approved and audited.
/// The stored objects are released first, while the case still reads as held: a release that
/// fails leaves the case held. What the lifted hold kept goes with a later pass.
pub(crate) async fn release_hold(ctx: &Ctx, id: CaseId, hold: u64) -> Result<(), ApiError> {
    let guard = ctx.port::<dyn RetentionGuard>()?;
    let cur = load(ctx, id).await?;
    if hold_revision(ctx, id).await? != Some(hold) {
        return Err(ApiError::new(ErrorCode::PreconditionFailed));
    }
    if let Err(e) = guard.unmark(id).await {
        tracing::error!(error = %e, "stored objects of a case could not be released");
        hold_again(guard.as_ref(), id).await;
        return Err(ApiError::unavailable()
            .detail("the stored objects could not be released: the hold stays"));
    }
    let now = ctx.now();
    let by = ctx.principal().id.clone();
    let mut next = cur.value.clone();
    next.legal_hold = None;
    next.record(now, &by, "legal_hold_lifted", None);
    if let Err(e) = repo(ctx)?.update(&id.to_string(), cur.revision, next).await {
        hold_again(guard.as_ref(), id).await;
        return Err(changed(e));
    }
    Ok(())
}

/// Puts the hold back on the stored objects after a release that was not recorded.
async fn hold_again(guard: &dyn RetentionGuard, id: CaseId) {
    if let Err(e) = guard.cover(id).await {
        tracing::error!(error = %e, "stored objects of a held case are not marked");
    }
}

/// Checks the reference of an item to attach and returns it in canonical form.
async fn check_ref(ctx: &Ctx, kind: CaseItemKind, r: Option<&str>) -> Result<String, ApiError> {
    let bad = |m: &str| ApiError::invalid_field("ref_id", m);
    let Some(r) = r.map(str::trim) else {
        return Err(bad("this kind of item names the object it attaches"));
    };
    if r.len() > 128 {
        return Err(bad("too long"));
    }
    match kind {
        CaseItemKind::Alert => {
            let id: AlertId = r.parse().map_err(|_| bad("not an alert identifier"))?;
            let found = ctx
                .port::<dyn Repository<Alert>>()?
                .get(&id.to_string())
                .await?;
            if found.is_none() {
                return Err(bad("no such alert"));
            }
            Ok(id.to_string())
        }
        CaseItemKind::Session => {
            let id: SessionId = r.parse().map_err(|_| bad("not a session identifier"))?;
            let found = ctx.port::<dyn SessionStore>()?.get(id, 0).await?;
            if found.is_none() {
                return Err(bad("no such session"));
            }
            Ok(id.to_string())
        }
        CaseItemKind::Artifact => {
            // Kept by digest: retention has to find the stored file.
            if r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(r.to_ascii_lowercase());
            }
            let Ok(id) = r.parse::<rsh_core::ids::ArtifactId>() else {
                return Err(bad(
                    "an artifact is named by its SHA-256 (64 hexadecimal characters)",
                ));
            };
            let found = match ctx.state.port::<dyn ArtifactNames>() {
                Some(names) => names.digest_of(id).await.map_err(|e| {
                    tracing::warn!(error = %e, "the file of an artifact cannot be looked up");
                    ApiError::unavailable().detail("the events store cannot be read")
                })?,
                None => None,
            };
            found.map(|sha| sha.to_hex()).ok_or_else(|| {
                bad(
                    "no stored event names a file by this identifier: paste the file's SHA-256 \
                     (64 hexadecimal characters) instead",
                )
            })
        }
        CaseItemKind::TokenTrip => {
            let id: TokenTripId = r.parse().map_err(|_| bad("not a token trip identifier"))?;
            Ok(id.to_string())
        }
        CaseItemKind::Note => Err(bad("a note names no object")),
    }
}

async fn add_item(
    ctx: Ctx,
    ApiPath(id): ApiPath<CaseId>,
    ApiJson(body): ApiJson<AddCaseItem>,
) -> Result<Response, ApiError> {
    let (ref_id, note_id, text) = match body.kind {
        CaseItemKind::Note => {
            if body.ref_id.is_some() {
                return Err(ApiError::invalid_field("ref_id", "a note names no object"));
            }
            let t = body.text.unwrap_or_default();
            check_text("text", &t, 1, 20_000)?;
            (None, Some(NoteId::generate(ctx.env())), Some(t))
        }
        kind => {
            if let Some(t) = &body.text {
                check_text("text", t, 0, 2000)?;
            }
            let r = check_ref(&ctx, kind, body.ref_id.as_deref()).await?;
            (Some(r), None, body.text.filter(|t| !t.trim().is_empty()))
        }
    };
    let cur = load(&ctx, id).await?;
    if cur.value.status == CaseStatus::Closed {
        return Err(
            ApiError::new(ErrorCode::Conflict).detail("the case is closed; reopen it first")
        );
    }
    if cur.value.items.len() >= MAX_ITEMS {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail(format!("a case holds at most {MAX_ITEMS} items")));
    }
    if let Some(r) = &ref_id
        && cur
            .value
            .items
            .iter()
            .any(|i| i.kind == body.kind && i.ref_id.as_deref() == Some(r.as_str()))
    {
        return Err(ApiError::new(ErrorCode::AlreadyExists)
            .detail("this object is already attached to the case"));
    }
    let now = ctx.now();
    let by = ctx.principal().id.clone();
    let alert = match (body.kind, ref_id.as_deref()) {
        (CaseItemKind::Alert, Some(r)) => alert_of(&ctx, r).await?,
        _ => None,
    };
    let item = CaseItem {
        id: CaseItemId::generate(ctx.env()),
        kind: body.kind,
        ref_id,
        note_id,
        text: text.map(|t| t.trim().to_owned()),
        added_by: by.clone(),
        added_at: now,
        sessions_total: alert.as_ref().and_then(|a| a.sessions_total),
    };
    let mut next = cur.value.clone();
    next.items.push(item.clone());
    let detail = match &item.ref_id {
        Some(r) => format!("{} {r}", item.kind),
        None => item.kind.to_string(),
    };
    next.record(now, &by, "item_added", Some(detail));
    let key = id.to_string();
    let shielded = match item.kind {
        CaseItemKind::Note => None,
        _ => shield(&ctx).await?,
    };
    ctx.audit_write(
        AuditEvent::object("case", &key)
            .after(&item)
            .action("cases.item.add"),
    )
    .await?;
    let v = repo(&ctx)?
        .update(&key, cur.revision, next)
        .await
        .map_err(changed)?;
    cover(shielded, id).await?;
    let evidence_sessions = match &alert {
        Some(alert) => session_coverage(&ctx, alert).await,
        None => None,
    };
    let out = CaseItemAdded {
        case_id: id,
        item,
        case_etag: etag("case", &key, v.revision),
        case_revision: v.revision,
        evidence_sessions,
    };
    Ok((StatusCode::CREATED, axum::Json(out)).into_response())
}

/// Most transactions included per session in an evidence package (the full capture stays in
/// the object store; its digest is in the summary).
const EVIDENCE_TRANSACTIONS: usize = 0;

async fn resolve(ctx: &Ctx, item: &CaseItem) -> Result<Option<Value>, ApiError> {
    let Some(r) = &item.ref_id else {
        return Ok(None);
    };
    Ok(match item.kind {
        CaseItemKind::Session => match r.parse::<SessionId>() {
            Ok(id) => ctx
                .port::<dyn SessionStore>()?
                .get(id, EVIDENCE_TRANSACTIONS)
                .await?
                .and_then(|(rec, _)| serde_json::to_value(rec.summary).ok()),
            Err(_) => None,
        },
        CaseItemKind::Alert => ctx
            .port::<dyn Repository<Alert>>()?
            .get(r)
            .await?
            .and_then(|v| serde_json::to_value(v.value).ok()),
        _ => None,
    })
}

async fn export_evidence(
    ctx: Ctx,
    ApiPath(id): ApiPath<CaseId>,
    ApiJson(body): ApiJson<NewEvidenceExport>,
) -> Result<Response, ApiError> {
    check_text("reason", &body.reason, 1, 1000)?;
    let cur = load(&ctx, id).await?;
    let redact = if body.redact_internals {
        let snap = ctx
            .port::<dyn OpsecInventory>()?
            .snapshot()
            .await
            .map_err(port_down)?;
        Some(snap)
    } else {
        None
    };
    let mut items = Vec::with_capacity(cur.value.items.len());
    for it in &cur.value.items {
        items.push(EvidenceItem {
            resolved: resolve(&ctx, it).await?,
            item: it.clone(),
        });
    }
    let now = ctx.now();
    let by = ctx.principal().id.clone();
    let export_id = EvidenceExportId::generate(ctx.env());
    let reason = body.reason.trim().to_owned();
    let key = id.to_string();
    let packager = ctx.port::<dyn EvidencePackager>()?;
    ctx.audit(
        AuditEvent::object("case", &key)
            .action("cases.evidence.export")
            .detail(json!({
                "export_id": export_id,
                "reason": reason,
                "redact_internals": body.redact_internals,
                "case_revision": cur.revision,
                "items": items.len(),
            })),
    )
    .await?;
    let job = packager
        .enqueue(EvidenceRequest {
            export_id,
            case: cur.value.clone(),
            items,
            requested_by: by.clone(),
            requested_at: now,
            reason: reason.clone(),
            redact,
        })
        .await
        .map_err(port_down)?;
    let export = EvidenceExport {
        id: export_id,
        case_id: id,
        reason,
        redact_internals: body.redact_internals,
        case_revision: cur.revision,
        job,
        requested_by: by.clone(),
        requested_at: now,
    };
    exports(&ctx)?
        .insert(&export_id.to_string(), export.clone())
        .await?;
    // The timeline entry is informational (the audit record is authoritative): a concurrent
    // change of the case is retried a few times, then given up.
    let r = repo(&ctx)?;
    for _ in 0..3 {
        let Some(c) = r.get(&key).await? else { break };
        let mut next = c.value;
        next.record(now, &by, "evidence_exported", Some(export_id.to_string()));
        match r.update(&key, c.revision, next).await {
            Ok(_) => break,
            Err(StoreError::Conflict { .. }) => continue,
            Err(e) => {
                tracing::warn!(error = %e, case = %key, "timeline entry for an export lost");
                break;
            }
        }
    }
    let status = packager.status(&export.job).await.map_err(port_down)?;
    let view = EvidenceExportView { export, status };
    Ok((StatusCode::ACCEPTED, axum::Json(view)).into_response())
}

/// Most exports scanned to list a case's.
const MAX_EXPORT_SCAN: usize = 100_000;

async fn list_exports(
    ctx: Ctx,
    ApiPath(id): ApiPath<CaseId>,
    ListReq(req): ListReq,
) -> Result<Response, ApiError> {
    load(&ctx, id).await?;
    let repo = exports(&ctx)?;
    let source: Arc<dyn crate::list::export::ListSource<EvidenceExport>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<EvidenceExport>, ApiError>> {
            let repo = repo.clone();
            Box::pin(async move {
                let mut rows: Vec<(String, Value, EvidenceExport)> = Vec::new();
                for (key, v) in repo.scan(MAX_EXPORT_SCAN).await? {
                    if v.value.case_id != id {
                        continue;
                    }
                    let j = serde_json::to_value(&v.value).map_err(|_| ApiError::internal())?;
                    rows.push((key, j, v.value));
                }
                let sel = select(rows.iter().map(|(k, j, _)| (k.as_str(), j)), &q);
                let index: std::collections::HashMap<&str, &EvidenceExport> =
                    rows.iter().map(|(k, _, e)| (k.as_str(), e)).collect();
                Ok(PageOut {
                    items: sel
                        .ids
                        .iter()
                        .filter_map(|k| index.get(k.as_str()).map(|e| (*e).clone()))
                        .collect(),
                    next: sel.next,
                    total: Some(sel.total),
                })
            })
        },
    );
    ctx.list(req, source).await
}

async fn get_export(
    ctx: Ctx,
    ApiPath((id, export_id)): ApiPath<(CaseId, EvidenceExportId)>,
) -> Result<Response, ApiError> {
    let export = exports(&ctx)?
        .get(&export_id.to_string())
        .await?
        .map(|v| v.value)
        .filter(|e| e.case_id == id)
        .ok_or_else(|| ApiError::not_found("evidence export"))?;
    let status = ctx
        .port::<dyn EvidencePackager>()?
        .status(&export.job)
        .await
        .map_err(port_down)?;
    ctx.audit(
        AuditEvent::object("evidence_export", export_id)
            .action("cases.evidence.read")
            .detail(json!({
                "case_id": id,
                "manifest_sha256": status
                    .as_ref()
                    .and_then(|s| s.manifest.as_ref())
                    .map(|m| m.manifest_sha256.clone()),
            })),
    )
    .await?;
    let view = EvidenceExportView { export, status };
    Ok((StatusCode::OK, axum::Json(view)).into_response())
}

async fn sync_case(ctx: Ctx, ApiPath(id): ApiPath<CaseId>) -> Result<Response, ApiError> {
    // A person asked: push even when neither side moved.
    let Some(done) = sync::synchronise(&ctx, id, false).await? else {
        return Err(ApiError::internal());
    };
    let case = CaseView::of(done.version);
    let tag = case.etag.clone();
    let out = SyncResult {
        case,
        remote: done.remote,
        applied: done.applied,
    };
    Ok(tagged(StatusCode::ACCEPTED, &tag, &out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> Case {
        let t = Timestamp::from_unix_seconds(1_767_225_600).unwrap();
        Case {
            id: CaseId::generate(&rsh_base::TestEnv::new(1_767_225_600, 7)),
            title: "t".into(),
            description: None,
            status: CaseStatus::Open,
            severity: None,
            assignee: None,
            tags: BTreeSet::new(),
            items: Vec::new(),
            timeline: Vec::new(),
            timeline_truncated: false,
            external: None,
            resolution: None,
            closed_at: None,
            retain_until: None,
            legal_hold: None,
            created_by: "user:a".into(),
            created_at: t,
            updated_by: "user:a".into(),
            updated_at: t,
        }
    }

    #[test]
    fn closing_needs_a_resolution_and_reopening_clears_it() {
        let mut c = case();
        let now = c.created_at;
        let close = UpdateCase {
            status: Some(CaseStatus::Closed),
            ..UpdateCase::default()
        };
        assert!(apply_update(&mut c, close, now, "user:b", 395).is_err());
        let close = UpdateCase {
            status: Some(CaseStatus::Closed),
            resolution: Some("done".into()),
            ..UpdateCase::default()
        };
        assert_eq!(
            apply_update(&mut c, close, now, "user:b", 395).ok(),
            Some(true)
        );
        assert_eq!(c.status, CaseStatus::Closed);
        assert_eq!(c.closed_at, Some(now));
        assert_eq!(c.retain_until, kept_until(now, 395));
        assert!(c.retain_until > c.closed_at);
        let reopen = UpdateCase {
            status: Some(CaseStatus::Investigating),
            ..UpdateCase::default()
        };
        assert_eq!(
            apply_update(&mut c, reopen, now, "user:b", 395).ok(),
            Some(true)
        );
        assert_eq!(c.resolution, None);
        assert_eq!(c.closed_at, None);
        assert_eq!(c.retain_until, None);
        assert_eq!(
            c.timeline
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            ["status", "status"]
        );
        let same = UpdateCase {
            status: Some(CaseStatus::Investigating),
            ..UpdateCase::default()
        };
        assert_eq!(
            apply_update(&mut c, same, now, "user:b", 395).ok(),
            Some(false)
        );
        let stray = UpdateCase {
            resolution: Some("x".into()),
            ..UpdateCase::default()
        };
        assert!(apply_update(&mut c, stray, now, "user:b", 395).is_err());
    }

    #[test]
    fn assignees_and_tags() {
        assert!(check_assignee("user:ann").is_ok());
        assert!(check_assignee("team:soc-l2").is_ok());
        assert!(check_assignee("ann").is_err());
        assert!(check_assignee("user:").is_err());
        assert!(check_assignee("user:a b").is_err());
        let ok: BTreeSet<String> = ["vpn", "cve:2026-1"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(check_tags(&ok).is_ok());
        let bad: BTreeSet<String> = ["a b".to_owned()].into_iter().collect();
        assert!(check_tags(&bad).is_err());
        let many: BTreeSet<String> = (0..33).map(|n| n.to_string()).collect();
        assert!(check_tags(&many).is_err());
    }

    #[test]
    fn timeline_is_bounded() {
        let mut c = case();
        let now = c.created_at;
        for _ in 0..MAX_TIMELINE + 3 {
            c.record(now, "user:a", "x", None);
        }
        assert_eq!(c.timeline.len(), MAX_TIMELINE);
        assert!(c.timeline_truncated);
    }
}
