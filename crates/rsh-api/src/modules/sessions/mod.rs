//! Sessions (docs/05 §2.3): search with the filter grammar over every field of the event
//! schema, saved searches, export, session detail with transactions, capture and body download
//! by hash through the object store.

pub mod model;

use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use rsh_core::ports::ObjectStore;
use rsh_core::ports::memory::{MemoryObjectStore, ObjectStoreLimits};
use rsh_core::{SessionId, Sha256Digest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiPath, Ctx, ListReq, Registrar};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::ApiError;
use crate::ids::SavedSearchId;
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::shared::{Resource, crud, memory_repo};
use model::{MemorySessionStore, SessionRecord, SessionStore, SessionSummary, TransactionRecord, session_fields};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "sessions",
    title: "Sessions",
    description: "Search sessions over every field of the event schema, saved searches, export, \
                  session detail with transactions, and evidence download by hash.",
    status: ModuleStatus::Partial,
};

const READ: Access = Access::Permission(Permission::Read);

/// Most transactions returned by the detail view.
pub const MAX_DETAIL_TRANSACTIONS: usize = 1000;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.port(|| Arc::new(MemorySessionStore::default()) as Arc<dyn SessionStore>);
    r.port(|| Arc::new(MemoryObjectStore::new(ObjectStoreLimits::default())) as Arc<dyn ObjectStore>);
    r.port(|| memory_repo::<SavedSearch>(10_000));
    r.add(
        Op::get("/api/v1/sessions", "searchSessions", READ)
            .summary("Search sessions")
            .describe(
                "Filter with `q` over the session summary and every event column (`event.*` \
                 fields match when any transaction of the session matches). Exports (`format=csv` \
                 or `jsonl`) stream every matching session and are audited.",
            )
            .list::<SessionSummary, NoParams>(ListSpec {
                fields: session_fields,
                default_sort: "-started_at",
            }),
        search,
    );
    r.add(
        Op::get("/api/v1/sessions/{id}", "getSession", READ)
            .summary("Session detail with its transactions")
            .describe(
                "At most 1000 transactions (`transactions_truncated` tells when more exist). \
                 Clear secrets are never returned here; see the credentials module.",
            )
            .path_param::<SessionId>("id", "Session identifier.")
            .ok::<SessionDetail>(200, "The session."),
        detail,
    );
    r.add(
        Op::get("/api/v1/objects/{sha256}", "downloadObject", Access::Permission(Permission::Download))
            .summary("Download a capture or a raw body by SHA-256")
            .describe("Every download is audited. The bytes are checked against the digest before they are sent.")
            .path_param::<Sha256Digest>("sha256", "SHA-256 of the object.")
            .ok_media(200, "application/octet-stream", None, "The bytes.")
            .response_header("Digest", "`sha-256=` and the base64 digest of the body.")
            .audit_read(),
        download,
    );
    r.stub(
        Op::post("/api/v1/sessions/{id}/actions/{action}", "runSessionAction", Access::Permission(Permission::CasesWrite))
            .summary("Act on a session: replay in the lab, draft a detection rule, open a case, block the source, watch")
            .path_param::<SessionId>("id", "Session identifier.")
            .path_param::<SessionAction>("action", "Action.")
            .ok::<serde_json::Value>(202, "Accepted."),
    );
    r.stub(
        Op::get("/api/v1/sessions/{id}/replay", "getSessionReplay", READ)
            .summary("Replay data: HTTP exchanges or the terminal stream")
            .path_param::<SessionId>("id", "Session identifier.")
            .ok::<serde_json::Value>(200, "Replay frames."),
    );
    crud::<SavedSearch, SavedSearch>(
        r,
        "/api/v1/saved-searches",
        "/api/v1/saved-searches/{id}",
        ["listSavedSearches", "createSavedSearch", "getSavedSearch", "replaceSavedSearch", "deleteSavedSearch"],
        ["List saved searches", "Save a search", "Get a saved search", "Replace a saved search", "Delete a saved search"],
        Permission::Read,
        Permission::Read,
        "name",
    );
}

/// Session actions.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionAction {
    /// Replay in the lab against the reference system.
    ReplayInLab,
    /// Draft a detection rule.
    DraftRule,
    /// Open a case.
    OpenCase,
    /// Block the source through the blocking feed.
    BlockSource,
    /// Add to a watchlist.
    Watch,
}

/// A session with its transactions.
#[derive(Serialize, JsonSchema)]
pub struct SessionDetail {
    /// Summary.
    #[serde(flatten)]
    pub summary: SessionSummary,
    /// Transactions (events with secrets redacted).
    pub transactions: Vec<TransactionRecord>,
    /// More transactions exist than returned.
    pub transactions_truncated: bool,
    /// Evidence links.
    pub links: Vec<EvidenceLink>,
}

/// A link to evidence in the object store.
#[derive(Serialize, JsonSchema)]
pub struct EvidenceLink {
    /// `capture`, `request` or `response`.
    pub kind: String,
    /// Transaction, for bodies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<rsh_core::TransactionId>,
    /// Digest.
    pub sha256: Sha256Digest,
    /// Download path.
    pub href: String,
}

fn store(ctx: &Ctx) -> Result<Arc<dyn SessionStore>, ApiError> {
    ctx.port::<dyn SessionStore>()
}

/// A list source over the session store.
pub fn session_source(store: Arc<dyn SessionStore>) -> Arc<dyn ListSource<SessionSummary>> {
    Arc::new(
        move |q: ListQuery| -> rsh_base::BoxFuture<'static, Result<PageOut<SessionSummary>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search(&q).await?) })
        },
    )
}

async fn search(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = session_source(store(&ctx)?);
    ctx.list(req, source).await
}

fn link(kind: &str, transaction: Option<rsh_core::TransactionId>, sha: Sha256Digest) -> EvidenceLink {
    EvidenceLink {
        kind: kind.into(),
        transaction,
        href: format!("/api/v1/objects/{}", sha.to_hex()),
        sha256: sha,
    }
}

async fn detail(ctx: Ctx, ApiPath(id): ApiPath<SessionId>) -> Result<Json<SessionDetail>, ApiError> {
    let (record, truncated): (SessionRecord, bool) = store(&ctx)?
        .get(id, MAX_DETAIL_TRANSACTIONS)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let mut links = Vec::new();
    if let Some(c) = record.summary.capture_sha256 {
        links.push(link("capture", None, c));
    }
    let transactions = record
        .transactions
        .into_iter()
        .map(|mut t| {
            t.event = t.event.redacted();
            if let Some(h) = t.request_sha256 {
                links.push(link("request", Some(t.id), h));
            }
            if let Some(h) = t.response_sha256 {
                links.push(link("response", Some(t.id), h));
            }
            t
        })
        .collect();
    Ok(Json(SessionDetail {
        summary: record.summary,
        transactions,
        transactions_truncated: truncated,
        links,
    }))
}

async fn download(ctx: Ctx, ApiPath(sha): ApiPath<Sha256Digest>) -> Result<Response, ApiError> {
    let objects = ctx.port::<dyn ObjectStore>()?;
    if !objects.exists(&sha).await.map_err(|_| ApiError::unavailable())? {
        return Err(ApiError::not_found("object"));
    }
    ctx.audit(AuditEvent::object("object", sha.to_hex()).detail(json!({"sha256": sha.to_hex()})))
        .await?;
    let bytes = objects
        .get(&sha)
        .await
        .map_err(|_| ApiError::unavailable())?
        .ok_or_else(|| ApiError::not_found("object"))?;
    if Sha256Digest::of(&bytes) != sha {
        tracing::error!(sha256 = %sha, "object store returned bytes that do not match the digest");
        return Err(ApiError::internal());
    }
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}.bin\"", sha.to_hex())) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(sha.0);
    if let Ok(v) = HeaderValue::from_str(&format!("sha-256={b64}")) {
        h.insert("digest", v);
    }
    Ok((StatusCode::OK, resp).into_response())
}

/// A saved search (owned by its creator; visible to its owner, or to everyone when shared).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SavedSearch {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<SavedSearchId>,
    /// Name.
    pub name: String,
    /// List operation the query applies to (`searchSessions`, `listAlerts`…).
    pub operation_id: String,
    /// Filter expression.
    pub q: String,
    /// Sort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
    /// Visible to everyone with read access.
    #[serde(default)]
    pub shared: bool,
}

impl Resource for SavedSearch {
    const KIND: &'static str = "saved_search";
    const OWNER_SCOPED: bool = true;
    fn visible_to(stored: &crate::modules::shared::Stored<Self>, principal: &str) -> bool {
        stored.spec.shared || stored.meta.created_by == principal
    }
    fn writable_by(stored: &crate::modules::shared::Stored<Self>, principal: &str) -> bool {
        stored.meta.created_by == principal
    }
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            FieldSet::builder("/spec/id")
                .keyword("id", "/spec/id", "Identifier.")
                .text("name", "/spec/name", "Name.")
                .sortable()
                .keyword("operation_id", "/spec/operation_id", "List operation.")
                .boolean("shared", "/spec/shared", "Shared.")
                .keyword("owner", "/meta/created_by", "Owner.")
                .date("updated_at", "/meta/updated_at", "Last change.")
                .sortable()
                .time()
                .free_text("/spec/name")
                .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(SavedSearchId::generate(ctx.env()));
        }
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        if self.name.trim().is_empty() || self.name.chars().count() > 200 {
            return Err(ApiError::invalid_field("name", "1 to 200 characters"));
        }
        let op = ctx
            .state
            .operations()
            .iter()
            .find(|o| o.id == self.operation_id && o.list.is_some())
            .cloned()
            .ok_or_else(|| ApiError::invalid_field("operation_id", "not a list operation"))?;
        let spec = op.list.ok_or_else(ApiError::internal)?;
        crate::list::filter::parse(&self.q, (spec.fields)(), ctx.config().list.filter)
            .map_err(|p| crate::list::filter::body_problems_to_error("q", p))?;
        if let Some(s) = &self.sort {
            crate::list::SortSpec::parse(s, (spec.fields)())
                .map_err(|_| ApiError::invalid_field("sort", "unknown or unsortable field"))?;
        }
        Ok(())
    }
    fn check_change(&self, _old: &Self, _ctx: &Ctx) -> Result<(), ApiError> {
        Ok(())
    }
    fn before_delete<'a>(_ctx: &'a Ctx, _key: &'a str) -> rsh_base::BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
}
