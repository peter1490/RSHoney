//! Sessions (docs/05 §2.3): search with the filter grammar over every field of the event
//! schema, saved searches, export, session detail with transactions, capture and body download
//! by hash through the object store, session actions ([`actions`]) and replay ([`replay`]).

pub mod actions;
pub mod evidence;
pub mod hunt;
pub mod marks;
pub mod model;
pub mod objects;
pub mod replay;

use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::response::Response;
use rsh_core::ports::ObjectStore;
use rsh_core::ports::memory::{MemoryObjectStore, ObjectStoreLimits};
use rsh_core::{SessionId, Sha256Digest, TransactionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::{ApiPath, Ctx, ListReq, Registrar};
use crate::authz::{Access, Permission};
use crate::backend::objects::{BUILT_OBJECTS, BuiltObject, MAX_BUILT_OBJECTS};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::ids::SavedSearchId;
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::shared::{Resource, crud};
use model::{
    MemorySessionStore, SessionRecord, SessionStore, SessionSummary, TransactionRecord,
    session_fields,
};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "sessions",
    title: "Sessions",
    description: "Search sessions over every field of the event schema, saved searches, export, \
                  session detail with transactions, evidence download by hash, the custody \
                  record and the lab's reference responses and replay results.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);

/// Most transactions returned by the detail view.
pub const MAX_DETAIL_TRANSACTIONS: usize = 1000;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let sessions = r.port(|| Arc::new(MemorySessionStore::default()) as Arc<dyn SessionStore>);
    r.port(|| {
        Arc::new(MemoryObjectStore::new(ObjectStoreLimits::default())) as Arc<dyn ObjectStore>
    });
    // On the store backend, the `objects` table and the buckets answer first.
    let index = r.existing::<crate::backend::objects::ObjectIndex>();
    r.port(move || {
        let base: Arc<dyn objects::ObjectCatalog> =
            Arc::new(objects::SessionObjectCatalog::new(sessions));
        match index {
            Some(ix) => Arc::new(crate::backend::objects::StoreObjectCatalog::new(ix, base))
                as Arc<dyn objects::ObjectCatalog>,
            None => base,
        }
    });
    r.resource_repository::<SavedSearch>(10_000);
    r.repository::<marks::RecordingObject>(marks::RECORDING_OBJECTS, 1_000_000);
    r.repository::<BuiltObject>(BUILT_OBJECTS, MAX_BUILT_OBJECTS);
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
        Op::get(
            "/api/v1/objects/{sha256}",
            "downloadObject",
            Access::Permission(Permission::Download),
        )
        .summary("Download a recording or a package by SHA-256")
        .describe(
            "Every download is audited and checked against the digest; it is served as \
                 `application/octet-stream`, as an attachment named `<sha256>.bin`, with \
                 `nosniff`, a Content-Security-Policy under which nothing loads or runs, and \
                 `no-store`. Captured content (bodies and files an attacker sent, samples the \
                 artifacts module catalogues) is never served raw (`policy_violation`): read it \
                 as data in the session replay, or request an encrypted archive from the \
                 artifacts module. Objects of unknown origin that look runnable or renderable \
                 (executables, scripts, HTML, SVG, XML, PDF, WebAssembly) are refused the same \
                 way. An object that holds, or may hold, a credential (marked by the farm, a \
                 capture of a session with a credential, or a recording whose manifest cannot \
                 be read) is served only to who holds `credentials.cleartext` \
                 (`forbidden`, `grant_required` otherwise) and audited as a reveal.",
        )
        .path_param::<Sha256Digest>("sha256", "SHA-256 of the object.")
        .ok_media(200, "application/octet-stream", None, "The bytes.")
        .response_header("Digest", "`sha-256=` and the base64 digest of the body.")
        .response_header(
            "Content-Disposition",
            "`attachment; filename=\"<sha256>.bin\"`.",
        )
        .response_header(
            "Content-Security-Policy",
            "Starts with `default-src 'none'`: nothing loads or runs.",
        )
        .error(ErrorCode::PolicyViolation)
        .error(ErrorCode::GrantRequired)
        .audit_read(),
        objects::download,
    );
    register_actions(r);
    evidence::register(r);
    hunt::register(r);
    crud::<SavedSearch, SavedSearch>(
        r,
        "/api/v1/saved-searches",
        "/api/v1/saved-searches/{id}",
        [
            "listSavedSearches",
            "createSavedSearch",
            "getSavedSearch",
            "replaceSavedSearch",
            "deleteSavedSearch",
        ],
        [
            "List saved searches",
            "Save a search",
            "Get a saved search",
            "Replace a saved search",
            "Delete a saved search",
        ],
        Permission::Read,
        Permission::Read,
        "name",
    );
}

crate::macros::api_enum! {
    /// Session actions.
    pub enum SessionAction {
        /// Replay in the lab against the reference system (`deception.manage` or `cases.write`).
        ReplayInLab => "replay_in_lab",
        /// Draft a detection rule from the session (`detection.write`).
        DraftRule => "draft_rule",
        /// Open a case with the session as evidence (`cases.write`).
        OpenCase => "open_case",
        /// Block the source through the blocking feed, within the guard rails (`feeds.publish`).
        BlockSource => "block_source",
        /// Be notified of further activity: a pin (`data.read`).
        Watch => "watch",
        /// End the running session (`killswitch.trigger`).
        EndSession => "end_session",
        /// Hand the session over to a high-interaction twin, as the decoy's twin policy allows
        /// (`deception.manage`).
        HandOverToTwin => "hand_over_to_twin",
    }
}

/// Permissions that open the action route; each action then checks its own.
const ACTION_ACCESS: Access = Access::AnyOf(&[
    Permission::CasesWrite,
    Permission::FeedsPublish,
    Permission::DetectionWrite,
    Permission::DeceptionManage,
    Permission::KillSwitch,
    Permission::Read,
]);

fn register_actions(r: &mut Registrar) {
    use crate::modules::detection::routing::KnownScanner;
    let scanners = r.resource_repository::<KnownScanner>(10_000);
    r.resource_repository::<rsh_core::fleet::Decoy>(100_000);
    r.resource_repository::<crate::modules::live::pins::Pin>(100_000);
    // The sharing module's allow-list (same collection, whichever module registers first).
    let shared_allow = r.repository::<crate::modules::sharing::model::AllowEntry>(
        "allow_entry",
        crate::modules::sharing::ports::MAX_ALLOW_ENTRIES,
    );
    r.port(move || {
        Arc::new(actions::MemoryAllowList::with_shared(
            scanners,
            shared_allow,
        )) as Arc<dyn actions::AllowList>
    });
    r.port(|| {
        Arc::new(actions::MemoryLabReplayQueue::default()) as Arc<dyn actions::LabReplayQueue>
    });
    // Cases opened from a session go to the cases module (same collection and directory,
    // whichever module registers first).
    let cases = r.repository::<crate::modules::cases::model::Case>("case", 100_000);
    let env = r.env();
    let directory = r.port(|| {
        Arc::new(crate::modules::cases::RepoCaseDirectory::new(cases, env))
            as Arc<dyn crate::modules::cases::CaseDirectory>
    });
    r.port(|| {
        Arc::new(actions::DirectoryCaseOpener::new(directory)) as Arc<dyn actions::CaseOpener>
    });
    // Blocking goes through the sharing module's publication engine.
    let (feeds, engine) = crate::modules::sharing::publication(r);
    let env = r.env();
    r.port(|| {
        Arc::new(actions::PublicationBlockingFeed::new(feeds, engine, env))
            as Arc<dyn actions::BlockingFeed>
    });
    r.port(|| {
        Arc::new(actions::MemorySessionControl::default()) as Arc<dyn actions::SessionControl>
    });
    let objects = r.port(|| {
        Arc::new(MemoryObjectStore::new(ObjectStoreLimits::default())) as Arc<dyn ObjectStore>
    });
    r.port(move || {
        Arc::new(replay::MemoryReplaySource::new(objects)) as Arc<dyn replay::ReplaySource>
    });
    r.add(
        Op::post(
            "/api/v1/sessions/{id}/actions/{action}",
            "runSessionAction",
            ACTION_ACCESS,
        )
        .summary(
            "Act on a session: lab replay, rule draft, case, block, watch, end, twin hand-over",
        )
        .describe(
            "Each action needs its own permission: `replay_in_lab` deception.manage or \
                 cases.write; `draft_rule` detection.write; `open_case` cases.write; \
                 `block_source` feeds.publish; `watch` data.read; `end_session` killswitch.trigger \
                 (it engages a session kill switch, whose id is the `command`); \
                 `hand_over_to_twin` deception.manage and an enabled twin policy on the decoy. \
                 `block_source` never blocks protected ranges, the platform's own addresses or \
                 allow-listed sources (`policy_violation`, the detail starts with the guard-rail \
                 code); entries are single addresses, need a reason and always expire. Each \
                 action accepts only its own options.",
        )
        .path_param::<SessionId>("id", "Session identifier.")
        .path_param::<SessionAction>("action", "Action.")
        .body::<actions::SessionActionBody>()
        .body_example(
            serde_json::json!({"reason": "exploit of a known flaw", "ttl_seconds": 604800}),
        )
        .ok::<actions::SessionActionResult>(202, "Accepted.")
        .errors(&[ErrorCode::PolicyViolation, ErrorCode::Conflict])
        .error(crate::error::ErrorCode::NotConfigured),
        actions::run,
    );
    r.add(
        Op::get("/api/v1/sessions/{id}/replay", "getSessionReplay", READ)
            .summary("Replay data: HTTP exchanges or the terminal stream")
            .describe(
                "Frames in order, paged with `from` and `limit`. Attacker bytes are only ever \
                 served base64-encoded (`data_b64`, media type `application/octet-stream`), cut \
                 at 64 KiB per frame and 4 MiB per page; the console must decode them as data and \
                 never render them as HTML. Every read is audited.",
            )
            .path_param::<SessionId>("id", "Session identifier.")
            .query::<replay::ReplayParams>()
            .ok::<replay::SessionReplay>(200, "Replay frames.")
            .response_header(
                "Content-Disposition",
                "`attachment`: never displayed inline.",
            )
            .response_header("Cache-Control", "`no-store`.")
            .audit_read(),
        replay::get,
    );
}

/// A transaction whose text is withheld.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WithheldTransaction {
    /// Transaction.
    pub transaction: TransactionId,
    /// Why.
    pub reason: marks::Withheld,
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
    /// Transactions whose text holds a password nothing cut: the statement and command text
    /// are removed for a caller without `credentials.cleartext`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld: Vec<WithheldTransaction>,
    /// Evidence links.
    pub links: Vec<EvidenceLink>,
    /// Protected credential records of the session (no clear secret), when the store keeps
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_records: Vec<model::CredentialRecordView>,
    /// Enrichment of the source that completed after the session's events were processed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enrichment_updates: Vec<model::EnrichmentUpdateView>,
}

/// Most credential records and enrichment updates shown on the detail view (each).
pub const MAX_DETAIL_INTAKE: usize = 200;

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
    /// Where to read it: the recording downloads through `downloadObject`; request and
    /// response bodies are captured content, read as data in the session replay.
    pub href: String,
}

fn store(ctx: &Ctx) -> Result<Arc<dyn SessionStore>, ApiError> {
    ctx.port::<dyn SessionStore>()
}

/// [`session_source`] for a caller who may read what is withheld.
fn cleartext_source(store: Arc<dyn SessionStore>) -> Arc<dyn ListSource<SessionSummary>> {
    Arc::new(
        move |q: ListQuery| -> rsh_base::BoxFuture<'static, Result<PageOut<SessionSummary>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search_cleartext(&q).await?) })
        },
    )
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
    let store = store(&ctx)?;
    // Whoever may read what is withheld searches it too.
    let source = if marks::cleartext(&ctx).await.is_some() {
        cleartext_source(store)
    } else {
        session_source(store)
    };
    ctx.list(req, source).await
}

fn link(
    kind: &str,
    transaction: Option<rsh_core::TransactionId>,
    sha: Sha256Digest,
    href: String,
) -> EvidenceLink {
    EvidenceLink {
        kind: kind.into(),
        transaction,
        href,
        sha256: sha,
    }
}

async fn detail(
    ctx: Ctx,
    ApiPath(id): ApiPath<SessionId>,
) -> Result<Json<SessionDetail>, ApiError> {
    let sessions = store(&ctx)?;
    let (record, truncated): (SessionRecord, bool) = sessions
        .get(id, MAX_DETAIL_TRANSACTIONS)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let intake = sessions.intake(id, MAX_DETAIL_INTAKE).await?;
    let mut links = Vec::new();
    if let Some(c) = record.summary.capture_sha256 {
        links.push(link(
            "capture",
            None,
            c,
            format!("/api/v1/objects/{}", c.to_hex()),
        ));
    }
    // Bodies are attacker bytes: never a raw download, only data in the replay.
    let replay = format!("/api/v1/sessions/{id}/replay?kind=http");
    // A statement can keep passwords the farm could not cut, and the secret headers of a
    // marked request are credentials by themselves: both are read by who may read passwords,
    // and recorded.
    let held: Vec<TransactionId> = {
        let marks = marks::event_marks(&record);
        record
            .transactions
            .iter()
            .filter(|t| marks.text(t.id))
            .map(|t| t.id)
            .collect()
    };
    let headers: Vec<TransactionId> = record
        .transactions
        .iter()
        .filter(|t| marks::blank_headers(&mut t.event.clone()))
        .map(|t| t.id)
        .collect();
    let mut withheld = Vec::new();
    let mut blank = false;
    if !(held.is_empty() && headers.is_empty()) {
        match marks::cleartext(&ctx).await {
            Some(decision) => {
                marks::reveal(
                    &ctx,
                    &decision,
                    "session",
                    id,
                    serde_json::json!({ "statements": held, "headers": headers }),
                )
                .await?;
            }
            None => {
                blank = true;
                withheld = held
                    .iter()
                    .map(|t| WithheldTransaction {
                        transaction: *t,
                        reason: marks::Withheld::Credential,
                    })
                    .collect();
            }
        }
    }
    let transactions = record
        .transactions
        .into_iter()
        .map(|mut t| {
            t.event = t.event.redacted();
            if withheld.iter().any(|w| w.transaction == t.id) {
                marks::scrub_event(&mut t.event);
            }
            // The text that stands for a header says itself that it is withheld.
            if blank {
                marks::blank_headers(&mut t.event);
            }
            if let Some(h) = t.request_sha256 {
                links.push(link("request", Some(t.id), h, replay.clone()));
            }
            if let Some(h) = t.response_sha256 {
                links.push(link("response", Some(t.id), h, replay.clone()));
            }
            t
        })
        .collect();
    Ok(Json(SessionDetail {
        summary: record.summary,
        transactions,
        transactions_truncated: truncated,
        withheld,
        links,
        credential_records: intake.credential_records,
        enrichment_updates: intake.enrichment_updates,
    }))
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
    fn before_delete<'a>(
        _ctx: &'a Ctx,
        _key: &'a str,
    ) -> rsh_base::BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
}
