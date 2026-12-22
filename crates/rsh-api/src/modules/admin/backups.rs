//! Backups (docs/06 §8) and the licence register of product images (docs/05 §2.16).
//!
//! * A backup is started on demand, one at a time; the [`BackupRunner`] port does the work
//!   (production: the operations worker, which snapshots the state store, the configuration
//!   and the audit log to the object store) and reports progress.
//! * The licence register records which product images the lab and the twins may run, under
//!   which entitlement and until when. It never holds licence keys: `entitlement_ref` points to
//!   the contract in the organisation's own register.

use std::sync::{Arc, LazyLock};

use axum::response::Response;
use http::StatusCode;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, tagged};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::etag::etag;
use crate::ids::{BackupId, LicenceId};
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::macros::api_enum;
use crate::modules::shared::Resource;
use crate::store::{Repository, Versioned};

/// Kind name of a backup.
pub const BACKUP_KIND: &str = "backup";
/// Most backups examined to find one in progress.
const MAX_SCAN: usize = 10_000;

api_enum! {
    /// What a backup covers.
    pub enum BackupScope {
        /// Everything below.
        Full => "full",
        /// The state store (decoys, profiles, cases, rules…).
        StateStore => "state_store",
        /// Deployment configuration.
        Configuration => "configuration",
        /// The audit log.
        AuditLog => "audit_log",
    }
}

api_enum! {
    /// Where a backup stands.
    pub enum BackupState {
        /// Waiting for the runner.
        Queued => "queued",
        /// Running.
        Running => "running",
        /// Done.
        Succeeded => "succeeded",
        /// Failed.
        Failed => "failed",
    }
}

impl BackupState {
    /// Whether the backup is finished.
    pub fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

/// A backup request.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewBackup {
    /// Scope (default `full`).
    #[serde(default)]
    pub scope: Option<BackupScope>,
    /// Note (at most 500 characters).
    #[serde(default)]
    pub note: Option<String>,
}

/// Progress as the runner reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupProgress {
    /// State.
    pub state: BackupState,
    /// Size of the archive, bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// SHA-256 of the archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    /// Where it is (object-store reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// A backup job for the runner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupJob {
    /// Identifier.
    pub id: BackupId,
    /// Scope.
    pub scope: BackupScope,
    /// Who asked.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
}

/// Runs backups (production: the operations worker).
pub trait BackupRunner: Send + Sync + 'static {
    /// Starts `job`; returns its first progress.
    fn start(&self, job: BackupJob) -> BoxFuture<'_, Result<BackupProgress, String>>;
    /// Progress of backup `id` (`None`: unknown to the runner).
    fn progress(&self, id: BackupId) -> BoxFuture<'_, Result<Option<BackupProgress>, String>>;
}

/// In-memory [`BackupRunner`]: every job succeeds at once with an empty archive reference.
#[derive(Default)]
pub struct MemoryBackupRunner {
    /// Jobs, in order (bounded).
    pub jobs: Mutex<Vec<(BackupJob, BackupProgress)>>,
}

impl BackupRunner for MemoryBackupRunner {
    fn start(&self, job: BackupJob) -> BoxFuture<'_, Result<BackupProgress, String>> {
        Box::pin(async move {
            let mut jobs = self.jobs.lock();
            if jobs.len() >= 10_000 {
                return Err("runner queue full".into());
            }
            let p = BackupProgress {
                state: BackupState::Succeeded,
                size_bytes: Some(0),
                sha256: Some(Sha256Digest::of(b"")),
                location: Some(format!("memory://backups/{}", job.id)),
                failure: None,
            };
            jobs.push((job, p.clone()));
            Ok(p)
        })
    }
    fn progress(&self, id: BackupId) -> BoxFuture<'_, Result<Option<BackupProgress>, String>> {
        Box::pin(async move {
            Ok(self
                .jobs
                .lock()
                .iter()
                .find(|(j, _)| j.id == id)
                .map(|(_, p)| p.clone()))
        })
    }
}

/// A backup as stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BackupRecord {
    /// Identifier.
    pub id: BackupId,
    /// Scope.
    pub scope: BackupScope,
    /// Note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who asked.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
    /// Progress.
    pub progress: BackupProgress,
    /// Last progress update.
    pub updated_at: Timestamp,
}

/// A backup as served.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BackupView {
    /// Identifier.
    pub id: BackupId,
    /// Scope.
    pub scope: BackupScope,
    /// Note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who asked.
    pub requested_by: String,
    /// When.
    pub requested_at: Timestamp,
    /// Progress.
    pub progress: BackupProgress,
    /// Last progress update.
    pub updated_at: Timestamp,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl BackupView {
    fn of(v: &Versioned<BackupRecord>) -> Self {
        let r = v.value.clone();
        Self {
            etag: etag(BACKUP_KIND, &r.id.to_string(), v.revision),
            revision: v.revision,
            id: r.id,
            scope: r.scope,
            note: r.note,
            requested_by: r.requested_by,
            requested_at: r.requested_at,
            progress: r.progress,
            updated_at: r.updated_at,
        }
    }
}

/// Filterable fields of backups.
pub fn backup_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .enumeration(
                "scope",
                "/scope",
                "Scope.",
                crate::enum_values!(BackupScope),
            )
            .enumeration(
                "state",
                "/progress/state",
                "State.",
                crate::enum_values!(BackupState),
            )
            .keyword("requested_by", "/requested_by", "Who asked.")
            .date("requested_at", "/requested_at", "Request time.")
            .sortable()
            .time()
            .build()
    });
    &SET
}

fn backups(ctx: &Ctx) -> Result<Arc<dyn Repository<BackupRecord>>, ApiError> {
    ctx.port::<dyn Repository<BackupRecord>>()
}

fn runner_down(e: String) -> ApiError {
    tracing::warn!(error = %e, "backup runner failed");
    ApiError::unavailable()
}

pub(super) async fn list(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let repo = backups(&ctx)?;
    let source: Arc<dyn ListSource<BackupView>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<BackupView>, ApiError>> {
            let repo = repo.clone();
            Box::pin(async move {
                let page = repo.list(&q).await?;
                Ok(page.map(|(_, v)| BackupView::of(&v)))
            })
        },
    );
    ctx.list(req, source).await
}

pub(super) async fn start(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewBackup>,
) -> Result<Response, ApiError> {
    if body
        .note
        .as_ref()
        .is_some_and(|n| n.chars().count() > 500 || n.chars().any(char::is_control))
    {
        return Err(ApiError::invalid_field(
            "note",
            "at most 500 characters, no control characters",
        ));
    }
    let repo = backups(&ctx)?;
    let running = repo
        .scan(MAX_SCAN)
        .await?
        .into_iter()
        .any(|(_, v)| !v.value.progress.state.terminal());
    if running {
        return Err(ApiError::new(ErrorCode::Conflict).detail("a backup is already in progress"));
    }
    let job = BackupJob {
        id: BackupId::generate(ctx.env()),
        scope: body.scope.unwrap_or(BackupScope::Full),
        requested_by: ctx.principal().id.clone(),
        requested_at: ctx.now(),
    };
    let runner = ctx.port::<dyn BackupRunner>()?;
    ctx.audit(
        AuditEvent::object(BACKUP_KIND, job.id).detail(json!({ "scope": job.scope.as_str() })),
    )
    .await?;
    let progress = runner
        .start(job.clone())
        .await
        .map_err(runner_down)?;
    let rec = BackupRecord {
        id: job.id,
        scope: job.scope,
        note: body.note,
        requested_by: job.requested_by,
        requested_at: job.requested_at,
        progress,
        updated_at: ctx.now(),
    };
    let v = repo.insert(&job.id.to_string(), rec).await?;
    let out = BackupView::of(&v);
    Ok(tagged(StatusCode::ACCEPTED, &out.etag.clone(), &out))
}

pub(super) async fn get(ctx: Ctx, ApiPath(id): ApiPath<BackupId>) -> Result<Response, ApiError> {
    let repo = backups(&ctx)?;
    let key = id.to_string();
    let mut v = repo
        .get(&key)
        .await?
        .ok_or_else(|| ApiError::not_found(BACKUP_KIND))?;
    // A record without a runner to ask is served as stored.
    if !v.value.progress.state.terminal()
        && let Some(runner) = ctx.state.port::<dyn BackupRunner>()
        && let Some(p) = runner
            .progress(id)
            .await
            .map_err(runner_down)?
        && p != v.value.progress
    {
        let mut next = v.value.clone();
        next.progress = p;
        next.updated_at = ctx.now();
        // A concurrent refresh wins; serve what is stored then.
        v = match repo.update(&key, v.revision, next).await {
            Ok(n) => n,
            Err(_) => repo
                .get(&key)
                .await?
                .ok_or_else(|| ApiError::not_found(BACKUP_KIND))?,
        };
    }
    let out = BackupView::of(&v);
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

// ---------------------------------------------------------------------------------------------
// Licence register

/// A licence of a product image.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Licence {
    /// Identifier (assigned when absent).
    #[serde(default)]
    pub id: Option<LicenceId>,
    /// Vendor (1–100 characters).
    pub vendor: String,
    /// Product (1–100 characters).
    pub product: String,
    /// Versions covered (`7.2.x`, `>=10.1`; at most 100 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<String>,
    /// Images covered, by SHA-256 (at most 100).
    #[serde(default)]
    pub images: Vec<Sha256Digest>,
    /// Reference of the entitlement in the organisation's contract register (never a key;
    /// 1–200 characters).
    pub entitlement_ref: String,
    /// Instances allowed at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_instances: Option<u32>,
    /// Lab only (no twin may run it facing attackers).
    #[serde(default)]
    pub lab_only: bool,
    /// End of the entitlement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Note (at most 1000 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn plain(field: &str, s: &str, min: usize, max: usize) -> Result<(), ApiError> {
    let n = s.chars().count();
    if n < min || n > max || s.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            field,
            format!("{min} to {max} characters, no control characters"),
        ));
    }
    Ok(())
}

impl Resource for Licence {
    const KIND: &'static str = "licence";
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            FieldSet::builder("/spec/id")
                .keyword("id", "/spec/id", "Identifier.")
                .keyword("vendor", "/spec/vendor", "Vendor.")
                .sortable()
                .keyword("product", "/spec/product", "Product.")
                .sortable()
                .keyword("image", "/spec/images", "Image SHA-256.")
                .boolean("lab_only", "/spec/lab_only", "Lab only.")
                .date("expires_at", "/spec/expires_at", "End of the entitlement.")
                .sortable()
                .date("updated_at", "/meta/updated_at", "Last change.")
                .sortable()
                .time()
                .free_text("/spec/product")
                .free_text("/spec/vendor")
                .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(LicenceId::generate(ctx.env()));
        }
    }
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        plain("vendor", &self.vendor, 1, 100)?;
        plain("product", &self.product, 1, 100)?;
        if let Some(v) = &self.versions {
            plain("versions", v, 1, 100)?;
        }
        if self.images.len() > 100 {
            return Err(ApiError::invalid_field("images", "at most 100"));
        }
        plain("entitlement_ref", &self.entitlement_ref, 1, 200)?;
        if let Some(n) = &self.note {
            plain("note", n, 0, 1000)?;
        }
        if self.max_instances == Some(0) {
            return Err(ApiError::invalid_field(
                "max_instances",
                "at least 1, or absent",
            ));
        }
        Ok(())
    }
}
