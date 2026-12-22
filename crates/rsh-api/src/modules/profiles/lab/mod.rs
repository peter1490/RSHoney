//! The fidelity lab's side of the API (docs/02, docs/03 §9, §10): an outbound-only worker
//! (`rsh-lab serve`) asks for jobs, reads the bytes a job names, uploads the reference's
//! answers and reports a result. The control plane never connects to the lab.
//!
//! Safety rules:
//! - The worker routes take a lab worker key (`rshl_…`) and nothing else, and no other route
//!   takes it. A key holds no role.
//! - A worker holds one job at a time, under a lease it renews; a lapsed job is tried again, at
//!   most [`model::MAX_ATTEMPTS`] times.
//! - A worker reads only the objects its job names, and a result names only the answers that
//!   job uploaded.
//! - A route the lab proposes is never approved here.

mod apply;
pub mod model;
pub mod queue;

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::Bytes;
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, StatusCode};
use rsh_core::ports::ObjectStore;
use rsh_core::{ProfileRef, Sha256Digest, Timestamp};
use serde_json::json;

pub use apply::DRIFT_RULE;

use self::model::{
    ArtifactAnswer, ArtifactUpload, ClaimAnswer, ClaimRequest, CorporaPublished, CorpusPublication,
    CreatedLabWorker, DriftSummary, InputRequest, LabBytes, LabCorpus, LabJobKind, LabJobSpec,
    LabJobView, LabQueueJob, LabReport, LabSessionRecord, LabWorkerKey, LabWorkerView,
    LeaseAnswer, LeaseRequest, MAX_ARTIFACT_BYTES, MAX_INPUT_BYTES, MAX_RESPONSES, MeasureKind,
    MeasurementAccepted, NewLabWorker, NewMeasurement, ResultAnswer, ResultRequest, WaitingAnswer,
};
use self::queue::LabQueue;
use crate::app::{ApiJson, ApiPath, AppState, Ctx, ListReq, Registrar};
use crate::audit::AuditEvent;
use crate::auth::secret::{
    LAB_TOKEN_PREFIX, digest_eq, format_token, hash_secret, new_secret, split_token,
};
use crate::auth::{Principal, PrincipalKind};
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode};
use crate::ids::{LabReplayId, LabWorkerId};
use crate::inventory::FIDELITY_LAB;
use crate::list::{ListSpec, NoParams};
use crate::modules::fleet::model::ProfileVersion;
use crate::modules::profiles::model::{CorpusSet, DiffReport, Scorecard};
use crate::modules::profiles::ports::ProfileRegistry;
use crate::modules::shared::{Stored, repo_source};
use crate::store::{Repository, StoreError};

/// Most lab worker keys kept, revoked and expired ones included.
pub const MAX_WORKERS: usize = 100;
/// Lifetime of a worker key when none is asked for.
pub const DEFAULT_KEY_LIFETIME: Duration = Duration::from_secs(90 * 86_400);
/// How often the last use of a key is written.
const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// Longest `Authorization` value read.
const MAX_AUTHORIZATION: usize = 1024;
/// Most probe sets in one publication.
const MAX_CORPORA: usize = 200;
/// How often a write that lost a race is tried again.
const RETRIES: usize = 8;

const READ: Access = Access::Permission(Permission::Read);
const MANAGE: Access = Access::Permission(Permission::DeceptionManage);
const ADMIN: Access = Access::Permission(Permission::AdminManage);

/// The worker key a request was authenticated with (set by the middleware).
#[derive(Clone, Copy, Debug)]
pub struct LabScope(pub LabWorkerId);

fn challenge(code: ErrorCode, detail: &'static str) -> ApiError {
    ApiError::new(code).detail(detail).header(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"lab\""),
    )
}

/// Authenticates a lab worker key. The principal it gives holds no role.
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    now: Timestamp,
) -> Result<(Principal, LabScope), ApiError> {
    let unknown = || challenge(ErrorCode::InvalidToken, "unknown or revoked lab worker key");
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(challenge(
            ErrorCode::Unauthenticated,
            "send the lab worker key as a bearer token",
        ));
    };
    if values.next().is_some() || value.len() > MAX_AUTHORIZATION {
        return Err(unknown());
    }
    let token = value
        .to_str()
        .ok()
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim_matches(' '))
        .ok_or_else(unknown)?;
    let (suffix, secret) = split_token(LAB_TOKEN_PREFIX, token).ok_or_else(unknown)?;
    let id: LabWorkerId = format!("lbw_{suffix}").parse().map_err(|_| unknown())?;
    let repo = state
        .port::<dyn Repository<LabWorkerKey>>()
        .ok_or_else(ApiError::unavailable)?;
    let stored = repo.get(&id.to_string()).await?.ok_or_else(unknown)?;
    if !digest_eq(&stored.value.secret_sha256, &hash_secret(secret))
        || stored.value.revoked_at.is_some()
    {
        return Err(unknown());
    }
    if now >= stored.value.expires_at {
        return Err(challenge(
            ErrorCode::TokenExpired,
            "the lab worker key has expired",
        ));
    }
    let due = stored
        .value
        .last_used_at
        .and_then(|t| now.duration_since(t))
        .is_none_or(|d| d >= TOUCH_INTERVAL);
    if due {
        let mut next = stored.value.clone();
        next.last_used_at = Some(now);
        match repo.update(&id.to_string(), stored.revision, next).await {
            Ok(_) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
            Err(e) => tracing::warn!(error = %e, "lab worker last-use update failed"),
        }
    }
    let mut principal = Principal::anonymous();
    principal.id = format!("labworker:{id}");
    principal.kind = PrincipalKind::ApiKey;
    principal.display_name = Some(stored.value.name.clone());
    principal.expires_at = Some(stored.value.expires_at);
    Ok((principal, LabScope(id)))
}

/// Whether a lab worker could take a job: a key that is neither revoked nor expired exists.
/// Without one a queued job would wait for nobody.
pub async fn worker_registered(
    keys: &dyn Repository<LabWorkerKey>,
    now: Timestamp,
) -> Result<bool, StoreError> {
    Ok(keys
        .scan(MAX_WORKERS.saturating_mul(2))
        .await?
        .iter()
        .any(|(_, k)| k.value.usable(now)))
}

fn repo<V: Send + Sync + 'static>(ctx: &Ctx) -> Result<Arc<dyn Repository<V>>, ApiError> {
    ctx.port::<dyn Repository<V>>()
}

fn queue(ctx: &Ctx) -> Result<LabQueue, ApiError> {
    Ok(LabQueue::new(repo::<LabQueueJob>(ctx)?))
}

/// Registers the lab's routes and records.
pub(super) fn register(r: &mut Registrar) {
    r.repository::<LabWorkerKey>("lab_worker", MAX_WORKERS);
    r.repository::<LabQueueJob>("lab_job", 10_000);
    r.repository::<LabSessionRecord>("lab_session", 100_000);
    r.repository::<Scorecard>("lab_score", 10_000);
    r.repository::<DiffReport>("lab_diff", 10_000);
    r.repository::<DriftSummary>("lab_drift", 10_000);

    let wid = "Lab worker identifier.";
    r.add(
        Op::get("/api/v1/lab/workers", "listLabWorkers", ADMIN)
            .summary("List the lab workers' keys")
            .list::<LabWorkerView, NoParams>(ListSpec {
                fields: model::worker_fields,
                default_sort: "-created_at",
            }),
        list_workers,
    );
    r.add(
        Op::post("/api/v1/lab/workers", "createLabWorker", ADMIN)
            .summary("Create the key of a lab worker")
            .describe(
                "For `rsh-lab serve`. The key takes lab jobs, reads the bytes a job names and \
                 reports its result, and nothing else; the token is in this answer only. People \
                 only.",
            )
            .body::<NewLabWorker>()
            .body_example(json!({"name": "lab host 1"}))
            .ok::<CreatedLabWorker>(201, "The key and its token.")
            .errors(&[ErrorCode::HumanRequired, ErrorCode::Conflict]),
        create_worker,
    );
    r.add(
        Op::delete("/api/v1/lab/workers/{id}", "revokeLabWorker", ADMIN)
            .summary("Revoke a lab worker's key")
            .path_param::<LabWorkerId>("id", wid)
            .no_content("The key takes no more jobs; a job it holds lapses.")
            .error(ErrorCode::Conflict),
        revoke_worker,
    );
    r.add(
        Op::get("/api/v1/lab/jobs", "listLabJobs", READ)
            .summary("The lab's job queue")
            .list::<LabJobView, NoParams>(ListSpec {
                fields: model::job_fields,
                default_sort: "-queued_at",
            }),
        list_jobs,
    );
    r.add(
        Op::post(
            "/api/v1/profiles/{name}/lab-jobs",
            "createProfileLabJob",
            MANAGE,
        )
        .summary("Ask the lab to score a version or check it for drift")
        .describe(
            "`score` replays the lab's probe sets against the version's reference and decoy and \
             writes the scorecard and diff (bytes and fingerprints; timing is not measured). \
             `drift` compares the published bundle with a reference build and raises an alert \
             when they differ.",
        )
        .path_param::<String>("name", "Profile name.")
        .body::<NewMeasurement>()
        .body_example(json!({"version": "1.4.2", "kind": "score"}))
        .ok::<MeasurementAccepted>(202, "The queued job.")
        .errors(&[ErrorCode::Conflict, ErrorCode::NotConfigured]),
        create_measurement,
    );

    let jid = "Lab job identifier.";
    r.add(
        Op::get("/api/v1/lab/worker/waiting", "waitingLabJobs", Access::Lab)
            .summary("Kinds of job waiting")
            .describe(
                "What a claim would find work for. Reading it changes nothing: a worker asks \
                 this on each poll and claims only when one of its kinds is there, so that \
                 polling does not fill the audit log.",
            )
            .ok::<WaitingAnswer>(200, "The kinds; none: nothing to do."),
        waiting,
    );
    r.add(
        Op::post("/api/v1/lab/worker/claim", "claimLabJob", Access::Lab)
            .summary("Take the next job")
            .describe(
                "The oldest waiting job of a wanted kind, under a lease. `job` is absent when \
                 there is nothing to do. `conflict` while this worker already holds a job.",
            )
            .body::<ClaimRequest>()
            .body_example(json!({"kinds": ["miss_replay"], "lease_seconds": 600}))
            .ok::<ClaimAnswer>(200, "The job, or nothing.")
            .error(ErrorCode::Conflict),
        claim,
    );
    r.add(
        Op::post(
            "/api/v1/lab/worker/jobs/{id}/heartbeat",
            "renewLabJob",
            Access::Lab,
        )
        .summary("Renew the lease of a job")
        .path_param::<LabReplayId>("id", jid)
        .body::<LeaseRequest>()
        .body_example(json!({"lease": "…"}))
        .ok::<LeaseAnswer>(200, "The new expiry.")
        .error(ErrorCode::Conflict),
        heartbeat,
    );
    r.add(
        Op::post(
            "/api/v1/lab/worker/jobs/{id}/inputs",
            "readLabJobInput",
            Access::Lab,
        )
        .summary("Read the bytes a job names")
        .path_param::<LabReplayId>("id", jid)
        .body::<InputRequest>()
        .body_example(json!({"lease": "…", "sha256": "00".repeat(32)}))
        .ok::<LabBytes>(200, "The bytes, base64.")
        .errors(&[ErrorCode::Conflict, ErrorCode::PolicyViolation])
        .audit_read(),
        input,
    );
    r.add(
        Op::post(
            "/api/v1/lab/worker/jobs/{id}/artifacts",
            "uploadLabJobArtifact",
            Access::Lab,
        )
        .summary("Upload a reference's answer")
        .path_param::<LabReplayId>("id", jid)
        .body::<ArtifactUpload>()
        .body_example(json!({"lease": "…", "data_b64": "aGVsbG8="}))
        .ok::<ArtifactAnswer>(201, "Its digest.")
        .errors(&[ErrorCode::Conflict, ErrorCode::PolicyViolation]),
        upload,
    );
    r.add(
        Op::post(
            "/api/v1/lab/worker/jobs/{id}/result",
            "reportLabJob",
            Access::Lab,
        )
        .summary("Report the result of a job")
        .describe(
            "Checked against the job, then written where the console reads it: the miss, the \
             session's lab evidence, the scorecard and diff, or the drift check and its alert.",
        )
        .path_param::<LabReplayId>("id", jid)
        .body::<ResultRequest>()
        .body_example(json!({
            "lease": "…",
            "report": {"kind": "failed", "reason": "the reference did not start", "retryable": true}
        }))
        .ok::<ResultAnswer>(200, "The job's state.")
        .error(ErrorCode::Conflict),
        result,
    );
    r.add(
        Op::post(
            "/api/v1/lab/worker/corpora",
            "publishLabCorpora",
            Access::Lab,
        )
        .summary("Publish the lab's probe sets")
        .body::<CorpusPublication>()
        .body_example(json!({"sets": [{"set": "http-core", "version": 1, "probes": 40}]}))
        .ok::<CorporaPublished>(200, "How many were taken."),
        publish_corpora,
    );
}

// ---------------------------------------------------------------------------------------------
// Worker keys

async fn list_workers(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let keys = repo::<LabWorkerKey>(&ctx)?;
    ctx.list(req, repo_source(keys, |_, v| LabWorkerView::from(v.value)))
        .await
}

async fn create_worker(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewLabWorker>,
) -> Result<Response, ApiError> {
    if !ctx.principal().is_human() {
        return Err(ApiError::new(ErrorCode::HumanRequired)
            .detail("a lab worker key is created by a person"));
    }
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "name",
            "1 to 200 characters, no control characters",
        ));
    }
    let now = ctx.now();
    let longest = now
        .checked_add(ctx.config().api_key_max_lifetime)
        .ok_or_else(ApiError::internal)?;
    let expires_at = match body.expires_at {
        Some(t) if t > now && t <= longest => t,
        Some(_) => {
            return Err(ApiError::invalid_field(
                "expires_at",
                "in the future and no later than the longest key lifetime",
            ));
        }
        None => now
            .checked_add(DEFAULT_KEY_LIFETIME.min(ctx.config().api_key_max_lifetime))
            .ok_or_else(ApiError::internal)?,
    };
    let keys = repo::<LabWorkerKey>(&ctx)?;
    if keys.scan(MAX_WORKERS.saturating_mul(2)).await?.len() >= MAX_WORKERS {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail(format!("at most {MAX_WORKERS} lab worker keys are kept")));
    }
    let id = LabWorkerId::generate(ctx.env());
    let secret = new_secret(ctx.env());
    let key = LabWorkerKey {
        id,
        name: name.to_owned(),
        secret_sha256: hash_secret(&secret),
        created_by: ctx.principal().id.clone(),
        created_at: now,
        expires_at,
        last_used_at: None,
        revoked_at: None,
    };
    ctx.audit_write(
        AuditEvent::object("lab_worker", id)
            .after(&LabWorkerView::from(key.clone()))
            .action("lab.worker.create"),
    )
    .await?;
    let v = keys.insert(&id.to_string(), key).await?;
    let out = CreatedLabWorker {
        worker: LabWorkerView::from(v.value),
        token: format_token(LAB_TOKEN_PREFIX, &id.to_string(), &secret),
    };
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn revoke_worker(
    ctx: Ctx,
    ApiPath(id): ApiPath<LabWorkerId>,
) -> Result<Response, ApiError> {
    let keys = repo::<LabWorkerKey>(&ctx)?;
    let cur = keys
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("lab worker"))?;
    if cur.value.revoked_at.is_some() {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the key is already revoked"));
    }
    let mut next = cur.value.clone();
    next.revoked_at = Some(ctx.now());
    ctx.audit_write(
        AuditEvent::object("lab_worker", id)
            .before(&LabWorkerView::from(cur.value.clone()))
            .after(&LabWorkerView::from(next.clone()))
            .action("lab.worker.revoke"),
    )
    .await?;
    keys.update(&id.to_string(), cur.revision, next).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------------------------
// The queue, as people see it

async fn list_jobs(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let jobs = repo::<LabQueueJob>(&ctx)?;
    ctx.list(req, repo_source(jobs, |_, v| LabJobView::of(v.value)))
        .await
}

/// The newest version of every probe set the lab published.
async fn corpora(ctx: &Ctx) -> Result<Vec<LabCorpus>, ApiError> {
    let mut latest = std::collections::BTreeMap::<String, CorpusSet>::new();
    for (_, v) in repo::<CorpusSet>(ctx)?.scan(10_000).await? {
        let c = v.value;
        if latest.get(&c.set).is_none_or(|p| p.version < c.version) {
            latest.insert(c.set.clone(), c);
        }
    }
    Ok(latest
        .into_values()
        .take(MAX_CORPORA)
        .map(|c| LabCorpus {
            set: c.set,
            version: c.version,
            sha256: c.sha256,
        })
        .collect())
}

async fn create_measurement(
    ctx: Ctx,
    ApiPath(name): ApiPath<String>,
    ApiJson(body): ApiJson<NewMeasurement>,
) -> Result<Response, ApiError> {
    super::profile_name(&name)?;
    let profile = ProfileRef::new(&name, &body.version)
        .map_err(|_| ApiError::invalid_field("version", "not a valid version"))?;
    if body.reference.is_some() && body.kind == MeasureKind::Score {
        return Err(ApiError::invalid_field("reference", "only for `drift`"));
    }
    if body
        .reference
        .as_deref()
        .is_some_and(|r| !super::reference_ok(r))
    {
        return Err(ApiError::invalid_field(
            "reference",
            "1–64 characters of lowercase letters, digits, `.`, `_`, `-`",
        ));
    }
    let registry = ctx.port::<dyn ProfileRegistry>()?;
    let bundle_sha256 = match registry.get(&profile).await? {
        Some(b) => b.bundle_sha256,
        None => repo::<Stored<ProfileVersion>>(&ctx)?
            .get(&profile.to_string())
            .await?
            .map(|v| v.value.spec.bundle_sha256)
            .ok_or_else(|| ApiError::not_found("profile version"))?,
    };
    let keys = repo::<LabWorkerKey>(&ctx)?;
    if !worker_registered(keys.as_ref(), ctx.now()).await? {
        return Err(ApiError::not_configured(FIDELITY_LAB));
    }
    let corpora = corpora(&ctx).await?;
    let spec = match body.kind {
        MeasureKind::Score => LabJobSpec::Score {
            profile: profile.clone(),
            bundle_sha256,
            corpora,
        },
        MeasureKind::Drift => LabJobSpec::Drift {
            profile: profile.clone(),
            bundle_sha256,
            reference: body.reference.clone(),
            corpora,
        },
    };
    let queue = queue(&ctx)?;
    let same = queue.all().await?.into_iter().any(|(_, j)| {
        j.value.pending()
            && j.value.spec.kind() == spec.kind()
            && matches!(&j.value.spec,
                LabJobSpec::Score { profile: p, .. } | LabJobSpec::Drift { profile: p, .. }
                    if *p == profile)
    });
    if same {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("this measurement of this version is already queued or running"));
    }
    let id = LabReplayId::generate(ctx.env());
    ctx.audit(
        AuditEvent::object("lab_job", id)
            .action("lab.job.create")
            .detail(json!({"profile": profile.to_string(), "kind": body.kind.as_str()})),
    )
    .await?;
    let job = queue
        .enqueue(id, spec, ctx.principal().id.clone(), ctx.now())
        .await?;
    let out = MeasurementAccepted {
        job: LabJobView::of(job),
    };
    Ok((StatusCode::ACCEPTED, Json(out)).into_response())
}

// ---------------------------------------------------------------------------------------------
// The worker's routes

async fn waiting(ctx: Ctx) -> Result<Json<WaitingAnswer>, ApiError> {
    let kinds = queue(&ctx)?.waiting(ctx.now()).await?;
    Ok(Json(WaitingAnswer { kinds }))
}

async fn claim(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiJson(body): ApiJson<ClaimRequest>,
) -> Result<Json<ClaimAnswer>, ApiError> {
    if body.kinds.len() > LabJobKind::ALL.len() {
        return Err(ApiError::invalid_field("kinds", "each kind once"));
    }
    let claim = queue(&ctx)?
        .claim(scope.0, &body.kinds, body.lease_seconds, ctx.now(), ctx.env())
        .await?;
    // Every claim is on the record, one that found nothing included.
    let given_up: Vec<String> = claim.given_up.iter().map(|j| j.id.to_string()).collect();
    let (object, detail) = match &claim.record {
        Some(job) => (
            AuditEvent::object("lab_job", job.id),
            json!({"kind": job.spec.kind().as_str(), "attempt": job.attempts,
                   "given_up": given_up}),
        ),
        None => (
            AuditEvent::object("lab_worker", scope.0),
            json!({"given_up": given_up}),
        ),
    };
    ctx.audit(object.action("lab.job.claim").detail(detail))
        .await?;
    for gone in &claim.given_up {
        let reason = gone.detail.clone().unwrap_or_default();
        apply::failed(&ctx, gone, &reason).await?;
    }
    if let Some(job) = &claim.record {
        apply::started(&ctx, job).await?;
    }
    Ok(Json(ClaimAnswer { job: claim.job }))
}

async fn heartbeat(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiPath(id): ApiPath<LabReplayId>,
    ApiJson(body): ApiJson<LeaseRequest>,
) -> Result<Json<LeaseAnswer>, ApiError> {
    let q = queue(&ctx)?;
    q.held(id, scope.0, &body.lease, ctx.now()).await?;
    ctx.audit(AuditEvent::object("lab_job", id).action("lab.job.renew"))
        .await?;
    let mut tries = 0;
    loop {
        match q.renew(id, scope.0, &body.lease, ctx.now()).await {
            Ok(lease_expires_at) => return Ok(Json(LeaseAnswer { lease_expires_at })),
            // An upload wrote the job between the read and the write.
            Err(e) if e.code == ErrorCode::Conflict && tries < RETRIES => {
                tries += 1;
                q.held(id, scope.0, &body.lease, ctx.now()).await?;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn input(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiPath(id): ApiPath<LabReplayId>,
    ApiJson(body): ApiJson<InputRequest>,
) -> Result<Json<LabBytes>, ApiError> {
    let job = queue(&ctx)?
        .held(id, scope.0, &body.lease, ctx.now())
        .await?;
    if !job.value.spec.inputs().contains(&body.sha256) {
        return Err(ApiError::not_found("input of this job"));
    }
    let objects = ctx.port::<dyn ObjectStore>()?;
    let bytes = objects
        .get(&body.sha256)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "object store read failed");
            ApiError::unavailable().detail("the object store is unavailable")
        })?
        .ok_or_else(|| ApiError::not_found("stored object"))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("the stored request is larger than the lab takes"));
    }
    ctx.audit(
        AuditEvent::object("lab_job", id)
            .action("lab.job.input")
            .detail(json!({"sha256": body.sha256.to_hex(), "bytes": bytes.len()})),
    )
    .await?;
    Ok(Json(LabBytes {
        data_b64: base64::engine::general_purpose::STANDARD.encode(&bytes),
    }))
}

async fn upload(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiPath(id): ApiPath<LabReplayId>,
    ApiJson(body): ApiJson<ArtifactUpload>,
) -> Result<Response, ApiError> {
    let q = queue(&ctx)?;
    q.held(id, scope.0, &body.lease, ctx.now()).await?;
    let too_long = || ApiError::invalid_field("data_b64", "base64 of at most 64 KiB");
    if body.data_b64.len() > MAX_ARTIFACT_BYTES.div_ceil(3).saturating_mul(4) {
        return Err(too_long());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body.data_b64.as_bytes())
        .map_err(|_| too_long())?;
    if bytes.is_empty() || bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(too_long());
    }
    let sha256 = Sha256Digest::of(&bytes);
    let jobs = repo::<LabQueueJob>(&ctx)?;
    ctx.audit(
        AuditEvent::object("lab_job", id)
            .action("lab.job.artifact")
            .detail(json!({"sha256": sha256.to_hex(), "bytes": bytes.len()})),
    )
    .await?;
    ctx.port::<dyn ObjectStore>()?
        .put(Bytes::from(bytes))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "object store write failed");
            ApiError::unavailable().detail("the object store is unavailable")
        })?;
    for _ in 0..RETRIES {
        let job = q.held(id, scope.0, &body.lease, ctx.now()).await?;
        if job.value.artifacts.contains(&sha256) {
            break;
        }
        if job.value.artifacts.len() >= MAX_RESPONSES {
            return Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail("this job uploaded as many answers as a result may hold"));
        }
        let mut next = job.value;
        next.artifacts.push(sha256);
        match jobs.update(&id.to_string(), job.revision, next).await {
            Ok(_) => break,
            Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let q_job = q.held(id, scope.0, &body.lease, ctx.now()).await?;
    if !q_job.value.artifacts.contains(&sha256) {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the job kept changing; retry"));
    }
    Ok((StatusCode::CREATED, Json(ArtifactAnswer { sha256 })).into_response())
}

async fn result(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiPath(id): ApiPath<LabReplayId>,
    ApiJson(body): ApiJson<ResultRequest>,
) -> Result<Json<ResultAnswer>, ApiError> {
    let q = queue(&ctx)?;
    let held = q.held(id, scope.0, &body.lease, ctx.now()).await?;
    apply::check(&held.value, &body.report)?;
    let kind = held.value.spec.kind();
    ctx.audit(
        AuditEvent::object("lab_job", id)
            .action("lab.job.result")
            .detail(json!({
                "kind": kind.as_str(),
                "failed": matches!(body.report, LabReport::Failed { .. }),
            })),
    )
    .await?;
    let leased = held.value.clone();
    let state = match &body.report {
        LabReport::Failed { reason, retryable } => {
            let done = q
                .finish(&held, Err((*retryable, reason.clone())), None, ctx.now())
                .await?;
            let written = if done.value.pending() {
                apply::requeued(&ctx, &done.value).await
            } else {
                apply::failed(&ctx, &done.value, reason).await
            };
            if let Err(e) = written {
                q.reopen(&done, leased).await?;
                return Err(e);
            }
            done.value.state
        }
        report => {
            let done = q
                .finish(&held, Ok(()), report.provenance().cloned(), ctx.now())
                .await?;
            if let Err(e) = apply::succeeded(&ctx, &done.value, report).await {
                // Nothing may say the job is done while its result is nowhere.
                q.reopen(&done, leased).await?;
                return Err(e);
            }
            done.value.state
        }
    };
    Ok(Json(ResultAnswer { state }))
}

fn set_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

async fn publish_corpora(
    ctx: Ctx,
    ApiJson(body): ApiJson<CorpusPublication>,
) -> Result<Json<CorporaPublished>, ApiError> {
    if body.sets.len() > MAX_CORPORA {
        return Err(ApiError::invalid_field("sets", "at most 200 sets"));
    }
    for (i, s) in body.sets.iter().enumerate() {
        let field = format!("sets.{i}");
        let words_ok = |v: &[String]| v.len() <= 200 && v.iter().all(|w| w.len() <= 128);
        if !set_name(&s.set)
            || s.description.len() > 2000
            || !words_ok(&s.services)
            || !words_ok(&s.tags)
            || s.lint
                .as_deref()
                .is_some_and(|l| !matches!(l, "ok" | "warnings" | "errors"))
        {
            return Err(ApiError::invalid_field(field, "not a probe set description"));
        }
    }
    let repo = repo::<CorpusSet>(&ctx)?;
    let now = ctx.now();
    ctx.audit(
        AuditEvent::object("corpus_set", "lab")
            .action("lab.corpora.publish")
            .detail(json!({"sets": body.sets.len()})),
    )
    .await?;
    let count = u64::try_from(body.sets.len()).unwrap_or(u64::MAX);
    for s in body.sets {
        let id = format!("{}@{}", s.set, s.version);
        let record = CorpusSet {
            id: id.clone(),
            set: s.set,
            version: s.version,
            description: s.description,
            probes: s.probes,
            services: s.services,
            tags: s.tags,
            sha256: s.sha256,
            lint: s.lint,
            updated_at: now,
        };
        apply::upsert(repo.as_ref(), &id, |_| Some(record.clone())).await?;
    }
    Ok(Json(CorporaPublished { sets: count }))
}
