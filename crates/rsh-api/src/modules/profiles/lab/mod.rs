//! The fidelity lab's side of the API (docs/02, docs/03 §9, §10): an outbound-only worker
//! (`rsh-lab serve`) asks for jobs, reads the bytes a job names, uploads the reference's
//! answers and reports a result. The control plane never connects to the lab.
//!
//! Safety rules:
//! - The worker routes take a lab worker key (`rshl_…`) and nothing else, and no other route
//!   takes it. A key holds no role.
//! - A worker holds one job at a time, under a lease it renews; a lapsed job is tried again, at
//!   most [`model::MAX_ATTEMPTS`] times.
//! - A worker reads only the objects its job names, writes only under a job it holds, and a
//!   result names only the answers that job uploaded.
//! - A result is written before its job ends: a report cut short is taken again. Once a report
//!   is taken, the job cannot be cancelled.
//! - A request cut between two of its writes leaves nothing stuck: the sweep finishes it (see
//!   [`queue`], "the queue is the journal").
//! - The verdict of a score is computed here; the worker cannot raise it.
//! - A route the lab proposes is never approved here.

mod apply;
pub mod model;
pub mod queue;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::Bytes;
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, StatusCode};
use rsh_base::BoxFuture;
use rsh_core::ports::ObjectStore;
use rsh_core::{ProfileRef, Sha256Digest, Timestamp};
use serde_json::json;

pub use apply::DRIFT_RULE;

use self::model::{
    ArtifactAnswer, ArtifactUpload, ClaimAnswer, ClaimRequest, CorporaPublished, CorpusPublication,
    CreatedLabWorker, DriftSummary, InputRequest, LabBytes, LabCorpus, LabJobKind, LabJobSpec,
    LabJobView, LabPresence, LabQueueJob, LabQueueState, LabReport, LabSessionRecord, LabWorkerKey,
    LabWorkerView, LeaseAnswer, LeaseRequest, MAX_ARTIFACT_BYTES, MAX_INPUT_BYTES, MeasureKind,
    MeasurementAccepted, NewLabWorker, NewMeasurement, ResultAnswer, ResultRequest, WaitingAnswer,
};
use self::queue::{LabDoneJob, LabQueue, LabSlot, Swept};
use crate::app::{ApiJson, ApiPath, ApiQuery, AppState, Ctx, ListReq, Registrar};
use crate::audit::{AuditActor, AuditEntry, AuditEvent, AuditObject, AuditOutcome};
use crate::auth::secret::{
    LAB_TOKEN_PREFIX, digest_eq, format_token, hash_secret, new_secret, split_token,
};
use crate::auth::{Principal, PrincipalKind};
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode, current_request_id};
use crate::ids::{ApprovalId, AuditRecordId, LabReplayId, LabWorkerId};
use crate::inventory::FIDELITY_LAB;
use crate::list::{ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::admin::settings::{CURRENT, RetentionApplier, RetentionGuard, RetentionRecord};
use crate::modules::credentials::rows::select_rows;
use crate::modules::fleet::model::ProfileVersion;
use crate::modules::profiles::model::{
    CorpusDeleteQuery, CorpusSet, DiffReport, Miss, MissStatus, Scorecard,
};
use crate::modules::profiles::ports::ProfileRegistry;
use crate::modules::shared::{Stored, repo_source};
use crate::store::{Repository, StoreError, Versioned};

/// Most lab worker keys kept, revoked and expired ones included.
pub const MAX_WORKERS: usize = 100;
/// Lifetime of a worker key when none is asked for.
pub const DEFAULT_KEY_LIFETIME: Duration = Duration::from_secs(90 * 86_400);
/// How often the last use of a key is written.
const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// How often the use of a revoked key is recorded, per key.
const REVOKED_USE_INTERVAL: Duration = Duration::from_secs(3600);
/// How far ahead of the newest published version of a probe set a new one may be.
const MAX_VERSION_STEP: u32 = 1000;
/// Most probe set versions kept: none is ever removed, so this bounds what a key can add.
pub const MAX_CORPUS_VERSIONS: usize = 2_000;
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

/// Records that a revoked key was used: somebody still holds it. At most once an hour per key,
/// so that a worker left running does not fill the log.
async fn record_revoked_use(
    state: &AppState,
    keys: &dyn Repository<LabWorkerKey>,
    stored: Versioned<LabWorkerKey>,
    now: Timestamp,
    source: Option<&str>,
    route: &str,
) {
    let key = stored.value;
    let recent = key
        .revoked_use_at
        .and_then(|t| now.duration_since(t))
        .is_some_and(|d| d < REVOKED_USE_INTERVAL);
    if recent {
        return;
    }
    let mut next = key.clone();
    next.revoked_use_at = Some(now);
    // Of several calls at once, the one that writes the key records.
    if keys
        .update(&key.id.to_string(), stored.revision, next)
        .await
        .is_err()
    {
        return;
    }
    let mut entry = system_entry(
        state,
        now,
        "lab.worker.revoked_use",
        route,
        "lab_worker",
        key.id.to_string(),
    );
    entry.actor = AuditActor {
        id: format!("labworker:{}", key.id),
        kind: PrincipalKind::ApiKey,
        name: Some(key.name),
        roles: BTreeSet::new(),
        api_key: None,
        owner: None,
    };
    entry.source = source.map(str::to_owned);
    entry.outcome = AuditOutcome::Denied;
    entry.status = Some(StatusCode::UNAUTHORIZED.as_u16());
    entry.error = Some(ErrorCode::InvalidToken.as_str().to_owned());
    if let Err(e) = state.audit_log().append(entry).await {
        tracing::error!(error = %e, "audit write of a revoked key's use failed");
    }
}

/// The record of a module's own record closed because its platform approval was decided
/// elsewhere (`system:approvals`), for `credentials` and `profiles`.
pub(crate) fn settlement_entry(
    state: &AppState,
    now: Timestamp,
    action: &str,
    kind: &str,
    id: String,
    approval: ApprovalId,
) -> AuditEntry {
    let mut entry = system_entry(state, now, action, "approvals", kind, id);
    entry.actor = AuditActor {
        id: "system:approvals".to_owned(),
        kind: PrincipalKind::System,
        name: Some("approvals".to_owned()),
        roles: BTreeSet::new(),
        api_key: None,
        owner: None,
    };
    entry.approval = Some(approval);
    entry
}

/// A record of something the control plane did on its own.
fn system_entry(
    state: &AppState,
    now: Timestamp,
    action: &str,
    route: &str,
    kind: &str,
    id: String,
) -> AuditEntry {
    AuditEntry {
        id: AuditRecordId::generate(state.env().as_ref()),
        at: now,
        request_id: current_request_id().unwrap_or_else(|| "lab-queue".to_owned()),
        actor: AuditActor {
            id: "system:lab-queue".to_owned(),
            kind: PrincipalKind::System,
            name: Some("lab queue".to_owned()),
            roles: BTreeSet::new(),
            api_key: None,
            owner: None,
        },
        source: None,
        action: action.to_owned(),
        route: route.to_owned(),
        permission: None,
        mode: None,
        grant: None,
        approval: None,
        object: Some(AuditObject {
            kind: kind.to_owned(),
            id,
        }),
        outcome: AuditOutcome::Success,
        status: None,
        error: None,
        before: None,
        after: None,
        detail: None,
    }
}

/// Authenticates a lab worker key. The principal it gives holds no role.
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    now: Timestamp,
    source: Option<&str>,
    route: &str,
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
    if !digest_eq(&stored.value.secret_sha256, &hash_secret(secret)) {
        return Err(unknown());
    }
    if stored.value.revoked_at.is_some() {
        record_revoked_use(state, repo.as_ref(), stored, now, source, route).await;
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

/// When a worker whose key still works last called; `None`: never.
pub async fn worker_last_seen(
    keys: &dyn Repository<LabWorkerKey>,
    now: Timestamp,
) -> Result<Option<Timestamp>, StoreError> {
    Ok(keys
        .scan(MAX_WORKERS.saturating_mul(2))
        .await?
        .iter()
        .filter(|(_, k)| k.value.usable(now))
        .filter_map(|(_, k)| k.value.last_used_at)
        .max())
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
    Ok(LabQueue::new(
        repo::<LabQueueJob>(ctx)?,
        repo::<LabDoneJob>(ctx)?,
        repo::<LabSlot>(ctx)?,
    ))
}

async fn presence(ctx: &Ctx) -> Result<LabPresence, ApiError> {
    let keys = repo::<LabWorkerKey>(ctx)?;
    Ok(LabPresence {
        worker_last_seen: worker_last_seen(keys.as_ref(), ctx.now()).await?,
    })
}

/// Writes what the end of `job` changes, then settles it (see [`queue`], "the queue is the
/// journal"). A failure leaves it among the open jobs, and the next sweep does this again.
async fn settle(q: &LabQueue, to: &apply::Targets, job: &LabQueueJob) -> Result<(), ApiError> {
    if job.state == LabQueueState::Failed {
        apply::failed(to, job, job.detail.as_deref().unwrap_or("given up")).await?;
    }
    q.settle(job.id).await?;
    Ok(())
}

/// Records something a sweep did to `job`.
async fn swept_record(state: &AppState, now: Timestamp, action: &str, job: &LabQueueJob) {
    let mut entry = system_entry(
        state,
        now,
        action,
        "lab queue",
        "lab_job",
        job.id.to_string(),
    );
    entry.detail = Some(json!({"kind": job.spec.kind().as_str(), "why": job.detail}));
    if let Err(e) = state.audit_log().append(entry).await {
        tracing::error!(error = %e, job = %job.id, "audit write of a sweep failed");
    }
}

fn not_recorded(job: &LabQueueJob, e: &ApiError) {
    tracing::warn!(error = %e.code.as_str(), job = %job.id,
                   "lab job not recorded yet: the sweep does it");
}

/// What no worker call does while none calls: gives up jobs that waited too long, puts lapsed
/// ones back, says so where their requesters look, and finishes what a request left undone.
/// Run on a timer (see [`run_sweep`]).
pub async fn sweep(state: &AppState) -> Result<(), ApiError> {
    let (Some(jobs), Some(done), Some(slots), Some(misses), Some(sessions)) = (
        state.port::<dyn Repository<LabQueueJob>>(),
        state.port::<dyn Repository<LabDoneJob>>(),
        state.port::<dyn Repository<LabSlot>>(),
        state.port::<dyn Repository<Miss>>(),
        state.port::<dyn Repository<LabSessionRecord>>(),
    ) else {
        return Ok(());
    };
    let now = state.now();
    let q = LabQueue::new(jobs, done, slots);
    let Swept {
        mut failed,
        requeued,
        unsettled,
        held_back,
    } = q.sweep(now).await?;
    // Their request is over: released if the miss shows them, given up if it does not.
    for job in held_back {
        let LabJobSpec::MissReplay { miss, .. } = &job.spec else {
            continue;
        };
        let shown = match misses.get(&miss.to_string()).await {
            Ok(m) => m.is_some_and(|m| m.value.replays.iter().any(|r| r.id == job.id)),
            Err(e) => {
                tracing::warn!(error = %e, job = %job.id, "miss of a held job not read");
                continue;
            }
        };
        let done = if shown {
            q.release(job.id).await
        } else {
            let why = "its request was cut short before the miss was written";
            q.give_up(job.id, why, now).await.map(|j| failed.push(j))
        };
        if let Err(e) = done {
            not_recorded(&job, &e);
        }
    }
    let to = apply::Targets::new(misses, sessions, now);
    for job in &requeued {
        swept_record(state, now, "lab.job.requeue", job).await;
        if let Err(e) = apply::requeued(&to, job).await {
            not_recorded(job, &e);
        }
    }
    for job in &failed {
        swept_record(state, now, "lab.job.expire", job).await;
        if let Err(e) = settle(&q, &to, job).await {
            not_recorded(job, &e);
        }
    }
    for job in &unsettled {
        match settle(&q, &to, job).await {
            Ok(()) if job.state == LabQueueState::Failed => {
                swept_record(state, now, "lab.job.settle", job).await;
            }
            Ok(()) => {}
            Err(e) => not_recorded(job, &e),
        }
    }
    Ok(())
}

/// How often [`run_sweep`] removes old miss records.
pub const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
/// Most miss records read by one purge (the collection holds at most this many).
const PURGE_SCAN: usize = 100_000;

/// Removes the miss records not seen for as long as events are kept (`events_total_days` of
/// the retention settings in force), on a server that applies retention. A miss with a replay
/// under way stays. The removal is recorded before it is made. Returns how many went.
pub async fn purge_misses(state: &AppState) -> Result<u64, ApiError> {
    // Without retention nothing here deletes what was collected.
    let Some(applier) = state.port::<dyn RetentionApplier>() else {
        return Ok(0);
    };
    let (Some(records), Some(misses)) = (
        state.port::<dyn Repository<RetentionRecord>>(),
        state.port::<dyn Repository<Miss>>(),
    ) else {
        return Ok(0);
    };
    let settings = match records.get(CURRENT).await? {
        Some(v) => v.value.settings,
        None => applier
            .baseline()
            .or_else(|| state.port::<dyn RetentionGuard>().map(|g| g.baseline()))
            .unwrap_or_default(),
    };
    let now = state.now();
    let age = Duration::from_secs(u64::from(settings.events_total_days).saturating_mul(86_400));
    let Some(cutoff) = now.checked_sub(age) else {
        return Ok(0);
    };
    let old: Vec<(String, u64)> = misses
        .scan_readable(PURGE_SCAN)
        .await?
        .into_iter()
        .filter(|(_, m)| m.value.status != MissStatus::Replaying && m.value.last_seen < cutoff)
        .map(|(key, m)| (key, m.revision))
        .collect();
    if old.is_empty() {
        return Ok(0);
    }
    let mut entry = system_entry(
        state,
        now,
        "profiles.miss.purge",
        "retention",
        "miss",
        "expired".to_owned(),
    );
    entry.detail = Some(json!({
        "records": old.len(),
        "not_seen_since": cutoff,
        "events_total_days": settings.events_total_days,
    }));
    if let Err(e) = state.audit_log().append(entry).await {
        tracing::error!(error = %e, "audit write failed: no miss record removed");
        return Err(ApiError::new(ErrorCode::AuditUnavailable));
    }
    let mut removed = 0u64;
    for (key, revision) in old {
        match misses.delete(&key, revision).await {
            Ok(()) => removed = removed.saturating_add(1),
            // Changed or gone since the scan: looked at again next time.
            Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(removed)
}

/// [`sweep`] every `every`, and [`purge_misses`] every [`PURGE_INTERVAL`], until `stop`
/// resolves.
pub async fn run_sweep(
    state: AppState,
    every: Duration,
    stop: impl std::future::Future<Output = ()> + Send,
) {
    let work = async {
        let mut purged: Option<Timestamp> = None;
        loop {
            if let Err(e) = sweep(&state).await {
                tracing::warn!(error = %e.code.as_str(), "lab queue sweep failed");
            }
            let now = state.now();
            if purged
                .and_then(|at| at.checked_add(PURGE_INTERVAL))
                .is_none_or(|due| now >= due)
            {
                match purge_misses(&state).await {
                    Ok(_) => purged = Some(now),
                    Err(e) => tracing::warn!(error = %e.code.as_str(), "miss purge failed"),
                }
            }
            tokio::time::sleep(every).await;
        }
    };
    tokio::select! {
        () = stop => {}
        () = work => {}
    }
}

/// Registers the lab's routes and records.
pub(super) fn register(r: &mut Registrar) {
    r.repository::<LabWorkerKey>("lab_worker", MAX_WORKERS);
    r.repository::<LabQueueJob>("lab_job", 10_000);
    r.repository::<LabDoneJob>("lab_done", 10_000);
    r.repository::<LabSlot>("lab_slot", MAX_WORKERS);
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
                 reports its result, and nothing else. Whoever holds it can report results that \
                 were never measured, a clean drift check and a score included: keep it on the \
                 lab machine. If it is lost, revoke it (`revokeLabWorker`); what it reported \
                 carries its id, in `worker` on jobs and results and as `labworker:{id}` in the \
                 audit log. The token is in this answer only. People only.",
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
        Op::delete("/api/v1/lab/jobs/{id}", "cancelLabJob", READ)
            .summary("Cancel a lab job")
            .describe(
                "A job that is waiting or running; a worker holding it loses its lease. Whoever \
                 may ask for one may cancel it: `deception.manage`, or `cases.write` for a \
                 session replay.",
            )
            .path_param::<LabReplayId>("id", "Lab job identifier.")
            .no_content("The job is over; what waits for it says it was cancelled.")
            .errors(&[ErrorCode::Conflict]),
        cancel_job,
    );
    r.add(
        Op::delete("/api/v1/corpora/{set}", "deleteCorpusSet", MANAGE)
            .summary("Delete a probe set")
            .describe(
                "Removes a probe set the lab published, or one `version` of it: at most 2000 \
                 versions are kept, and a new one is not stored once they are. Refused while a \
                 queued or running measurement uses it. A lab worker publishes its sets again \
                 with its next job.",
            )
            .path_param::<String>("set", "Set name.")
            .query::<CorpusDeleteQuery>()
            .no_content("The set is gone.")
            .errors(&[ErrorCode::NotFound, ErrorCode::InUse, ErrorCode::Conflict]),
        delete_corpus,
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
             writes the scorecard and diff (bytes; timing and fingerprints are not measured). \
             `drift` compares the published bundle with the reference build it names and raises \
             an alert when they differ.",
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
        .body_example(json!({
            "job": "lrp_01kdvdna00fyy8p04rcyrask9j",
            "lease": "…",
            "sets": [{"set": "http-core", "version": 1, "probes": 40}]
        }))
        .ok::<CorporaPublished>(200, "How many were new, and which versions were kept.")
        .error(ErrorCode::Conflict),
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
        revoked_use_at: None,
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

async fn revoke_worker(ctx: Ctx, ApiPath(id): ApiPath<LabWorkerId>) -> Result<Response, ApiError> {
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
    let q = queue(&ctx)?;
    let lab = presence(&ctx).await?;
    // Open and finished jobs are two records: they are listed as one.
    let source = move |query: ListQuery| {
        let q = q.clone();
        Box::pin(async move {
            let rows = q
                .all()
                .await?
                .into_iter()
                .map(|(key, v)| {
                    let mut view = LabJobView::of(v.value);
                    view.lab = lab;
                    (key, view)
                })
                .collect();
            Ok(select_rows(rows, &query))
        }) as BoxFuture<'static, Result<PageOut<LabJobView>, ApiError>>
    };
    ctx.list(req, Arc::new(source)).await
}

async fn cancel_job(ctx: Ctx, ApiPath(id): ApiPath<LabReplayId>) -> Result<Response, ApiError> {
    let q = queue(&ctx)?;
    let job = q
        .get(id)
        .await?
        .ok_or_else(|| ApiError::not_found("lab job"))?;
    // Whoever may ask for this kind of job may cancel it.
    if matches!(job.spec, LabJobSpec::SessionReplay { .. }) {
        if ctx.require(Permission::DeceptionManage).await.is_err() {
            ctx.require(Permission::CasesWrite).await?;
        }
    } else {
        ctx.require(Permission::DeceptionManage).await?;
    }
    let refused = |detail| Err(ApiError::new(ErrorCode::Conflict).detail(detail));
    if !job.pending() {
        // What its end changes may not be written: do it now rather than at the next sweep.
        if let Some(job) = q.unsettled(id).await?
            && let Err(e) = settle(&q, &apply::Targets::of(&ctx)?, &job).await
        {
            not_recorded(&job, &e);
        }
        return refused("the job is already finished");
    }
    if job.held_back {
        return refused("the job is still being queued; try again");
    }
    if queue::reported(&job, ctx.now()) {
        return refused(queue::RECORDING);
    }
    ctx.audit(
        AuditEvent::object("lab_job", id)
            .action("lab.job.cancel")
            .detail(json!({"kind": job.spec.kind().as_str()})),
    )
    .await?;
    let reason = format!("cancelled by {}", ctx.principal().id);
    let cancelled = q.give_up(id, &reason, ctx.now()).await?;
    // The job is cancelled. What that changes is written now, or by the sweep if this fails.
    if let Err(e) = settle(&q, &apply::Targets::of(&ctx)?, &cancelled).await {
        not_recorded(&cancelled, &e);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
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
    // The control plane does not know which reference a bundle was made from: a result can
    // only be checked against one the request named.
    if body.reference.is_none() && body.kind == MeasureKind::Drift {
        return Err(ApiError::invalid_field(
            "reference",
            "name the lab reference to check the version against",
        ));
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
    let same = queue.open().await?.into_iter().any(|(_, j)| {
        j.value.spec.kind() == spec.kind()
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
    let mut view = LabJobView::of(job);
    view.lab = presence(&ctx).await?;
    let out = MeasurementAccepted { job: view };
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
    // The key's name now: what this worker does is recorded under it.
    let name = ctx.principal().display_name.clone().unwrap_or_default();
    let claim = queue(&ctx)?
        .claim(
            scope.0,
            &name,
            &body.kinds,
            body.lease_seconds,
            ctx.now(),
            ctx.env(),
        )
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
    // The job is taken: what cannot be written now does not take it back from the worker.
    let to = apply::Targets::of(&ctx)?;
    let q = queue(&ctx)?;
    for gone in &claim.given_up {
        if let Err(e) = settle(&q, &to, gone).await {
            not_recorded(gone, &e);
        }
    }
    if let Some(job) = &claim.record
        && let Err(e) = apply::started(&to, job).await
    {
        not_recorded(job, &e);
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

/// How many answers a job may upload: one per request it replays; a measurement uploads none.
fn answers_of(spec: &LabJobSpec) -> usize {
    match spec {
        LabJobSpec::MissReplay { .. } => 1,
        LabJobSpec::SessionReplay { requests, .. } => requests.len(),
        LabJobSpec::Score { .. } | LabJobSpec::Drift { .. } => 0,
    }
}

async fn upload(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiPath(id): ApiPath<LabReplayId>,
    ApiJson(body): ApiJson<ArtifactUpload>,
) -> Result<Response, ApiError> {
    let q = queue(&ctx)?;
    let job = q.held(id, scope.0, &body.lease, ctx.now()).await?;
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
    // What a job may store is counted before anything is stored.
    let full = |job: &LabQueueJob| {
        !job.artifacts.contains(&sha256) && job.artifacts.len() >= answers_of(&job.spec)
    };
    let refused = || {
        ApiError::new(ErrorCode::PolicyViolation).detail("this job has no answer left to upload")
    };
    if full(&job.value) {
        return Err(refused());
    }
    ctx.audit(
        AuditEvent::object("lab_job", id)
            .action("lab.job.artifact")
            .detail(json!({"sha256": sha256.to_hex(), "bytes": bytes.len()})),
    )
    .await?;
    let jobs = repo::<LabQueueJob>(&ctx)?;
    let mut recorded = false;
    for _ in 0..RETRIES {
        let job = q.held(id, scope.0, &body.lease, ctx.now()).await?;
        if full(&job.value) {
            return Err(refused());
        }
        if job.value.artifacts.contains(&sha256) {
            recorded = true;
            break;
        }
        let mut next = job.value;
        next.artifacts.push(sha256);
        match jobs.update(&id.to_string(), job.revision, next).await {
            Ok(_) => {
                recorded = true;
                break;
            }
            Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    if !recorded {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the job kept changing; retry"));
    }
    ctx.port::<dyn ObjectStore>()?
        .put(Bytes::from(bytes))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "object store write failed");
            ApiError::unavailable().detail("the object store is unavailable")
        })?;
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
    // From here the report decides how the job ends: a cancellation is refused.
    q.reserve(id, scope.0, &body.lease, ctx.now()).await?;
    // The result is written first and the job ended after: cut short in between, the job stays
    // leased and the same report is taken again.
    let job = &held.value;
    let outcome = match &body.report {
        LabReport::Failed { reason, retryable } => {
            let to = apply::Targets::of(&ctx)?;
            if queue::retries(job, *retryable) {
                apply::requeued(&to, job).await?;
            } else {
                apply::failed(&to, job, reason).await?;
            }
            Err((*retryable, reason.clone()))
        }
        report => {
            apply::succeeded(&ctx, job, report).await?;
            Ok(report.detail().map(str::to_owned))
        }
    };
    let done = q
        .finish(
            id,
            scope.0,
            &body.lease,
            outcome,
            body.report.provenance().cloned(),
            ctx.now(),
        )
        .await?;
    Ok(Json(ResultAnswer { state: done.state }))
}

fn set_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

async fn publish_corpora(
    ctx: Ctx,
    axum::Extension(scope): axum::Extension<LabScope>,
    ApiJson(body): ApiJson<CorpusPublication>,
) -> Result<Json<CorporaPublished>, ApiError> {
    // A key alone writes nothing: somebody must have asked for the job it holds.
    queue(&ctx)?
        .held(body.job, scope.0, &body.lease, ctx.now())
        .await?;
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
            return Err(ApiError::invalid_field(
                field,
                "not a probe set description",
            ));
        }
    }
    let repo = repo::<CorpusSet>(&ctx)?;
    let mut newest = std::collections::BTreeMap::<String, u32>::new();
    let mut known = std::collections::BTreeSet::<(String, u32)>::new();
    for (_, v) in repo.scan(10_000).await? {
        let n = newest.entry(v.value.set.clone()).or_default();
        *n = (*n).max(v.value.version);
        known.insert((v.value.set, v.value.version));
    }
    for (i, s) in body.sets.iter().enumerate() {
        let from = newest.get(&s.set).copied().unwrap_or_default();
        if s.version > from.saturating_add(MAX_VERSION_STEP) {
            return Err(ApiError::invalid_field(
                format!("sets.{i}.version"),
                format!("at most {MAX_VERSION_STEP} after the newest published ({from})"),
            ));
        }
    }
    let now = ctx.now();
    ctx.audit(
        AuditEvent::object("corpus_set", "lab")
            .action("lab.corpora.publish")
            .detail(json!({"sets": body.sets.len(), "job": body.job.to_string()})),
    )
    .await?;
    let mut written = 0u64;
    let mut kept = Vec::new();
    let mut not_stored = Vec::new();
    // New versions are taken while there is room.
    let mut room = MAX_CORPUS_VERSIONS.saturating_sub(known.len());
    for s in body.sets {
        let id = format!("{}@{}", s.set, s.version);
        if !known.contains(&(s.set.clone(), s.version)) {
            let Some(left) = room.checked_sub(1) else {
                not_stored.push(id);
                continue;
            };
            room = left;
        }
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
        // A published version is never written again: what it said is what was measured.
        match repo.insert(&id, record.clone()).await {
            Ok(_) => written = written.saturating_add(1),
            Err(StoreError::AlreadyExists) => {
                let same = repo.get(&id).await?.is_some_and(|cur| {
                    CorpusSet {
                        updated_at: now,
                        ..cur.value
                    } == record
                });
                if !same {
                    kept.push(id);
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    let left_out: Vec<String> = not_stored.iter().chain(&kept).cloned().collect();
    queue(&ctx)?
        .note_sets(body.job, scope.0, &body.lease, &left_out, ctx.now())
        .await?;
    Ok(Json(CorporaPublished {
        sets: written,
        kept,
        not_stored,
    }))
}

/// Removes a probe set, or one version of it: what makes room when the store is full.
async fn delete_corpus(
    ctx: Ctx,
    ApiPath(set): ApiPath<String>,
    ApiQuery(q): ApiQuery<CorpusDeleteQuery>,
) -> Result<Response, ApiError> {
    let repo = repo::<CorpusSet>(&ctx)?;
    let wanted = |name: &str, version: u32| name == set && q.version.is_none_or(|v| v == version);
    let found: Vec<(String, u64)> = repo
        .scan(10_000)
        .await?
        .into_iter()
        .filter(|(_, v)| wanted(&v.value.set, v.value.version))
        .map(|(key, v)| (key, v.revision))
        .collect();
    if found.is_empty() {
        return Err(ApiError::not_found("probe set"));
    }
    let in_use = queue(&ctx)?.open().await?.into_iter().any(|(_, j)| {
        matches!(&j.value.spec,
            LabJobSpec::Score { corpora, .. } | LabJobSpec::Drift { corpora, .. }
                if corpora.iter().any(|c| wanted(&c.set, c.version)))
    });
    if in_use {
        return Err(ApiError::new(ErrorCode::InUse)
            .detail("a queued or running measurement uses it: wait for it, or cancel it"));
    }
    let versions: Vec<&str> = found
        .iter()
        .take(MAX_CORPORA)
        .map(|(k, _)| k.as_str())
        .collect();
    ctx.audit(
        AuditEvent::object("corpus_set", &set)
            .action("profiles.corpus.delete")
            .detail(json!({"versions": found.len(), "first": versions})),
    )
    .await?;
    for (key, revision) in &found {
        match repo.delete(key, *revision).await {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(StoreError::Conflict { .. }) => {
                return Err(ApiError::new(ErrorCode::Conflict).detail("the set changed; retry"));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}
