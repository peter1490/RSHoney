//! What a job result changes: the miss, the session's lab evidence, the scorecard and diff, the
//! drift check and its alert. A result is checked against the job first: it names only the
//! transactions of the job and only answers this job uploaded.

use std::collections::BTreeSet;

use rsh_core::vocab::Severity;
use rsh_core::{AlertId, Timestamp};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::model::{
    DriftSummary, LabComparison, LabJobSpec, LabProvenance, LabQueueJob, LabReport,
    LabSessionRecord, LayerKind, MAX_DIFFERENCES, MAX_REPORT_PROBES, MAX_RESPONSES, MAX_TEXT,
    MeasureReport, ReferenceRecord, ReplayReport,
};
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode};
use crate::modules::detection::alerts::{Alert, AlertStatus};
use crate::modules::profiles::model::{
    DiffReport, LabJob, LabJobState, LabVerdict, LayerScore, LayerState, Miss, MissStatus,
    ProposedRoute, Scorecard,
};
use crate::modules::sessions::evidence::{LabReplayResult, LabReplayStatus, ReplayedTransaction};
use crate::store::{Repository, StoreError};

/// The rule name of drift alerts.
pub const DRIFT_RULE: &str = "lab.drift";
/// Most replays kept per session (the lab evidence page shows as many).
pub const MAX_SESSION_REPLAYS: usize = 100;
/// Most reference answers kept per session.
pub const MAX_SESSION_REFERENCES: usize = 200;
/// Most changed probes named in a drift summary.
const MAX_DRIFT_PROBES: usize = 50;
/// How often a write that lost a race is tried again.
const RETRIES: usize = 8;

/// Reads, changes and writes one record. `f` returning `None` leaves it alone.
pub(super) async fn upsert<V>(
    repo: &dyn Repository<V>,
    key: &str,
    mut f: impl FnMut(Option<V>) -> Option<V> + Send,
) -> Result<(), ApiError>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    for _ in 0..RETRIES {
        let done = match repo.get(key).await? {
            Some(cur) => {
                let Some(next) = f(Some(cur.value)) else {
                    return Ok(());
                };
                repo.update(key, cur.revision, next).await
            }
            None => {
                let Some(next) = f(None) else { return Ok(()) };
                repo.insert(key, next).await
            }
        };
        match done {
            Ok(_) => return Ok(()),
            Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(ErrorCode::Conflict).detail("the record kept changing; report again"))
}

fn bad(field: &str, what: impl Into<String>) -> ApiError {
    ApiError::invalid_field(field, what.into())
}

fn short(field: &str, s: &str) -> Result<(), ApiError> {
    if s.len() > MAX_TEXT {
        return Err(bad(field, format!("at most {MAX_TEXT} bytes")));
    }
    Ok(())
}

fn short_opt(field: &str, s: Option<&String>) -> Result<(), ApiError> {
    s.map_or(Ok(()), |s| short(field, s))
}

fn check_provenance(p: &LabProvenance) -> Result<(), ApiError> {
    let field = "report.provenance";
    for s in [&p.reference, &p.image, &p.image_digest] {
        if s.is_empty() {
            return Err(bad(field, "reference, image and image digest are required"));
        }
        short(field, s)?;
    }
    if !p.image_digest.starts_with("sha256:") {
        return Err(bad(field, "the image digest is `sha256:…`"));
    }
    if p.capture_ids.is_empty() || p.capture_ids.len() > MAX_RESPONSES {
        return Err(bad(field, "1 to 200 captures: a result names what it rests on"));
    }
    if p.corpora.len() > MAX_RESPONSES {
        return Err(bad(field, "at most 200 probe sets"));
    }
    for c in &p.capture_ids {
        short(field, c)?;
    }
    for c in &p.corpora {
        short(field, &c.set)?;
    }
    Ok(())
}

fn check_replay(job: &LabQueueJob, r: &ReplayReport) -> Result<(), ApiError> {
    check_provenance(&r.provenance)?;
    if r.responses.len() > MAX_RESPONSES || r.skipped.len() > MAX_RESPONSES {
        return Err(bad("report.responses", "at most 200"));
    }
    let transactions: BTreeSet<_> = match &job.spec {
        LabJobSpec::SessionReplay { requests, .. } => {
            requests.iter().map(|q| q.transaction).collect()
        }
        _ => BTreeSet::new(),
    };
    let named = |t: Option<rsh_core::TransactionId>| match (&job.spec, t) {
        (LabJobSpec::SessionReplay { .. }, Some(t)) => transactions.contains(&t),
        (LabJobSpec::SessionReplay { .. }, None) => false,
        (_, t) => t.is_none(),
    };
    for x in &r.responses {
        if !named(x.transaction) {
            return Err(bad(
                "report.responses",
                "each answer names a transaction of the job, or none for a miss",
            ));
        }
        if x.response_sha256
            .is_some_and(|d| !job.artifacts.contains(&d))
        {
            return Err(bad(
                "report.responses",
                "an answer this job did not upload",
            ));
        }
        if x.differences.len() > MAX_DIFFERENCES {
            return Err(bad("report.responses", "at most 20 differences"));
        }
        for d in &x.differences {
            short("report.responses", d)?;
        }
        short_opt("report.responses", x.detail.as_ref())?;
    }
    for s in &r.skipped {
        if !named(s.transaction) {
            return Err(bad("report.skipped", "a transaction of the job"));
        }
        short("report.skipped", &s.reason)?;
    }
    if let Some(p) = &r.proposed {
        short("report.proposed", &p.route_id)?;
        short("report.proposed", &p.tier)?;
        short_opt("report.proposed", p.detail.as_ref())?;
    }
    short_opt("report.detail", r.detail.as_ref())
}

fn check_measure(m: &MeasureReport) -> Result<(), ApiError> {
    check_provenance(&m.provenance)?;
    if m.layers.len() > 16 || m.sets.len() > MAX_RESPONSES {
        return Err(bad("report.layers", "too many layers or sets"));
    }
    if m.probes.len() > MAX_REPORT_PROBES {
        return Err(bad("report.probes", "at most 500"));
    }
    let finite = |v: f64| v.is_finite() && (0.0..=1_000.0).contains(&v);
    if m.score.is_some_and(|s| !finite(s)) || !finite(m.byte_parity.ratio) {
        return Err(bad("report.score", "a number from 0 to 1000"));
    }
    for l in &m.layers {
        short("report.layers", &l.name)?;
        short("report.layers", &l.detail)?;
        if l.value.is_some_and(|v| !v.is_finite()) || l.threshold.is_some_and(|v| !v.is_finite()) {
            return Err(bad("report.layers", "finite numbers"));
        }
    }
    for s in &m.sets {
        short("report.sets", &s.set)?;
        if !finite(s.byte_parity) {
            return Err(bad("report.sets", "a ratio"));
        }
    }
    for p in &m.probes {
        short("report.probes", &p.probe)?;
        short_opt("report.probes", p.route_class.as_ref())?;
        if p.findings.len() > MAX_DIFFERENCES {
            return Err(bad("report.probes", "at most 20 findings"));
        }
        for f in &p.findings {
            short("report.probes", &f.check)?;
            short("report.probes", &f.message)?;
            for v in [&f.segment, &f.field, &f.expected, &f.actual] {
                short_opt("report.probes", v.as_ref())?;
            }
        }
    }
    if m.byte_parity.passed.saturating_add(m.byte_parity.failed) != m.byte_parity.total {
        return Err(bad("report.byte_parity", "passed plus failed is the total"));
    }
    short_opt("report.detail", m.detail.as_ref())
}

/// Checks a report against its job.
pub(super) fn check(job: &LabQueueJob, report: &LabReport) -> Result<(), ApiError> {
    if report.kind().is_some_and(|k| k != job.spec.kind()) {
        return Err(bad("report.kind", "the kind of the job"));
    }
    match report {
        LabReport::MissReplay(r) | LabReport::SessionReplay(r) => check_replay(job, r),
        LabReport::Score(m) | LabReport::Drift(m) => check_measure(m),
        LabReport::Failed { reason, .. } => short("report.reason", reason),
    }
}

/// The reference instance a job asked for, as a patched flag.
fn patched(reference: Option<&String>) -> Option<bool> {
    match reference.map(String::as_str) {
        Some("patched") => Some(true),
        Some("unpatched") => Some(false),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Misses

/// Sets the state of the job's entry on its miss, and the miss status that follows.
async fn miss_job(
    ctx: &Ctx,
    job: &LabQueueJob,
    change: impl Fn(&mut LabJob, &mut Option<ProposedRoute>) + Send + Sync,
) -> Result<(), ApiError> {
    let LabJobSpec::MissReplay { miss, .. } = &job.spec else {
        return Ok(());
    };
    let repo = ctx.port::<dyn Repository<Miss>>()?;
    upsert(repo.as_ref(), &miss.to_string(), |cur| {
        let mut m = cur?;
        let entry = m.replays.iter_mut().find(|j| j.id == job.id)?;
        change(entry, &mut m.proposed);
        if m.status != MissStatus::Closed {
            let waiting = |s: &LabJobState| matches!(s, LabJobState::Queued | LabJobState::Running);
            m.status = if m.replays.iter().any(|j| waiting(&j.state)) {
                MissStatus::Replaying
            } else if m.replays.iter().any(|j| j.state == LabJobState::Done) {
                MissStatus::Replayed
            } else {
                MissStatus::Open
            };
        }
        Some(m)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Sessions

async fn session_record(
    ctx: &Ctx,
    job: &LabQueueJob,
    result: LabReplayResult,
    references: Vec<ReferenceRecord>,
) -> Result<(), ApiError> {
    let LabJobSpec::SessionReplay { session, .. } = &job.spec else {
        return Ok(());
    };
    let repo = ctx.port::<dyn Repository<LabSessionRecord>>()?;
    let session = *session;
    upsert(repo.as_ref(), &session.to_string(), |cur| {
        let mut r = cur.unwrap_or(LabSessionRecord {
            session,
            replays: Vec::new(),
            references: Vec::new(),
        });
        r.replays.retain(|x| x.id != job.id);
        r.replays.insert(0, result.clone());
        r.replays.truncate(MAX_SESSION_REPLAYS);
        r.references.retain(|x| x.lab_replay != job.id);
        r.references.extend(references.iter().cloned());
        let excess = r.references.len().saturating_sub(MAX_SESSION_REFERENCES);
        r.references.drain(..excess);
        Some(r)
    })
    .await
}

fn session_result(job: &LabQueueJob, now: Timestamp) -> LabReplayResult {
    LabReplayResult {
        id: job.id,
        status: LabReplayStatus::Failed,
        requested_by: Some(job.queued_by.clone()),
        requested_at: Some(job.queued_at),
        started_at: job.started_at,
        completed_at: Some(now),
        references: Vec::new(),
        transactions: Vec::new(),
        reference_misbehaved: None,
        detail: None,
        provenance: None,
    }
}

// ---------------------------------------------------------------------------------------------
// The job's life

/// A worker took the job.
pub(super) async fn started(ctx: &Ctx, job: &LabQueueJob) -> Result<(), ApiError> {
    miss_job(ctx, job, |j, _| j.state = LabJobState::Running).await
}

/// The job failed for good: said wherever its requester looks.
pub(super) async fn failed(ctx: &Ctx, job: &LabQueueJob, reason: &str) -> Result<(), ApiError> {
    miss_job(ctx, job, |j, _| {
        j.state = LabJobState::Failed;
        j.detail = Some(reason.to_owned());
    })
    .await?;
    let mut result = session_result(job, ctx.now());
    result.detail = Some(reason.to_owned());
    session_record(ctx, job, result, Vec::new()).await
}

/// The job goes back to the queue.
pub(super) async fn requeued(ctx: &Ctx, job: &LabQueueJob) -> Result<(), ApiError> {
    miss_job(ctx, job, |j, _| j.state = LabJobState::Queued).await
}

/// Writes a successful result.
pub(super) async fn succeeded(
    ctx: &Ctx,
    job: &LabQueueJob,
    report: &LabReport,
) -> Result<(), ApiError> {
    match report {
        LabReport::MissReplay(r) => miss_done(ctx, job, r).await,
        LabReport::SessionReplay(r) => session_done(ctx, job, r).await,
        LabReport::Score(m) => score_done(ctx, job, m).await,
        LabReport::Drift(m) => drift_done(ctx, job, m).await,
        LabReport::Failed { .. } => Ok(()),
    }
}

async fn miss_done(ctx: &Ctx, job: &LabQueueJob, r: &ReplayReport) -> Result<(), ApiError> {
    let proposed = r.proposed.as_ref().map(|p| ProposedRoute {
        route_id: p.route_id.clone(),
        tier: p.tier.clone(),
        detail: p.detail.clone(),
        job: Some(job.id),
        approved: false,
    });
    let response = r.responses.first().cloned();
    let detail = r
        .skipped
        .first()
        .map(|s| s.reason.clone())
        .or_else(|| r.detail.clone());
    // A replay in which nothing could be sent answered nothing: it failed.
    let state = if response.is_some() {
        LabJobState::Done
    } else {
        LabJobState::Failed
    };
    miss_job(ctx, job, |j, miss_proposed| {
        j.state = state;
        j.response.clone_from(&response);
        j.provenance = Some(r.provenance.clone());
        j.detail.clone_from(&detail);
        if let Some(p) = &proposed {
            *miss_proposed = Some(p.clone());
        }
    })
    .await
}

async fn session_done(ctx: &Ctx, job: &LabQueueJob, r: &ReplayReport) -> Result<(), ApiError> {
    let LabJobSpec::SessionReplay {
        requests,
        reference,
        ..
    } = &job.spec
    else {
        return Ok(());
    };
    let now = ctx.now();
    let against = r.provenance.reference.clone();
    let decoy = |t| {
        requests
            .iter()
            .find(|q| q.transaction == t)
            .and_then(|q| q.decoy_response_sha256)
    };
    let mut transactions = Vec::new();
    let mut references = Vec::new();
    for x in &r.responses {
        let Some(t) = x.transaction else { continue };
        transactions.push(ReplayedTransaction {
            transaction: t,
            reference: against.clone(),
            comparison: x.comparison,
            reference_response_sha256: x.response_sha256,
            detail: x.detail.clone(),
        });
        if let Some(sha256) = x.response_sha256 {
            references.push(ReferenceRecord {
                transaction: t,
                reference: against.clone(),
                patched: patched(reference.as_ref()),
                captured_at: now,
                lab_replay: job.id,
                sha256,
                length: x.length,
                truncated: x.truncated,
                decoy_response_sha256: decoy(t),
                comparison: x.comparison,
                differences: x.differences.clone(),
            });
        }
    }
    for s in &r.skipped {
        let Some(t) = s.transaction else { continue };
        transactions.push(ReplayedTransaction {
            transaction: t,
            reference: against.clone(),
            comparison: Some(LabComparison::Error),
            reference_response_sha256: None,
            detail: Some(s.reason.clone()),
        });
    }
    let answered = !r.responses.is_empty();
    let mut result = session_result(job, now);
    result.status = if answered {
        LabReplayStatus::Completed
    } else {
        LabReplayStatus::Failed
    };
    result.references = vec![against];
    result.transactions = transactions;
    result.reference_misbehaved = answered.then_some(r.reference_misbehaved);
    result.detail.clone_from(&r.detail);
    result.provenance = Some(r.provenance.clone());
    session_record(ctx, job, result, references).await
}

/// The three layers a verdict needs; one the report lacks counts as not measured.
fn layers(reported: &[LayerScore]) -> Vec<LayerScore> {
    let mut out = reported.to_vec();
    for kind in LayerKind::ALL {
        if !out.iter().any(|l| l.name == kind.as_str()) {
            out.push(LayerScore {
                name: kind.as_str().to_owned(),
                state: LayerState::NotMeasured,
                value: None,
                threshold: None,
                detail: "not reported by the lab".to_owned(),
            });
        }
    }
    out
}

/// `fail` if a layer failed, `incomplete` while one is not measured, else `pass`.
pub(super) fn verdict(layers: &[LayerScore]) -> LabVerdict {
    if layers.iter().any(|l| l.state == LayerState::Failed) {
        LabVerdict::Fail
    } else if layers.iter().any(|l| l.state == LayerState::NotMeasured) {
        LabVerdict::Incomplete
    } else {
        LabVerdict::Pass
    }
}

async fn score_done(ctx: &Ctx, job: &LabQueueJob, m: &MeasureReport) -> Result<(), ApiError> {
    let LabJobSpec::Score {
        profile,
        bundle_sha256,
        ..
    } = &job.spec
    else {
        return Ok(());
    };
    let now = ctx.now();
    let layers = layers(&m.layers);
    let card = Scorecard {
        profile: profile.clone(),
        bundle_sha256: Some(*bundle_sha256),
        measured_at: now,
        verdict: verdict(&layers),
        score: m.score,
        layers,
        sets: m.sets.clone(),
        provenance: Some(m.provenance.clone()),
    };
    let diff = DiffReport {
        profile: profile.clone(),
        corpus: m
            .provenance
            .corpora
            .iter()
            .map(|c| format!("{}@{}", c.set, c.version))
            .collect::<Vec<_>>()
            .join(", "),
        reference: m.provenance.capture_ids.clone(),
        measured_at: now,
        byte_parity: m.byte_parity.clone(),
        timing_passed: None,
        probes: m.probes.clone(),
        provenance: Some(m.provenance.clone()),
    };
    let key = profile.to_string();
    upsert(
        ctx.port::<dyn Repository<Scorecard>>()?.as_ref(),
        &key,
        |_| Some(card.clone()),
    )
    .await?;
    upsert(
        ctx.port::<dyn Repository<DiffReport>>()?.as_ref(),
        &key,
        |_| Some(diff.clone()),
    )
    .await
}

async fn drift_done(ctx: &Ctx, job: &LabQueueJob, m: &MeasureReport) -> Result<(), ApiError> {
    let LabJobSpec::Drift { profile, .. } = &job.spec else {
        return Ok(());
    };
    let now = ctx.now();
    let key = profile.to_string();
    let changed_probes: Vec<String> = m
        .probes
        .iter()
        .filter(|p| !p.passed)
        .map(|p| p.probe.clone())
        .take(MAX_DRIFT_PROBES)
        .collect();
    let repo = ctx.port::<dyn Repository<DriftSummary>>()?;
    let previous = repo.get(&key).await?.map(|v| v.value);
    // The same difference is not alerted twice.
    let known = previous.as_ref().is_some_and(|p| {
        p.alert.is_some()
            && p.changed == m.byte_parity.failed
            && p.changed_probes == changed_probes
            && p.provenance.image_digest == m.provenance.image_digest
    });
    let alert = if m.byte_parity.failed == 0 {
        None
    } else if known {
        previous.and_then(|p| p.alert)
    } else {
        let id = AlertId::generate(ctx.env());
        let alert = Alert {
            id,
            title: format!(
                "Drift: {profile} differs from {} on {} of {} probes",
                m.provenance.reference, m.byte_parity.failed, m.byte_parity.total
            ),
            severity: Severity::Medium,
            status: AlertStatus::Open,
            rule: Some(DRIFT_RULE.to_owned()),
            raised_at: now,
            sessions: Vec::new(),
            decoy_id: None,
            source_ip: None,
            actor_id: None,
            assignee: None,
            acknowledged_by: None,
            acknowledged_at: None,
            closed_by: None,
            closed_at: None,
            close_reason: None,
            close_comment: None,
            case_id: None,
            suppressed_by: None,
            decoy_exposure: None,
            exposure_correlation: None,
        };
        ctx.audit(
            AuditEvent::object("alert", id)
                .after(&alert)
                .action("lab.drift.alert")
                .detail(json!({"profile": key, "job": job.id.to_string()})),
        )
        .await?;
        ctx.port::<dyn Repository<Alert>>()?
            .insert(&id.to_string(), alert)
            .await?;
        Some(id)
    };
    let summary = DriftSummary {
        profile: profile.clone(),
        checked_at: now,
        job: job.id,
        compared: m.byte_parity.total,
        changed: m.byte_parity.failed,
        changed_probes,
        provenance: m.provenance.clone(),
        alert,
    };
    upsert(repo.as_ref(), &key, |_| Some(summary.clone())).await
}
