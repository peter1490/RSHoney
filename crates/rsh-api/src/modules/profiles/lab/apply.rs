//! What a job result changes: the miss, the session's lab evidence, the scorecard and diff, the
//! drift check and its alert. A result is checked against the job first: it names only the
//! transactions of the job and only answers this job uploaded.

use std::collections::BTreeSet;
use std::sync::Arc;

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
    ByteParity, DiffReport, LabJob, LabJobState, LabVerdict, LayerScore, LayerState, Miss,
    MissStatus, ProposedRoute, Scorecard, SetScore,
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

/// A digest as the lab writes it: `sha256:` and 64 lowercase hex digits.
fn image_digest_ok(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// What a result rests on, checked against the job: the lab reference used is a name, and it
/// is the one the job asked for. `patched` and `unpatched` mean what the worker's `--label`
/// says, which only the worker knows.
fn check_provenance(job: &LabQueueJob, p: &LabProvenance) -> Result<(), ApiError> {
    let field = "report.provenance";
    for s in [&p.reference, &p.image, &p.image_digest] {
        if s.is_empty() {
            return Err(bad(field, "reference, image and image digest are required"));
        }
        short(field, s)?;
    }
    if !image_digest_ok(&p.image_digest) {
        return Err(bad(
            field,
            "the image digest is `sha256:` and 64 lowercase hex digits",
        ));
    }
    let abstract_name = |r: &str| matches!(r, "patched" | "unpatched");
    if !crate::modules::profiles::reference_ok(&p.reference) || abstract_name(&p.reference) {
        return Err(bad("report.provenance.reference", "a lab reference name"));
    }
    if let Some(asked) = job.spec.reference()
        && !abstract_name(asked)
        && asked != p.reference
    {
        return Err(bad(
            "report.provenance.reference",
            format!("the job asked for {asked}"),
        ));
    }
    if p.capture_ids.is_empty() || p.capture_ids.len() > MAX_RESPONSES {
        return Err(bad(
            field,
            "1 to 200 captures: a result names what it rests on",
        ));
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
    check_provenance(job, &r.provenance)?;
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
            return Err(bad("report.responses", "an answer this job did not upload"));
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

fn check_measure(job: &LabQueueJob, m: &MeasureReport) -> Result<(), ApiError> {
    check_provenance(job, &m.provenance)?;
    if m.layers.len() > 16 || m.sets.len() > MAX_RESPONSES {
        return Err(bad("report.layers", "too many layers or sets"));
    }
    if m.probes.len() > MAX_REPORT_PROBES {
        return Err(bad("report.probes", "at most 500"));
    }
    let ratio_ok = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
    if m.score
        .is_some_and(|v| !v.is_finite() || !(0.0..=100.0).contains(&v))
    {
        return Err(bad("report.score", "a number from 0 to 100"));
    }
    let parity = &m.byte_parity;
    if parity.passed.checked_add(parity.failed) != Some(parity.total) {
        return Err(bad("report.byte_parity", "passed plus failed is the total"));
    }
    if matches!(job.spec, LabJobSpec::Drift { .. }) && parity.total == 0 {
        return Err(bad(
            "report.byte_parity",
            "a drift check that compared no probe checked nothing",
        ));
    }
    if !ratio_ok(parity.ratio) || (parity.ratio - share(parity)).abs() > 1e-6 {
        return Err(bad("report.byte_parity.ratio", "passed / total, 0 to 1"));
    }
    if m.score.is_some() && parity.total == 0 {
        return Err(bad("report.score", "no score when no probe was compared"));
    }
    let listed = |passed: bool| m.probes.iter().filter(|p| p.passed == passed).count();
    if u64::try_from(listed(true)).map_or(true, |n| n > parity.passed)
        || u64::try_from(listed(false)).map_or(true, |n| n > parity.failed)
    {
        return Err(bad(
            "report.probes",
            "more probes than the byte counts hold",
        ));
    }
    let mut names = BTreeSet::new();
    for l in &m.layers {
        short("report.layers", &l.name)?;
        short("report.layers", &l.detail)?;
        if !names.insert(l.name.as_str()) {
            return Err(bad("report.layers", "each layer once"));
        }
        if l.value.is_some_and(|v| !v.is_finite()) || l.threshold.is_some_and(|v| !v.is_finite()) {
            return Err(bad("report.layers", "finite numbers"));
        }
    }
    check_sets(&m.sets, parity)?;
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
    short_opt("report.detail", m.detail.as_ref())
}

/// The probes of `set` that were identical: its ratio is a number of its probes.
fn identical(set: &SetScore) -> Option<u64> {
    if !set.byte_parity.is_finite() || !(0.0..=1.0).contains(&set.byte_parity) {
        return None;
    }
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let (same, probes) = (set.byte_parity * set.probes as f64, set.probes as f64);
    ((same - same.round()).abs() <= 1e-6 && same <= probes).then(|| same.round() as u64)
}

/// The probe sets of a report agree with each other and with its byte counts.
fn check_sets(sets: &[SetScore], parity: &ByteParity) -> Result<(), ApiError> {
    let (mut compared, mut same) = (0_u64, 0_u64);
    for set in sets {
        short("report.sets", &set.set)?;
        let identical = identical(set).ok_or_else(|| {
            bad(
                "report.sets",
                "a ratio from 0 to 1 of a whole number of probes",
            )
        })?;
        if set.verdict == LabVerdict::Pass && (set.probes == 0 || identical != set.probes) {
            return Err(bad(
                "report.sets",
                "a set passes when it has probes and all are identical",
            ));
        }
        if !set.held_out {
            compared = compared.saturating_add(set.probes);
            same = same.saturating_add(identical);
        }
    }
    if compared != parity.total || same != parity.passed {
        return Err(bad(
            "report.sets",
            "the sets not held out add up to byte_parity",
        ));
    }
    Ok(())
}

/// Checks a report against its job.
pub(super) fn check(job: &LabQueueJob, report: &LabReport) -> Result<(), ApiError> {
    if report.kind().is_some_and(|k| k != job.spec.kind()) {
        return Err(bad("report.kind", "the kind of the job"));
    }
    match report {
        LabReport::MissReplay(r) | LabReport::SessionReplay(r) => check_replay(job, r),
        LabReport::Score(m) | LabReport::Drift(m) => check_measure(job, m),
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
// Where results go

/// The records a job's progress is written to. A request and the queue's sweep both have them.
pub(super) struct Targets {
    misses: Arc<dyn Repository<Miss>>,
    sessions: Arc<dyn Repository<LabSessionRecord>>,
    now: Timestamp,
}

impl Targets {
    pub(super) fn new(
        misses: Arc<dyn Repository<Miss>>,
        sessions: Arc<dyn Repository<LabSessionRecord>>,
        now: Timestamp,
    ) -> Self {
        Self {
            misses,
            sessions,
            now,
        }
    }

    pub(super) fn of(ctx: &Ctx) -> Result<Self, ApiError> {
        Ok(Self::new(
            ctx.port::<dyn Repository<Miss>>()?,
            ctx.port::<dyn Repository<LabSessionRecord>>()?,
            ctx.now(),
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Misses

/// Sets the state of the job's entry on its miss, and the miss status that follows.
async fn miss_job(
    to: &Targets,
    job: &LabQueueJob,
    change: impl Fn(&mut LabJob, &mut Option<ProposedRoute>) + Send + Sync,
) -> Result<(), ApiError> {
    let LabJobSpec::MissReplay { miss, .. } = &job.spec else {
        return Ok(());
    };
    upsert(to.misses.as_ref(), &miss.to_string(), |cur| {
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
    to: &Targets,
    job: &LabQueueJob,
    result: LabReplayResult,
    references: Vec<ReferenceRecord>,
) -> Result<(), ApiError> {
    let LabJobSpec::SessionReplay { session, .. } = &job.spec else {
        return Ok(());
    };
    let session = *session;
    upsert(to.sessions.as_ref(), &session.to_string(), |cur| {
        let mut r = cur.unwrap_or(LabSessionRecord {
            session,
            replays: Vec::new(),
            references: Vec::new(),
        });
        // What is written is not replaced by a failure said later, or said again.
        if result.status != LabReplayStatus::Completed && r.replays.iter().any(|x| x.id == job.id) {
            return None;
        }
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
        worker: job.worker.clone(),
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

/// A worker took the job. Only a waiting entry starts: this may be written late, after the
/// job was cancelled.
pub(super) async fn started(to: &Targets, job: &LabQueueJob) -> Result<(), ApiError> {
    miss_job(to, job, |j, _| {
        if j.state == LabJobState::Queued {
            j.state = LabJobState::Running;
            j.worker.clone_from(&job.worker);
        }
    })
    .await
}

/// The job failed for good: said wherever its requester looks. A result already written stays.
pub(super) async fn failed(to: &Targets, job: &LabQueueJob, reason: &str) -> Result<(), ApiError> {
    miss_job(to, job, |j, _| {
        if j.state != LabJobState::Done {
            j.state = LabJobState::Failed;
            j.worker.clone_from(&job.worker);
            j.detail = Some(reason.to_owned());
        }
    })
    .await?;
    let mut result = session_result(job, to.now);
    result.detail = Some(reason.to_owned());
    session_record(to, job, result, Vec::new()).await
}

/// The job goes back to the queue. Only a running entry goes back to waiting: this may be
/// written late, after the job ended.
pub(super) async fn requeued(to: &Targets, job: &LabQueueJob) -> Result<(), ApiError> {
    miss_job(to, job, |j, _| {
        if j.state == LabJobState::Running {
            j.state = LabJobState::Queued;
        }
    })
    .await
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
    let to = Targets::of(ctx)?;
    let proposed = r.proposed.as_ref().map(|p| ProposedRoute {
        route_id: p.route_id.clone(),
        tier: p.tier.clone(),
        detail: p.detail.clone(),
        job: Some(job.id),
        worker: job.worker.clone(),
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
    miss_job(&to, job, |j, miss_proposed| {
        // A later try that answered nothing does not undo an answer.
        if j.state == LabJobState::Done && state != LabJobState::Done {
            return;
        }
        j.state = state;
        j.worker.clone_from(&job.worker);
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
    session_record(&Targets::of(ctx)?, job, result, references).await
}

/// `passed / total` (0 when nothing was compared).
fn share(p: &ByteParity) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let (passed, total) = (p.passed as f64, p.total as f64);
    if total == 0.0 { 0.0 } else { passed / total }
}

/// The `bytes` layer: it follows the byte counts, and the lab's own state can only lower it
/// (a reference with unexplained differences, a set replayed in part).
fn bytes_layer(m: &MeasureReport) -> LayerScore {
    let parity = &m.byte_parity;
    let claim = m
        .layers
        .iter()
        .find(|l| l.name == LayerKind::Bytes.as_str());
    let state = match (claim.map(|l| l.state), parity.total, parity.failed) {
        (Some(LayerState::Failed), _, _) => LayerState::Failed,
        (_, 0, _) => LayerState::NotMeasured,
        (_, _, f) if f > 0 => LayerState::Failed,
        (Some(LayerState::NotMeasured | LayerState::Waived), _, _) => LayerState::NotMeasured,
        _ => LayerState::Passed,
    };
    let detail = match claim {
        Some(l) if l.state == state && !l.detail.is_empty() => l.detail.clone(),
        _ => format!(
            "{} of {} probes byte-identical",
            parity.passed, parity.total
        ),
    };
    LayerScore {
        name: LayerKind::Bytes.as_str().to_owned(),
        state,
        value: (state != LayerState::NotMeasured).then(|| share(parity)),
        threshold: (state != LayerState::NotMeasured).then_some(1.0),
        detail,
    }
}

/// The layers of a scorecard. `bytes` is derived from the counts; the lab has no measurement
/// of timing or fingerprints yet, so no report makes them measured; a waiver is not the lab's
/// to give. Other layers (generalisation, consistency, tools, detectors) are shown as
/// reported: they can lower the verdict and cannot raise it.
fn layers(m: &MeasureReport) -> Vec<LayerScore> {
    let not_measured = |name: &str, detail: String| LayerScore {
        name: name.to_owned(),
        state: LayerState::NotMeasured,
        value: None,
        threshold: None,
        detail,
    };
    let mut out = vec![bytes_layer(m)];
    for kind in [LayerKind::Timing, LayerKind::Fingerprints] {
        let why = m
            .layers
            .iter()
            .find(|l| l.name == kind.as_str() && l.state == LayerState::NotMeasured)
            .map(|l| l.detail.clone())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "the lab has no measurement of this layer".to_owned());
        out.push(not_measured(kind.as_str(), why));
    }
    for l in &m.layers {
        if LayerKind::ALL.iter().any(|k| k.as_str() == l.name) {
            continue;
        }
        out.push(if l.state == LayerState::Waived {
            not_measured(
                &l.name,
                "the control plane takes no waiver from the lab".to_owned(),
            )
        } else {
            l.clone()
        });
    }
    out
}

/// `fail` if a layer or a probe set failed, `incomplete` while one is not measured, else
/// `pass`.
fn verdict(layers: &[LayerScore], sets: &[SetScore]) -> LabVerdict {
    if layers.iter().any(|l| l.state == LayerState::Failed)
        || sets.iter().any(|s| s.verdict == LabVerdict::Fail)
    {
        LabVerdict::Fail
    } else if layers.iter().any(|l| l.state == LayerState::NotMeasured)
        || sets.iter().any(|s| s.verdict == LabVerdict::Incomplete)
    {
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
    let layers = layers(m);
    let parity = ByteParity {
        ratio: share(&m.byte_parity),
        ..m.byte_parity.clone()
    };
    let card = Scorecard {
        profile: profile.clone(),
        bundle_sha256: Some(*bundle_sha256),
        measured_at: now,
        verdict: verdict(&layers, &m.sets),
        score: m.score,
        layers,
        sets: m.sets.clone(),
        detail: m.detail.clone(),
        provenance: Some(m.provenance.clone()),
        job: Some(job.id),
        worker: job.worker.clone(),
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
        byte_parity: parity,
        timing_passed: None,
        probes: m.probes.clone(),
        not_reported: m.omitted,
        detail: m.detail.clone(),
        provenance: Some(m.provenance.clone()),
        job: Some(job.id),
        worker: job.worker.clone(),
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
    let alerts = ctx.port::<dyn Repository<Alert>>()?;
    // A report applied again raises nothing again: the alert is named after its job.
    let id: AlertId = job.id.cast();
    let alert = if m.byte_parity.failed == 0 {
        None
    } else if known {
        previous.and_then(|p| p.alert)
    } else if alerts.get(&id.to_string()).await?.is_some() {
        Some(id)
    } else {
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
            sessions_total: None,
            sessions_cut: None,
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
        match alerts.insert(&id.to_string(), alert).await {
            Ok(_) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(e.into()),
        }
        Some(id)
    };
    let summary = DriftSummary {
        profile: profile.clone(),
        checked_at: now,
        job: job.id,
        worker: job.worker.clone(),
        compared: m.byte_parity.total,
        changed: m.byte_parity.failed,
        changed_probes,
        not_reported: m.omitted,
        detail: m.detail.clone(),
        provenance: m.provenance.clone(),
        alert,
    };
    upsert(repo.as_ref(), &key, |_| Some(summary.clone())).await
}
