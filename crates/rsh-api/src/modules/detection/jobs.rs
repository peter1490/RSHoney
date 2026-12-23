//! Long-running detection work: draft tests against stored traffic, alert-rule back-tests and
//! exports to the rule repository. Each one is a job record; the work itself is done through
//! a port ([`RuleTester`], [`RuleRepository`]) that either finishes at once (in-memory
//! implementations) or later (workers update the job record through `Repository<DetectionJob>`).

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use parking_lot::Mutex;
use rsh_base::BoxFuture;
use rsh_core::{SessionId, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::modules::sessions::marks;
use crate::app::{ApiPath, Ctx};
use crate::error::ApiError;
use crate::ids::{DetectionJobId, RuleDraftId};
use crate::list::ListQuery;
use crate::macros::api_enum;
use crate::modules::sessions::model::{SessionRecord, SessionStore, session_fields};
use crate::store::{Repository, Versioned};

use super::drafts::{DraftFormat, DraftSpec, session_matches};
use super::rules::{AlertRule, BacktestEval};

api_enum! {
    /// What a job does.
    pub enum JobKind {
        /// Test a drafted rule against stored traffic.
        DraftTest => "draft_test",
        /// Export a tested draft to the rule repository.
        DraftExport => "draft_export",
        /// Back-test an alert rule over recorded events.
        RuleBacktest => "rule_backtest",
    }
}

api_enum! {
    /// State of a job.
    pub enum JobState {
        /// Waiting for a worker.
        Queued => "queued",
        /// Being worked on.
        Running => "running",
        /// Finished with a result.
        Succeeded => "succeeded",
        /// Finished without a result (`failure` says why).
        Failed => "failed",
    }
}

/// Outcome of a draft test: true positives on the source cluster, false positives elsewhere.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DraftTestResult {
    /// Sessions examined.
    pub sessions_scanned: u64,
    /// Sessions of the source cluster (the draft's session and cluster).
    pub cluster_size: u64,
    /// Cluster sessions the rule matches.
    pub true_positives: u64,
    /// Other sessions the rule matches.
    pub false_positives: u64,
    /// Up to ten false-positive sessions.
    #[serde(default)]
    pub false_positive_samples: Vec<SessionId>,
    /// The scan stopped at its limit; counts are lower bounds.
    pub truncated: bool,
    /// At least one true positive and no false positive.
    pub passed: bool,
}

/// Outcome of an alert-rule back-test.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BacktestSummary {
    /// Events examined.
    pub events_scanned: u64,
    /// Events matching the rule's `when`.
    pub matches: u64,
    /// Sessions with at least one matching event.
    pub sessions_matched: u64,
    /// Up to ten matching sessions.
    #[serde(default)]
    pub samples: Vec<SessionId>,
    /// Only `when` was evaluated (stateful kinds, or operators the evaluator does not know).
    pub approximate: bool,
    /// The scan stopped at its limit.
    pub truncated: bool,
    /// Start of the window that was asked for (inclusive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Timestamp>,
    /// End of the window that was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Timestamp>,
    /// Time of the first event read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_event: Option<Timestamp>,
    /// Time of the last event read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event: Option<Timestamp>,
    /// Stored events that could not be parsed, and so were not evaluated.
    #[serde(default)]
    pub unreadable: u64,
    /// Times the rule would have fired; absent when only `when` was evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firings: Option<u64>,
    /// Alerts it would have opened; absent when only `when` was evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts_opened: Option<u64>,
    /// Fields the rule reads that none of the events read carries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub absent_fields: Vec<String>,
    /// What the result does not cover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<String>,
}

/// Where an exported rule went.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExportReceipt {
    /// Location in the rule repository (path or URL).
    pub location: String,
    /// Repository revision (commit) holding the rule.
    pub revision: String,
    /// SHA-256 of the exported text.
    pub sha256: Sha256Digest,
}

/// A job record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DetectionJob {
    /// Identifier.
    pub id: DetectionJobId,
    /// Kind.
    pub kind: JobKind,
    /// Draft or rule identifier.
    pub object_id: String,
    /// Revision of the object's definition the job works on.
    pub object_revision: u64,
    /// State.
    pub state: JobState,
    /// Submission time.
    pub submitted_at: Timestamp,
    /// Who submitted it.
    pub submitted_by: String,
    /// End time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Draft test result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<DraftTestResult>,
    /// Back-test result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backtest: Option<BacktestSummary>,
    /// Export result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<ExportReceipt>,
    /// Why it failed (curated text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// A job as served.
#[derive(Serialize, JsonSchema)]
pub struct JobView {
    /// The job.
    #[serde(flatten)]
    pub job: DetectionJob,
    /// Where to read it again.
    pub href: String,
}

impl JobView {
    /// The view of a job.
    pub fn of(job: DetectionJob) -> Self {
        Self {
            href: format!("/api/v1/detection/jobs/{}", job.id),
            job,
        }
    }
}

/// What a port answers: a result now, or later (the worker updates the job record).
#[derive(Clone, Debug, PartialEq)]
pub enum Progress<T> {
    /// Finished.
    Done(T),
    /// Accepted; the result will be written to the job record.
    Pending,
}

/// A draft to test.
#[derive(Clone, Debug, Serialize)]
pub struct DraftTestRequest {
    /// Job.
    pub job: DetectionJobId,
    /// Draft.
    pub draft: RuleDraftId,
    /// Definition revision.
    pub revision: u64,
    /// The structured draft.
    pub spec: DraftSpec,
    /// The rendered rule.
    pub rendered: String,
}

/// An alert rule to back-test.
#[derive(Clone, Debug, Serialize)]
pub struct BacktestRequest {
    /// Job.
    pub job: DetectionJobId,
    /// The rule (rsh-alert format).
    pub rule: AlertRule,
    /// Window start.
    pub from: Timestamp,
    /// Window end.
    pub to: Timestamp,
}

/// Tests drafts and back-tests alert rules against stored traffic.
///
/// Production: drafts run in the detection-content worker (Sigma through the event store,
/// Suricata over stored captures, YARA over stored bodies); alert rules run through
/// `rsh_alert::backtest_ndjson` over an event stream exported from `rsh-store`.
pub trait RuleTester: Send + Sync + 'static {
    /// Tests a draft.
    fn test_draft<'a>(
        &'a self,
        req: &'a DraftTestRequest,
    ) -> BoxFuture<'a, Result<Progress<DraftTestResult>, String>>;
    /// Back-tests an alert rule.
    fn backtest<'a>(
        &'a self,
        req: &'a BacktestRequest,
    ) -> BoxFuture<'a, Result<Progress<BacktestSummary>, String>>;
}

/// A rule to write to the rule repository.
#[derive(Clone, Debug, Serialize)]
pub struct ExportRequest {
    /// Job.
    pub job: DetectionJobId,
    /// Draft.
    pub draft: RuleDraftId,
    /// Format.
    pub format: DraftFormat,
    /// Path in the repository (`sigma/rdr_….yml`).
    pub path: String,
    /// Rule text, exactly.
    pub content: String,
    /// SHA-256 of `content`.
    pub sha256: Sha256Digest,
    /// Who exported it.
    pub requested_by: String,
}

/// The rule repository (a Git repository the SOC's tooling deploys from).
pub trait RuleRepository: Send + Sync + 'static {
    /// Writes a rule.
    fn export<'a>(
        &'a self,
        req: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<Progress<ExportReceipt>, String>>;
}

/// In-memory [`RuleRepository`]: keeps the files (bounded).
#[derive(Default)]
pub struct MemoryRuleRepository {
    /// Exported files, in order.
    pub files: Mutex<Vec<ExportRequest>>,
}

impl RuleRepository for MemoryRuleRepository {
    fn export<'a>(
        &'a self,
        req: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<Progress<ExportReceipt>, String>> {
        Box::pin(async move {
            let mut files = self.files.lock();
            if files.len() >= 10_000 {
                return Err("repository full".into());
            }
            files.push(req.clone());
            Ok(Progress::Done(ExportReceipt {
                location: format!("memory://rules/{}", req.path),
                revision: format!("mem-{}", files.len()),
                sha256: req.sha256,
            }))
        })
    }
}

/// In-memory [`RuleTester`] over the session store: drafts are evaluated on session fields and
/// transactions, alert rules by their `when` condition on each stored event.
pub struct MemoryRuleTester {
    sessions: Arc<dyn SessionStore>,
    /// Most sessions examined.
    pub max_sessions: usize,
    /// Most transactions examined per session.
    pub max_transactions: usize,
}

impl MemoryRuleTester {
    /// A tester over `sessions`.
    pub fn new(sessions: Arc<dyn SessionStore>) -> Self {
        Self {
            sessions,
            max_sessions: 5_000,
            max_transactions: 200,
        }
    }

    async fn records(&self) -> Result<(Vec<SessionRecord>, bool), String> {
        let q = ListQuery::all(session_fields(), self.max_sessions);
        let page = self.sessions.search(&q).await.map_err(|e| e.to_string())?;
        let truncated = page.next.is_some();
        let mut out = Vec::with_capacity(page.items.len());
        for s in page.items {
            if let Some((mut r, _)) = self
                .sessions
                .get(s.id, self.max_transactions)
                .await
                .map_err(|e| e.to_string())?
            {
                // A rule under test is not a way to read a statement that holds a
                // credential.
                for t in &mut r.transactions {
                    marks::without_marked_text(&mut t.event);
                }
                out.push(r);
            }
        }
        Ok((out, truncated))
    }
}

impl RuleTester for MemoryRuleTester {
    fn test_draft<'a>(
        &'a self,
        req: &'a DraftTestRequest,
    ) -> BoxFuture<'a, Result<Progress<DraftTestResult>, String>> {
        Box::pin(async move {
            let (records, truncated) = self.records().await?;
            let mut cluster: Vec<SessionId> = req.spec.source.cluster.clone();
            cluster.extend(req.spec.source.session);
            let mut r = DraftTestResult {
                sessions_scanned: records.len() as u64,
                cluster_size: cluster.len() as u64,
                true_positives: 0,
                false_positives: 0,
                false_positive_samples: Vec::new(),
                truncated,
                passed: false,
            };
            for rec in &records {
                if !session_matches(&req.spec, rec) {
                    continue;
                }
                if cluster.contains(&rec.summary.id) {
                    r.true_positives += 1;
                } else {
                    r.false_positives += 1;
                    if r.false_positive_samples.len() < 10 {
                        r.false_positive_samples.push(rec.summary.id);
                    }
                }
            }
            r.passed = r.true_positives > 0 && r.false_positives == 0;
            Ok(Progress::Done(r))
        })
    }

    fn backtest<'a>(
        &'a self,
        req: &'a BacktestRequest,
    ) -> BoxFuture<'a, Result<Progress<BacktestSummary>, String>> {
        Box::pin(async move {
            let (records, truncated) = self.records().await?;
            let eval = BacktestEval::of(&req.rule);
            let mut s = BacktestSummary {
                events_scanned: 0,
                matches: 0,
                sessions_matched: 0,
                samples: Vec::new(),
                approximate: eval.approximate(),
                truncated,
                from: Some(req.from),
                to: Some(req.to),
                first_event: None,
                last_event: None,
                unreadable: 0,
                firings: None,
                alerts_opened: None,
                absent_fields: Vec::new(),
                caveats: vec![format!(
                    "Development tester: only the rule's `when` was evaluated, over at most {} \
                     sessions held in memory.",
                    self.max_sessions
                )],
            };
            for rec in &records {
                let mut hit = false;
                for t in &rec.transactions {
                    if t.at < req.from || t.at > req.to {
                        continue;
                    }
                    s.events_scanned += 1;
                    s.first_event = Some(s.first_event.map_or(t.at, |f| f.min(t.at)));
                    s.last_event = Some(s.last_event.map_or(t.at, |l| l.max(t.at)));
                    let doc = serde_json::to_value(&t.event).unwrap_or(Value::Null);
                    if eval.matches(&doc) {
                        s.matches += 1;
                        hit = true;
                    }
                }
                if hit {
                    s.sessions_matched += 1;
                    if s.samples.len() < 10 {
                        s.samples.push(rec.summary.id);
                    }
                }
            }
            s.approximate |= eval.approximate();
            Ok(Progress::Done(s))
        })
    }
}

/// The job repository.
pub fn jobs(ctx: &Ctx) -> Result<Arc<dyn Repository<DetectionJob>>, ApiError> {
    ctx.port::<dyn Repository<DetectionJob>>()
}

/// A new queued job.
pub fn new_job(ctx: &Ctx, kind: JobKind, object_id: &str, revision: u64) -> DetectionJob {
    DetectionJob {
        id: DetectionJobId::generate(ctx.env()),
        kind,
        object_id: object_id.to_owned(),
        object_revision: revision,
        state: JobState::Queued,
        submitted_at: ctx.now(),
        submitted_by: ctx.principal().id.clone(),
        finished_at: None,
        test: None,
        backtest: None,
        export: None,
        failure: None,
    }
}

/// Stores a job; `Done` results finish it at once.
pub async fn store_job(
    ctx: &Ctx,
    mut job: DetectionJob,
    finished: bool,
) -> Result<Versioned<DetectionJob>, ApiError> {
    if finished {
        job.state = JobState::Succeeded;
        job.finished_at = Some(ctx.now());
    }
    Ok(jobs(ctx)?.insert(&job.id.to_string(), job).await?)
}

/// Answers `202` with the job.
pub fn accepted(job: DetectionJob) -> Response {
    (StatusCode::ACCEPTED, axum::Json(JobView::of(job))).into_response()
}

pub(super) async fn get_job(
    ctx: Ctx,
    ApiPath(id): ApiPath<DetectionJobId>,
) -> Result<axum::Json<JobView>, ApiError> {
    let v = jobs(&ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("job"))?;
    Ok(axum::Json(JobView::of(v.value)))
}
