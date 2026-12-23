//! Back-tests of alert rules as background jobs over the stored events.
//!
//! The request records a queued job and a [`BacktestRun`]; a [`BacktestScheduler`] claims the
//! run with a lease, streams the events of the window from a [`BacktestSource`] through
//! `rsh-alert`'s own replay (the engine that evaluates the rule live), and writes what the rule
//! would have done, with what was read and what was not, to the job.
//!
//! What a result does **not** cover is part of the result (`caveats`): the documents the alert
//! stage derives at detection time (sessions, findings, links, its `rshoney.source` block) are
//! not stored events, and the engine's mutes, maintenance windows and suppression lists are not
//! applied. Fields the rule reads that none of the events carried are listed by name. An
//! absence rule is judged up to the last event read, not to the end of the window.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as _;
use rsh_alert::path::FieldPath;
use rsh_alert::{BacktestOptions, EngineConfig, EvalCtx, RulePack};
use rsh_base::BoxFuture;
use rsh_core::{SessionId, Timestamp};
use rsh_store::events::{EventStore, ExportQuery, Order, TimeRange};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::jobs::{
    BacktestRequest, BacktestSummary, DetectionJob, DraftTestRequest, DraftTestResult, JobState,
    MemoryRuleTester, Progress, RuleTester,
};
use super::rules::AlertRule;
use crate::modules::sessions::marks;
use crate::app::AppState;
use crate::ids::DetectionJobId;
use crate::store::{Repository, StoreError};

/// Most events one back-test reads.
pub const MAX_EVENTS: u64 = 100_000;
/// Most runs looked at (the repository holds no more).
const MAX_RUNS: usize = 1_000;
/// Attempts at one run before its job fails.
pub const MAX_ATTEMPTS: u32 = 3;
/// How long a claim lasts; also the pause before a failed run is tried again.
pub const LEASE: Duration = Duration::from_secs(900);
/// Documents in flight between the reader and the engine.
const IN_FLIGHT: usize = 256;

/// A back-test waiting for, or held by, a scheduler.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BacktestRun {
    /// The job it answers.
    pub job: DetectionJobId,
    /// The rule as it was when the back-test was asked for.
    pub rule: AlertRule,
    /// Window start (inclusive).
    pub from: Timestamp,
    /// Window end (exclusive).
    pub to: Timestamp,
    /// Nobody else works on the run before this.
    pub lease_until: Option<Timestamp>,
    /// Times it was claimed.
    pub attempts: u32,
}

impl BacktestRun {
    /// The queued run of `req`.
    pub fn of(req: &BacktestRequest) -> Self {
        Self {
            job: req.job,
            rule: req.rule.clone(),
            from: req.from,
            to: req.to,
            lease_until: None,
            attempts: 0,
        }
    }
}

/// What reading a window gave.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// Events sent on.
    pub events: u64,
    /// Stored rows that could not be parsed.
    pub unreadable: u64,
    /// Time of the first event sent.
    pub first: Option<Timestamp>,
    /// Time of the last event sent.
    pub last: Option<Timestamp>,
    /// The window holds more than was read.
    pub truncated: bool,
}

/// Where the recorded events of a back-test come from.
pub trait BacktestSource: Send + Sync + 'static {
    /// Sends the documents of the events in `[from, to)`, oldest first, at most `max`, to
    /// `sink`. A closed `sink` ends the reading.
    fn read(
        &self,
        from: Timestamp,
        to: Timestamp,
        max: u64,
        sink: mpsc::Sender<Value>,
    ) -> BoxFuture<'_, Result<Scan, String>>;
}

/// The events store as a [`BacktestSource`].
pub struct EventStoreSource {
    events: Arc<dyn EventStore>,
}

impl EventStoreSource {
    /// Reads from `events`.
    pub fn new(events: Arc<dyn EventStore>) -> Self {
        Self { events }
    }
}

impl BacktestSource for EventStoreSource {
    fn read(
        &self,
        from: Timestamp,
        to: Timestamp,
        max: u64,
        sink: mpsc::Sender<Value>,
    ) -> BoxFuture<'_, Result<Scan, String>> {
        Box::pin(async move {
            let query = ExportQuery {
                range: TimeRange::new(from, to),
                filter: Default::default(),
                columns: Some(vec!["event_json".to_owned()]),
                order: Order::OldestFirst,
            };
            let mut scan = Scan::default();
            let mut rows = self
                .events
                .export(&query)
                .await
                .map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().await {
                let row = match row {
                    Ok(r) => r,
                    // The store's own row cap: what was read so far stands.
                    Err(rsh_store::StoreError::LimitExceeded { .. }) => {
                        scan.truncated = true;
                        break;
                    }
                    Err(e) => return Err(e.to_string()),
                };
                if scan.events.saturating_add(scan.unreadable) >= max {
                    scan.truncated = true;
                    break;
                }
                // A rule under test is not a way to read a statement that holds a credential.
                let doc = row
                    .event()
                    .ok()
                    .and_then(|mut e| {
                        marks::without_marked_text(&mut e);
                        serde_json::to_value(e).ok()
                    })
                    .filter(Value::is_object);
                let Some(mut doc) = doc else {
                    scan.unreadable = scan.unreadable.saturating_add(1);
                    continue;
                };
                replace_controls(&mut doc);
                if sink.send(doc).await.is_err() {
                    break;
                }
                scan.events = scan.events.saturating_add(1);
                scan.first.get_or_insert(row.timestamp);
                scan.last = Some(row.timestamp);
            }
            Ok(scan)
        })
    }
}

/// As the alert stage does before evaluating: C0 control characters (but tab, line feed and
/// carriage return) and DEL in strings become U+FFFD, so that no value holds the separators
/// the engine joins keys with.
fn replace_controls(doc: &mut Value) {
    let unsafe_char = |c: char| (c < ' ' && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{7f}';
    let mut stack = vec![doc];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => {
                if s.chars().any(unsafe_char) {
                    *s = s
                        .chars()
                        .map(|c| if unsafe_char(c) { '\u{fffd}' } else { c })
                        .collect();
                }
            }
            Value::Array(a) => stack.extend(a.iter_mut()),
            Value::Object(m) => stack.extend(m.values_mut()),
            _ => {}
        }
    }
}

/// The [`RuleTester`] of a deployment over its stores: drafts are tested at once on the stored
/// sessions, back-tests are left to the [`BacktestScheduler`].
pub struct QueuedRuleTester {
    drafts: MemoryRuleTester,
}

impl QueuedRuleTester {
    /// Drafts are tested over `drafts`.
    pub fn new(drafts: MemoryRuleTester) -> Self {
        Self { drafts }
    }
}

impl RuleTester for QueuedRuleTester {
    fn test_draft<'a>(
        &'a self,
        req: &'a DraftTestRequest,
    ) -> BoxFuture<'a, Result<Progress<DraftTestResult>, String>> {
        self.drafts.test_draft(req)
    }

    fn backtest<'a>(
        &'a self,
        _req: &'a BacktestRequest,
    ) -> BoxFuture<'a, Result<Progress<BacktestSummary>, String>> {
        Box::pin(async { Ok(Progress::Pending) })
    }
}

/// Why a back-test gave no result.
enum Failure {
    /// Another attempt could succeed; the text is logged, never shown.
    Transient(String),
    /// No attempt will succeed; the text is the job's `failure`.
    Final(String),
}

/// Replays the window of `run` through the alert engine.
async fn evaluate(
    source: Arc<dyn BacktestSource>,
    run: &BacktestRun,
    max: u64,
) -> Result<BacktestSummary, Failure> {
    let rule = serde_json::to_value(&run.rule)
        .map_err(|e| Failure::Final(format!("the rule does not serialise: {e}")))?;
    let pack = RulePack::from_value(&json!({
        "format": rsh_alert::rule::FORMAT_VERSION,
        "pack": "api.backtest",
        "version": 1,
        "rules": [rule],
    }))
    .map_err(|e| {
        Failure::Final(crate::error::clip(
            &format!("the alert engine does not accept the rule: {e}"),
            500,
        ))
    })?;

    let (tx, mut rx) = mpsc::channel::<Value>(IN_FLIGHT);
    let replay = tokio::task::spawn_blocking(move || {
        let Some(rule) = pack.rules.first() else {
            return Err("the pack holds no rule".to_owned());
        };
        // No mute, maintenance window, suppression list or destination: the result says what
        // the rule itself would fire on.
        let config = EngineConfig {
            suppression_lists: Vec::new(),
            destinations: Vec::new(),
            ..EngineConfig::default()
        };
        let mut absent: Vec<(String, FieldPath)> = rule
            .fields()
            .into_iter()
            .filter_map(|f| FieldPath::parse(&f).ok().map(|p| (f, p)))
            .collect();
        let mut sessions: HashSet<SessionId> = HashSet::new();
        let mut samples: Vec<SessionId> = Vec::new();
        let docs = std::iter::from_fn(|| {
            let doc = rx.blocking_recv()?;
            absent.retain(|(_, p)| p.first(&doc).is_none());
            if let Some(when) = &rule.when {
                let mut eval = EvalCtx::default();
                if let Some(t) = doc
                    .get("@timestamp")
                    .and_then(Value::as_str)
                    .and_then(rsh_alert::Timestamp::parse_rfc3339)
                {
                    eval.event_time = t;
                }
                if when.eval(&doc, &eval)
                    && let Some(id) = doc
                        .pointer("/rshoney/session/id")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<SessionId>().ok())
                    && sessions.insert(id)
                    && samples.len() < 10
                {
                    samples.push(id);
                }
            }
            Some(doc)
        });
        let report =
            rsh_alert::backtest::backtest(&pack, &config, docs, &BacktestOptions::default())
                .map_err(|e| e.to_string());
        let absent: Vec<String> = absent.into_iter().map(|(name, _)| name).collect();
        let unfiltered = rule.when.is_none();
        report.map(|r| (r, sessions.len() as u64, samples, absent, unfiltered))
    });
    // The reader stops when the replay drops its end.
    let (scan, replayed) = tokio::join!(source.read(run.from, run.to, max, tx), replay);
    let scan = scan.map_err(Failure::Transient)?;
    let (report, sessions_matched, samples, absent, unfiltered) = replayed
        .map_err(|e| Failure::Transient(format!("the replay stopped: {e}")))?
        .map_err(|e| Failure::Final(crate::error::clip(&e, 500)))?;
    let Some(rule) = report.rules.first() else {
        return Err(Failure::Final("the engine reported no rule".to_owned()));
    };

    let mut caveats = vec![
        "Stored events only: the documents the alert stage derives at detection time \
         (sessions, findings, links, source classification) were not evaluated."
            .to_owned(),
        "No mute, maintenance window or suppression list was applied.".to_owned(),
    ];
    if scan.events == 0 {
        caveats.push("The window holds no stored event.".to_owned());
    }
    if scan.truncated {
        caveats.push(format!(
            "The window holds more events than were read; only its first {} were.",
            scan.events
        ));
    }
    if unfiltered {
        caveats.push("The rule has no `when` filter: sessions are not listed.".to_owned());
    }
    if run.rule.absence.is_some() {
        // The replay's clock stops with its last event (`rsh-alert` has no end time to run
        // to), so a silence that only the end of the window would close is not fired.
        caveats.push(
            "This rule fires on silence, which was judged only up to the last event read: \
             nothing that went quiet after it, up to the end of the window, is counted."
                .to_owned(),
        );
    }
    let absent_fields = if scan.events == 0 { Vec::new() } else { absent };
    if !absent_fields.is_empty() {
        caveats.push(
            "No event read carries the fields listed in `absent_fields`: conditions on them \
             could not be judged."
                .to_owned(),
        );
    }
    Ok(BacktestSummary {
        events_scanned: scan.events,
        matches: rule.matched,
        sessions_matched,
        samples,
        approximate: false,
        truncated: scan.truncated,
        from: Some(run.from),
        to: Some(run.to),
        first_event: scan.first,
        last_event: scan.last,
        unreadable: scan.unreadable,
        firings: Some(rule.firings),
        alerts_opened: Some(rule.alerts_opened),
        absent_fields,
        caveats,
    })
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// Jobs finished, with a result or a final failure.
    pub finished: usize,
    /// Attempts that failed and will be made again.
    pub failed: usize,
}

struct Ports {
    runs: Arc<dyn Repository<BacktestRun>>,
    jobs: Arc<dyn Repository<DetectionJob>>,
    source: Arc<dyn BacktestSource>,
}

/// Runs queued back-tests, one at a time. Any number of processes may run it over the same
/// stores.
#[derive(Debug)]
pub struct BacktestScheduler {
    /// Most events one back-test reads.
    pub max_events: u64,
}

impl Default for BacktestScheduler {
    fn default() -> Self {
        Self {
            max_events: MAX_EVENTS,
        }
    }
}

impl BacktestScheduler {
    /// Looks for queued back-tests every `every`, until `stop` resolves.
    pub async fn run(
        self,
        state: AppState,
        every: Duration,
        stop: impl std::future::Future<Output = ()> + Send,
    ) {
        let work = async {
            loop {
                self.run_once(&state).await;
                tokio::time::sleep(every).await;
            }
        };
        tokio::select! {
            () = stop => {}
            () = work => {}
        }
    }

    /// Works through what is queued and not held by another.
    pub async fn run_once(&self, state: &AppState) -> Pass {
        let mut pass = Pass::default();
        let (Some(runs), Some(jobs), Some(source)) = (
            state.port::<dyn Repository<BacktestRun>>(),
            state.port::<dyn Repository<DetectionJob>>(),
            state.port::<dyn BacktestSource>(),
        ) else {
            return pass;
        };
        let ports = Ports { runs, jobs, source };
        let mut queued = match ports.runs.scan(MAX_RUNS).await {
            Ok(q) => q,
            Err(e) => {
                tracing::warn!(error = %e, "queued back-tests cannot be read");
                return pass;
            }
        };
        // Oldest first: job identifiers are UUIDv7.
        queued.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, v) in queued {
            match self.one(state, &ports, &key, v.revision, v.value).await {
                Ok(true) => pass.finished += 1,
                Ok(false) => {}
                Err(e) => {
                    pass.failed += 1;
                    tracing::warn!(job = %key, error = %e, "back-test not finished");
                }
            }
        }
        pass
    }

    async fn one(
        &self,
        state: &AppState,
        ports: &Ports,
        key: &str,
        revision: u64,
        mut run: BacktestRun,
    ) -> Result<bool, String> {
        let now = state.now();
        if run.lease_until.is_some_and(|l| l > now) {
            return Ok(false);
        }
        let spent = run.attempts >= MAX_ATTEMPTS;
        run.lease_until = now.checked_add(LEASE);
        run.attempts = run.attempts.saturating_add(1);
        let held = match ports.runs.update(key, revision, run).await {
            Ok(v) => v,
            Err(StoreError::Conflict { .. } | StoreError::NotFound) => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        let run = held.value;
        let outcome = if spent {
            Err(Failure::Final(format!(
                "the back-test was given up after {MAX_ATTEMPTS} attempts"
            )))
        } else {
            if !set_job(ports, key, |job| job.state = JobState::Running).await? {
                drop_run(ports, key, held.revision).await?;
                return Ok(false);
            }
            evaluate(ports.source.clone(), &run, self.max_events).await
        };
        match outcome {
            Ok(summary) => {
                set_job(ports, key, |job| {
                    job.state = JobState::Succeeded;
                    job.finished_at = Some(state.now());
                    job.backtest = Some(summary);
                    job.failure = None;
                })
                .await?;
            }
            Err(Failure::Final(why)) => {
                set_job(ports, key, |job| {
                    job.state = JobState::Failed;
                    job.finished_at = Some(state.now());
                    job.failure = Some(why);
                })
                .await?;
            }
            Err(Failure::Transient(why)) => {
                if run.attempts < MAX_ATTEMPTS {
                    set_job(ports, key, |job| job.state = JobState::Queued).await?;
                    return Err(why);
                }
                set_job(ports, key, |job| {
                    job.state = JobState::Failed;
                    job.finished_at = Some(state.now());
                    job.failure = Some("the stored events could not be read".to_owned());
                })
                .await?;
                tracing::error!(job = %key, error = %why, "back-test given up");
            }
        }
        drop_run(ports, key, held.revision).await?;
        Ok(true)
    }
}

/// Changes the job of a run; `false` when there is none.
async fn set_job(
    ports: &Ports,
    key: &str,
    change: impl FnOnce(&mut DetectionJob),
) -> Result<bool, String> {
    let Some(v) = ports.jobs.get(key).await.map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    let mut job = v.value;
    change(&mut job);
    match ports.jobs.update(key, v.revision, job).await {
        Ok(_) => Ok(true),
        Err(e) => Err(e.to_string()),
    }
}

async fn drop_run(ports: &Ports, key: &str, revision: u64) -> Result<(), String> {
    match ports.runs.delete(key, revision).await {
        Ok(()) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
