//! Runs the report schedules. Any number of API processes may run it over the same stores:
//!
//! * **One run per due time.** A run is claimed by creating its record, keyed by the schedule
//!   and the time it was due, with a lease. Only the creator generates the report; if it dies,
//!   another takes the run over when the lease ends, with the same report identifier.
//! * **Missed runs are not backfilled.** After an outage a schedule produces one report, for
//!   the time it was due, and then waits for its next time.
//! * **Announced when rendered.** The recipients are told through the notification receiver
//!   and subscriptions of `report.ready` once the report is ready. Announcing is at least once,
//!   with the same delivery identifier. The record of the run goes away afterwards.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::{Report, ReportFormat, ReportKind, ReportPeriod, ReportSchedule};
use super::render::{RenderState, ReportOutput, ReportRenderer, next_run};
use super::{Order, default_span, produce};
use crate::app::{AppState, Ctx};
use crate::authz::Permission;
use crate::ids::{ReportId, ReportScheduleId, WebhookId};
use crate::modules::detection::webhooks::{WebhookEvent, notify};
use crate::store::{Repository, StoreError, Versioned};

/// Most schedules looked at (the repository holds no more).
const MAX_SCHEDULES: usize = 1_000;
/// Most runs in flight that are looked at.
const MAX_RUNS: usize = 10_000;
/// Attempts at generating or announcing one run before it is given up.
pub const MAX_ATTEMPTS: u32 = 5;
/// How long a claim lasts; also the pause before a failed step is tried again.
pub const LEASE: Duration = Duration::from_secs(600);

/// Runs the report schedules: without one, a schedule would be stored and never produce a
/// report.
pub trait ScheduleRunner: Send + Sync + 'static {}

/// The development and test [`ScheduleRunner`]: it runs nothing.
#[derive(Default)]
pub struct MemoryScheduleRunner;

impl ScheduleRunner for MemoryScheduleRunner {}

/// What a `report.ready` delivery says. The report itself is read through the API.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportEventPayload {
    /// Event name.
    pub event: WebhookEvent,
    /// Time.
    pub at: Timestamp,
    /// The report (`GET /api/v1/reports/{id}`).
    pub report_id: ReportId,
    /// Schedule that produced it.
    pub schedule_id: ReportScheduleId,
    /// Kind.
    pub kind: ReportKind,
    /// Title; absent when the report keeps internals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Period covered.
    pub period: ReportPeriod,
    /// Format.
    pub format: ReportFormat,
    /// Who should receive it: principals of the organisation.
    pub recipients: Vec<String>,
    /// The rendered file (`GET /api/v1/objects/{sha256}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<ReportOutput>,
}

/// Tells the recipients of a scheduled report that it is ready.
pub trait ReportNotifier: Send + Sync + 'static {
    /// Queues the notification; the same report queued twice is delivered once while the first
    /// is still queued.
    fn report_ready(&self, payload: ReportEventPayload) -> BoxFuture<'_, Result<(), String>>;
}

/// The development and test [`ReportNotifier`]: it keeps what it was given.
#[derive(Default)]
pub struct MemoryReportNotifier {
    sent: parking_lot::Mutex<Vec<ReportEventPayload>>,
    failing: std::sync::atomic::AtomicBool,
}

impl MemoryReportNotifier {
    /// Most notifications kept.
    const KEPT: usize = 1_000;

    /// What was given so far.
    pub fn sent(&self) -> Vec<ReportEventPayload> {
        self.sent.lock().clone()
    }

    /// Makes every call fail.
    pub fn set_failing(&self, failing: bool) {
        self.failing
            .store(failing, std::sync::atomic::Ordering::SeqCst);
    }
}

impl ReportNotifier for MemoryReportNotifier {
    fn report_ready(&self, payload: ReportEventPayload) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("the notification receiver is down".to_owned());
            }
            let mut sent = self.sent.lock();
            if sent.len() >= Self::KEPT {
                sent.remove(0);
            }
            sent.push(payload);
            Ok(())
        })
    }
}

/// Where a run stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// The report is being generated.
    Claimed,
    /// Generated; waiting for the renderer, then for the announcement.
    Rendering,
}

/// One run of a schedule, while it is in flight.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReportRun {
    /// Schedule.
    pub schedule_id: ReportScheduleId,
    /// The time it was due.
    pub due: Timestamp,
    /// Its report.
    pub report_id: ReportId,
    /// Nobody else works on the run before this.
    pub lease_until: Option<Timestamp>,
    /// Attempts at the current step.
    pub attempts: u32,
    /// Step.
    pub state: RunState,
    /// Who is told, as the schedule said when it ran.
    pub recipients: Vec<String>,
    /// The notification receiver has the announcement.
    #[serde(default)]
    pub operators_told: bool,
    /// The subscriptions that have it: a later attempt leaves them out.
    #[serde(default)]
    pub told: Vec<WebhookId>,
}

impl ReportRun {
    fn leased(&self, now: Timestamp) -> bool {
        self.lease_until.is_some_and(|l| l > now)
    }
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// Reports generated.
    pub generated: usize,
    /// Reports announced.
    pub announced: usize,
    /// Steps that failed and will be tried again, or were given up.
    pub failed: usize,
}

struct Ports {
    schedules: Arc<dyn Repository<ReportSchedule>>,
    runs: Arc<dyn Repository<ReportRun>>,
    reports: Arc<dyn Repository<Report>>,
    renderer: Arc<dyn ReportRenderer>,
}

impl Ports {
    fn of(state: &AppState) -> Option<Self> {
        Some(Self {
            schedules: state.port::<dyn Repository<ReportSchedule>>()?,
            runs: state.port::<dyn Repository<ReportRun>>()?,
            reports: state.port::<dyn Repository<Report>>()?,
            renderer: state.port::<dyn ReportRenderer>()?,
        })
    }
}

fn run_key(schedule: ReportScheduleId, due: Timestamp) -> String {
    format!("{schedule}.{}", due.unix_millis())
}

/// The runner.
#[derive(Debug, Default)]
pub struct ReportScheduler;

impl ScheduleRunner for ReportScheduler {}

impl ReportScheduler {
    /// Looks for due schedules and finished renderings every `every`, until `stop` resolves.
    pub async fn run(
        self: Arc<Self>,
        state: AppState,
        every: Duration,
        stop: impl std::future::Future<Output = ()> + Send,
    ) {
        let work = async {
            loop {
                // A new installation's partner names are recorded while it has no feed yet.
                crate::modules::sharing::names::settle(&state).await;
                self.run_once(&state).await;
                tokio::time::sleep(every).await;
            }
        };
        tokio::select! {
            () = stop => {}
            () = work => {}
        }
    }

    /// One pass: generate what is due, announce what is rendered.
    pub async fn run_once(&self, state: &AppState) -> Pass {
        let mut pass = Pass::default();
        let Some(ports) = Ports::of(state) else {
            return pass;
        };
        match ports.schedules.scan(MAX_SCHEDULES).await {
            Ok(all) => {
                let now = state.now();
                for (key, v) in all {
                    if !v.value.enabled || v.value.next_run_at > now {
                        continue;
                    }
                    match self.run_due(state, &ports, &key, &v.value).await {
                        Ok(true) => pass.generated += 1,
                        Ok(false) => {}
                        Err(e) => {
                            pass.failed += 1;
                            tracing::warn!(schedule = %key, error = %e, "scheduled report not generated");
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "report schedules cannot be read"),
        }
        match ports.runs.scan(MAX_RUNS).await {
            Ok(all) => {
                for (key, v) in all {
                    match self.finish(state, &ports, &key, v).await {
                        Ok(true) => pass.announced += 1,
                        Ok(false) => {}
                        Err(e) => {
                            pass.failed += 1;
                            tracing::warn!(run = %key, error = %e, "scheduled report not announced");
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "report runs cannot be read"),
        }
        pass
    }

    /// Claims the run that `schedule` is due for and generates its report.
    async fn run_due(
        &self,
        state: &AppState,
        ports: &Ports,
        key: &str,
        schedule: &ReportSchedule,
    ) -> Result<bool, String> {
        let due = schedule.next_run_at;
        let run_key = run_key(schedule.id, due);
        let now = state.now();
        let lease_until = now.checked_add(LEASE);
        let held = match ports.runs.get(&run_key).await.map_err(text)? {
            None => {
                let fresh = ReportRun {
                    schedule_id: schedule.id,
                    due,
                    report_id: ReportId::generate(state.env().as_ref()),
                    lease_until,
                    attempts: 1,
                    state: RunState::Claimed,
                    recipients: schedule.recipients.clone(),
                    operators_told: false,
                    told: Vec::new(),
                };
                match ports.runs.insert(&run_key, fresh).await {
                    Ok(v) => v,
                    Err(StoreError::AlreadyExists) => return Ok(false),
                    Err(e) => return Err(text(e)),
                }
            }
            Some(v) if v.value.state == RunState::Rendering => {
                // Generated already; only the schedule was left behind.
                advance(state, ports, key, due).await?;
                return Ok(false);
            }
            Some(v) if v.value.leased(now) => return Ok(false),
            Some(v) if v.value.attempts >= MAX_ATTEMPTS => {
                tracing::error!(schedule = %key, "scheduled report given up after {MAX_ATTEMPTS} attempts");
                advance(state, ports, key, due).await?;
                remove(ports, &run_key, v.revision).await?;
                return Ok(false);
            }
            Some(v) => {
                let mut next = v.value;
                next.lease_until = lease_until;
                next.attempts = next.attempts.saturating_add(1);
                match ports.runs.update(&run_key, v.revision, next).await {
                    Ok(v) => v,
                    Err(StoreError::Conflict { .. } | StoreError::NotFound) => return Ok(false),
                    Err(e) => return Err(text(e)),
                }
            }
        };
        // The schedule may have moved since it was read: this run may be over.
        let current = ports.schedules.get(key).await.map_err(text)?;
        if !current.is_some_and(|c| c.value.enabled && c.value.next_run_at == due) {
            remove(ports, &run_key, held.revision).await?;
            return Ok(false);
        }

        let report_id = held.value.report_id;
        let done = ports
            .reports
            .get(&report_id.to_string())
            .await
            .map_err(text)?
            .is_some();
        if !done {
            // What the author held when the schedule was written is not enough: it is checked
            // again at every run.
            let dropped = if schedule.include_internals {
                super::access::refuse_internals(
                    state,
                    &schedule.created_by,
                    state.config().report_standing_max_age,
                )
                .await
            } else {
                None
            };
            if let Some(why) = dropped {
                tracing::warn!(schedule = %key, why, "scheduled report scrubbed of internals");
            }
            let ctx = Ctx::system(
                state,
                "report-scheduler",
                "createReport",
                Permission::IntelWrite,
                format!("report-run/{run_key}"),
            )
            .ok_or("createReport is not registered")?;
            let from = due
                .checked_sub(default_span(schedule.kind))
                .ok_or("the period is out of range")?;
            produce(
                &ctx,
                Order {
                    id: report_id,
                    action: Some("reports.schedule.run"),
                    kind: schedule.kind,
                    title: schedule.name.clone(),
                    period: ReportPeriod { from, to: due },
                    subject: schedule.subject.clone(),
                    format: schedule.format,
                    include_internals: schedule.include_internals && dropped.is_none(),
                    schedule_id: Some(schedule.id),
                    requested_by: schedule.created_by.clone(),
                    internals_dropped: dropped,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        // The schedule first: a run that is `Rendering` has its schedule moved on.
        advance(state, ports, key, due).await?;
        let mut next = held.value;
        next.state = RunState::Rendering;
        next.lease_until = None;
        next.attempts = 0;
        match ports.runs.update(&run_key, held.revision, next).await {
            Ok(_) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(true),
            Err(e) => Err(text(e)),
        }
    }

    /// Announces a run whose report is rendered, and drops the records of finished runs.
    async fn finish(
        &self,
        state: &AppState,
        ports: &Ports,
        key: &str,
        run: Versioned<ReportRun>,
    ) -> Result<bool, String> {
        let now = state.now();
        if run.value.leased(now) {
            return Ok(false);
        }
        let report = ports
            .reports
            .get(&run.value.report_id.to_string())
            .await
            .map_err(text)?
            .map(|v| v.value);
        if run.value.state == RunState::Claimed {
            // Left by a process that stopped. While the schedule has not moved it is
            // `run_due`'s to take over; afterwards only the announcement is left.
            let schedule = ports
                .schedules
                .get(&run.value.schedule_id.to_string())
                .await
                .map_err(text)?;
            if schedule.is_some_and(|s| s.value.enabled && s.value.next_run_at == run.value.due) {
                return Ok(false);
            }
        }
        let Some(report) = report else {
            remove(ports, key, run.revision).await?;
            return Ok(false);
        };
        let status = ports.renderer.status(&report.job).await?;
        let output = match status {
            Some(s) if s.state == RenderState::Ready => s.output,
            Some(s) if matches!(s.state, RenderState::Queued | RenderState::Running) => {
                return Ok(false);
            }
            _ => {
                remove(ports, key, run.revision).await?;
                return Err("the report could not be rendered; nobody was told".to_owned());
            }
        };
        // Claimed by revision, so that one process announces it.
        let mut claimed = run.value;
        claimed.state = RunState::Rendering;
        claimed.lease_until = now.checked_add(LEASE);
        claimed.attempts = claimed.attempts.saturating_add(1);
        let attempts = claimed.attempts;
        let recipients = claimed.recipients.clone();
        let schedule_id = claimed.schedule_id;
        let mut progress = claimed.clone();
        let revision = match ports.runs.update(key, run.revision, claimed).await {
            Ok(v) => v.revision,
            Err(StoreError::Conflict { .. } | StoreError::NotFound) => return Ok(false),
            Err(e) => return Err(text(e)),
        };
        let payload = ReportEventPayload {
            event: WebhookEvent::ReportReady,
            at: now,
            report_id: report.id,
            schedule_id,
            kind: report.kind,
            // A report with internals is read through the API, which checks who reads it.
            title: (!report.include_internals).then(|| report.title.clone()),
            period: report.period,
            format: report.format,
            recipients,
            output: output.filter(|_| !report.include_internals),
        };
        match announce(state, payload, &mut progress).await {
            Ok(()) => {
                remove(ports, key, revision).await?;
                Ok(true)
            }
            Err(e) => {
                if attempts >= MAX_ATTEMPTS {
                    remove(ports, key, revision).await?;
                    return Err(format!("{e}; given up after {MAX_ATTEMPTS} attempts"));
                }
                // Who was told stays with the run, for the next attempt.
                ports
                    .runs
                    .update(key, revision, progress)
                    .await
                    .map_err(text)?;
                Err(e)
            }
        }
    }
}

fn text(e: StoreError) -> String {
    e.to_string()
}

/// Tells whoever has not been told yet, noting in `run` who now has been.
async fn announce(
    state: &AppState,
    payload: ReportEventPayload,
    run: &mut ReportRun,
) -> Result<(), String> {
    if !payload.recipients.is_empty() && !run.operators_told {
        let notifier = state
            .port::<dyn ReportNotifier>()
            .ok_or("no notification receiver is configured any more")?;
        notifier.report_ready(payload.clone()).await?;
        run.operators_told = true;
    }
    let body = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
    let report = payload.report_id.to_string();
    let told = notify(
        state,
        WebhookEvent::ReportReady,
        None,
        &body,
        Some(&report),
        &run.told,
    )
    .await
    .map_err(text)?;
    run.told.extend(told.to);
    told.failed.map_or(Ok(()), |e| Err(text(e)))
}

/// Moves the schedule on from `due`, unless somebody else did or changed it.
async fn advance(state: &AppState, ports: &Ports, key: &str, due: Timestamp) -> Result<(), String> {
    for _ in 0..3 {
        let Some(cur) = ports.schedules.get(key).await.map_err(text)? else {
            return Ok(());
        };
        if cur.value.next_run_at != due {
            return Ok(());
        }
        let mut next = cur.value;
        next.next_run_at = next_run(
            state.now(),
            next.cadence,
            next.hour_utc,
            next.weekday,
            next.day_of_month,
        )
        .ok_or("the schedule has no next run")?;
        match ports.schedules.update(key, cur.revision, next).await {
            Ok(_) | Err(StoreError::NotFound) => return Ok(()),
            Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(text(e)),
        }
    }
    Err("the schedule keeps changing".to_owned())
}

async fn remove(ports: &Ports, key: &str, revision: u64) -> Result<(), String> {
    match ports.runs.delete(key, revision).await {
        Ok(()) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(()),
        Err(e) => Err(text(e)),
    }
}
