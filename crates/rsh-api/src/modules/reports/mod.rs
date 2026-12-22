//! Reports (docs/05 §2.15): weekly SOC digest, monthly management report, per-vulnerability
//! and per-actor reports, on demand or scheduled, as a page or a file.
//!
//! Rendering is a long job: `createReport` records the request and queues it through the
//! [`ReportRenderer`] port, answering `202` with the job reference; `getReport` reads the job's
//! state from the renderer. Whatever a report carries passes the operational-security filter
//! (docs/07 §5) unless the request sets `include_internals` and the caller holds
//! `deception.manage`. Scheduled reports are run by [`schedule`] and go to principals of the
//! organisation only.

pub mod access;
pub mod content;
pub mod model;
pub mod pdf;
pub mod render;
pub mod schedule;

use std::sync::Arc;
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::{ActorId, Timestamp};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::openapi::WebhookSpec as HookDoc;
use crate::contract::{ModuleInfo, ModuleStatus, Op, schema_of};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::{ReportId, ReportScheduleId};
use crate::list::export::ListSource;
use crate::list::filter::{Filter, Predicate, Term};
use crate::list::{ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::shared::repo_source;
use crate::modules::sharing::check_text;
use crate::modules::sharing::opsec::{
    INTERNALS_PERMISSION, OpsecInventory, authorise_internals,
};
use crate::store::{Repository, Versioned};
use model::*;
use render::{JobStatus, MemoryReportRenderer, RenderJob, RenderState, ReportRenderer, next_run};
pub use schedule::{MemoryScheduleRunner, ScheduleRunner};
use schedule::{MemoryReportNotifier, ReportEventPayload, ReportNotifier, ReportRun};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "reports",
    title: "Reports",
    description: "Weekly SOC digest, monthly management report, per-vulnerability and per-actor \
                  reports, scheduled or on demand, rendered by a queued job and passed through \
                  the operational-security filter.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const WRITE: Access = Access::Permission(Permission::IntelWrite);

/// A report with the state of its rendering job.
#[derive(Serialize, JsonSchema)]
pub struct ReportView {
    /// The report.
    #[serde(flatten)]
    pub report: Report,
    /// Rendering job, as the renderer reports it.
    pub status: JobStatus,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

/// A schedule as served.
#[derive(Serialize, JsonSchema)]
pub struct ScheduleView {
    /// The schedule.
    #[serde(flatten)]
    pub schedule: ReportSchedule,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl ScheduleView {
    fn of(v: Versioned<ReportSchedule>) -> Self {
        Self {
            etag: etag("report_schedule", &v.value.id.to_string(), v.revision),
            revision: v.revision,
            schedule: v.value,
        }
    }
}

/// Most reports kept.
pub(crate) const MAX_REPORTS: usize = 100_000;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.repository::<Report>("report", MAX_REPORTS);
    r.repository::<ReportSchedule>("report_schedule", 1_000);
    r.repository::<ReportRun>("report_run", 10_000);
    r.repository::<access::AuthorStanding>(access::AUTHORS, 10_000);
    r.repository::<access::RestrictedObject>(access::RESTRICTED, 100_000);
    r.port(|| Arc::new(MemoryScheduleRunner) as Arc<dyn ScheduleRunner>);
    r.port(|| Arc::new(MemoryReportNotifier::default()) as Arc<dyn ReportNotifier>);
    r.webhook(HookDoc {
        name: "report.ready",
        summary: "A scheduled report is ready",
        description: "Sent to subscriptions of `report.ready`, and to the notification receiver \
                      when the schedule has recipients.",
        schema: schema_of::<ReportEventPayload>,
        example: None,
    });
    r.port(|| Arc::new(MemoryReportRenderer::default()) as Arc<dyn ReportRenderer>);
    r.add(
        Op::get("/api/v1/reports", "listReports", READ)
            .summary("List reports")
            .list::<ReportView, NoParams>(ListSpec {
                fields: report_fields,
                default_sort: "-requested_at",
            }),
        list_reports,
    );
    r.add(
        Op::post("/api/v1/reports", "createReport", WRITE)
            .summary("Produce a report on demand")
            .describe(
                "Records the request and queues the rendering job; poll `getReport` for its \
                 state. Titles and subjects pass the operational-security filter unless \
                 `include_internals` is set by a caller holding `deception.manage`.",
            )
            .body::<NewReport>()
            .body_example(json!({"kind": "weekly_soc_digest", "format": "html"}))
            .ok::<ReportView>(202, "The report and its queued job.")
            .etag(),
        create_report,
    );
    r.add(
        Op::get("/api/v1/reports/{id}", "getReport", READ)
            .summary("Get a report and the state of its rendering")
            .path_param::<ReportId>("id", "Report identifier.")
            .ok::<ReportView>(200, "The report.")
            .etag(),
        get_report,
    );
    r.add(
        Op::get("/api/v1/report-schedules", "listReportSchedules", READ)
            .summary("List report schedules")
            .list::<ScheduleView, NoParams>(ListSpec {
                fields: schedule_fields,
                default_sort: "next_run_at",
            }),
        list_schedules,
    );
    r.add(
        Op::post("/api/v1/report-schedules", "createReportSchedule", WRITE)
            .summary("Schedule a report")
            .describe(
                "Recipients are principals of the organisation (`user:<subject>`, \
                 `group:<name>`); outside addresses are refused. They are told through the \
                 notification receiver when a report is ready.",
            )
            .body::<NewReportSchedule>()
            .body_example(json!({
                "name": "SOC weekly", "kind": "weekly_soc_digest", "cadence": "weekly",
                "weekday": "monday", "hour_utc": 7, "recipients": ["group:soc"]
            }))
            .ok::<ScheduleView>(201, "The schedule.")
            .etag()
            .error(ErrorCode::NotConfigured),
        create_schedule,
    );
    r.add(
        Op::put(
            "/api/v1/report-schedules/{id}",
            "replaceReportSchedule",
            WRITE,
        )
        .summary("Change a report schedule")
        .describe("Also how one is paused (`enabled: false`). The next run is computed again.")
        .path_param::<ReportScheduleId>("id", "Schedule identifier.")
        .if_match()
        .body::<NewReportSchedule>()
        .ok::<ScheduleView>(200, "The schedule.")
        .etag()
        .error(ErrorCode::NotConfigured),
        replace_schedule,
    );
    r.add(
        Op::delete(
            "/api/v1/report-schedules/{id}",
            "deleteReportSchedule",
            WRITE,
        )
        .summary("Delete a report schedule")
        .describe("Reports it produced stay.")
        .path_param::<ReportScheduleId>("id", "Schedule identifier.")
        .if_match()
        .no_content("Deleted."),
        delete_schedule,
    );
}

fn reports(ctx: &Ctx) -> Result<Arc<dyn Repository<Report>>, ApiError> {
    ctx.port::<dyn Repository<Report>>()
}

fn renderer_down(e: String) -> ApiError {
    tracing::error!(error = %e, "report renderer failed");
    ApiError::unavailable()
}

async fn status_of(renderer: &dyn ReportRenderer, job: &str) -> Result<JobStatus, ApiError> {
    Ok(renderer
        .status(job)
        .await
        .map_err(renderer_down)?
        .unwrap_or_else(|| JobStatus {
            job: job.to_owned(),
            state: RenderState::Failed,
            output: None,
            detail: Some("the renderer has no record of this job".to_owned()),
            finished_at: None,
        }))
}

fn view(v: Versioned<Report>, status: JobStatus) -> ReportView {
    ReportView {
        etag: etag("report", &v.value.id.to_string(), v.revision),
        revision: v.revision,
        report: v.value,
        status,
    }
}

/// Reports with internals are not listed to a caller who may not read them; the count and the
/// pages leave them out too.
fn without_internals() -> Option<Filter> {
    report_fields()
        .get("include_internals")
        .map(|(field, _)| {
            Filter::Term(Term {
                field: Some(field),
                predicate: Predicate::Bool(false),
            })
        })
}

async fn list_reports(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    access::note_standing(&ctx).await;
    let repo = reports(&ctx)?;
    let renderer = ctx.port::<dyn ReportRenderer>()?;
    let hidden = if ctx.holds(INTERNALS_PERMISSION) {
        None
    } else {
        Some(without_internals().ok_or_else(ApiError::internal)?)
    };
    let source: Arc<dyn ListSource<ReportView>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<ReportView>, ApiError>> {
            let repo = repo.clone();
            let renderer = renderer.clone();
            let q = q.and(hidden.clone());
            Box::pin(async move {
                let page = repo.list(&q).await?;
                let mut items = Vec::with_capacity(page.items.len());
                for (_, v) in page.items {
                    let s = status_of(renderer.as_ref(), &v.value.job).await?;
                    items.push(view(v, s));
                }
                Ok(PageOut {
                    items,
                    next: page.next,
                    total: page.total,
                })
            })
        },
    );
    ctx.list(req, source).await
}

fn default_title(kind: ReportKind) -> &'static str {
    match kind {
        ReportKind::WeeklySocDigest => "Weekly SOC digest",
        ReportKind::MonthlyManagement => "Monthly management report",
        ReportKind::Vulnerability => "Vulnerability report",
        ReportKind::Actor => "Actor report",
    }
}

fn default_span(kind: ReportKind) -> Duration {
    let days = match kind {
        ReportKind::WeeklySocDigest => 7,
        ReportKind::MonthlyManagement => 30,
        ReportKind::Vulnerability | ReportKind::Actor => 90,
    };
    Duration::from_secs(days * 86_400)
}

/// Checks the subject against the kind.
fn check_subject(kind: ReportKind, subject: Option<&str>) -> Result<(), ApiError> {
    match (kind, subject) {
        (ReportKind::Vulnerability, Some(s)) => {
            if s.is_empty()
                || s.len() > 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(ApiError::invalid_field(
                    "subject",
                    "a vulnerability identifier (`CVE-2024-21762`), 1 to 64 characters",
                ));
            }
            Ok(())
        }
        (ReportKind::Actor, Some(s)) => s
            .parse::<ActorId>()
            .map(|_| ())
            .map_err(|_| ApiError::invalid_field("subject", "an actor identifier (`act_…`)")),
        (ReportKind::Vulnerability | ReportKind::Actor, None) => Err(ApiError::invalid_field(
            "subject",
            "this kind of report needs a subject",
        )),
        (_, Some(_)) => Err(ApiError::invalid_field(
            "subject",
            "this kind of report has no subject",
        )),
        (_, None) => Ok(()),
    }
}

async fn create_report(ctx: Ctx, ApiJson(body): ApiJson<NewReport>) -> Result<Response, ApiError> {
    if let Some(t) = &body.title {
        check_text("title", t, 1, 300)?;
    }
    check_subject(body.kind, body.subject.as_deref())?;
    let to = body.to.unwrap_or_else(|| ctx.now());
    let from = match body.from {
        Some(f) => f,
        None => to
            .checked_sub(default_span(body.kind))
            .ok_or_else(|| ApiError::invalid_field("to", "out of range"))?,
    };
    let max_span = Duration::from_secs(400 * 86_400);
    match to.duration_since(from) {
        Some(d) if !d.is_zero() && d <= max_span => {}
        _ => {
            return Err(ApiError::invalid_field(
                "from",
                "the period must start before it ends and span at most 400 days",
            ));
        }
    }
    access::note_standing(&ctx).await;
    authorise_internals(&ctx, body.include_internals).await?;
    let renderer = ctx.port::<dyn ReportRenderer>()?;
    let order = Order {
        id: ReportId::generate(ctx.env()),
        action: None,
        kind: body.kind,
        title: body
            .title
            .as_deref()
            .map(str::trim)
            .unwrap_or(default_title(body.kind))
            .to_owned(),
        period: ReportPeriod { from, to },
        subject: body.subject,
        format: body.format,
        include_internals: body.include_internals,
        schedule_id: None,
        requested_by: ctx.principal().id.clone(),
        internals_dropped: None,
    };
    let v = produce(&ctx, order).await?;
    let status = status_of(renderer.as_ref(), &v.value.job).await?;
    let out = view(v, status);
    Ok(tagged(StatusCode::ACCEPTED, &out.etag.clone(), &out))
}

/// A report to make, once whoever asks for it has been allowed to.
struct Order {
    id: ReportId,
    /// Audit action, when it is not the operation's own.
    action: Option<&'static str>,
    kind: ReportKind,
    title: String,
    period: ReportPeriod,
    subject: Option<String>,
    format: ReportFormat,
    include_internals: bool,
    schedule_id: Option<ReportScheduleId>,
    requested_by: String,
    /// Why internals the schedule asks for are left out of this run.
    internals_dropped: Option<&'static str>,
}

/// Filters, gathers, audits, queues and records a report.
async fn produce(ctx: &Ctx, order: Order) -> Result<Versioned<Report>, ApiError> {
    let snapshot = if order.include_internals {
        None
    } else {
        Some(
            ctx.port::<dyn OpsecInventory>()?
                .snapshot()
                .await
                .map_err(renderer_down)?,
        )
    };
    let filter = snapshot
        .as_ref()
        .map(crate::modules::sharing::opsec::OpsecFilter::new);
    let mut redactions = 0u32;
    let mut clean = |s: &str| match &filter {
        Some(f) => {
            let (out, n) = f.scrub(s);
            redactions = redactions.saturating_add(n);
            out
        }
        None => s.to_owned(),
    };
    let title = clean(&order.title);
    let subject = order.subject.as_deref().map(&mut clean);
    let now = ctx.now();
    let content = content::gather(
        ctx,
        order.kind,
        order.period,
        order.subject.as_deref(),
        order.include_internals,
    )
    .await;
    let job = RenderJob {
        report_id: order.id,
        kind: order.kind,
        title: title.clone(),
        period: order.period,
        subject: subject.clone(),
        format: order.format,
        opsec: snapshot,
        requested_by: order.requested_by.clone(),
        requested_at: now,
        content,
    };
    let renderer = ctx.port::<dyn ReportRenderer>()?;
    let mut report = Report {
        id: order.id,
        kind: order.kind,
        title,
        period: order.period,
        subject,
        format: order.format,
        include_internals: order.include_internals,
        redactions,
        schedule_id: order.schedule_id,
        job: String::new(),
        requested_by: order.requested_by,
        requested_at: now,
    };
    let key = order.id.to_string();
    let mut event = AuditEvent::object("report", &key)
        .after(&report)
        .detail(json!({
            "kind": report.kind.as_str(),
            "include_internals": report.include_internals,
            "redactions": redactions,
            "schedule": order.schedule_id,
            "readers": if report.include_internals {
                access::RESTRICTED_READERS
            } else {
                access::OPEN_READERS
            },
            "internals_dropped": order.internals_dropped,
        }));
    if let Some(action) = order.action {
        event = event.action(action);
    }
    ctx.audit(event).await?;
    report.job = renderer.enqueue(job).await.map_err(renderer_down)?;
    Ok(reports(ctx)?.insert(&key, report).await?)
}

async fn get_report(ctx: Ctx, ApiPath(id): ApiPath<ReportId>) -> Result<Response, ApiError> {
    access::note_standing(&ctx).await;
    let v = reports(&ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("report"))?;
    authorise_internals(&ctx, v.value.include_internals).await?;
    let renderer = ctx.port::<dyn ReportRenderer>()?;
    let status = status_of(renderer.as_ref(), &v.value.job).await?;
    let out = view(v, status);
    Ok(tagged(StatusCode::OK, &out.etag.clone(), &out))
}

fn schedules(ctx: &Ctx) -> Result<Arc<dyn Repository<ReportSchedule>>, ApiError> {
    ctx.port::<dyn Repository<ReportSchedule>>()
}

async fn list_schedules(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let source = repo_source(schedules(&ctx)?, |_, v| ScheduleView::of(v));
    ctx.list(req, source).await
}

fn check_recipient(r: &str) -> Result<(), ApiError> {
    let ok = (r.starts_with("user:") || r.starts_with("group:"))
        && r.len() <= 300
        && r.split_once(':').is_some_and(|(_, rest)| !rest.is_empty())
        && !r.chars().any(|c| c.is_control() || c.is_whitespace());
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid_field(
            "recipients",
            "principals of the organisation only (`user:<subject>`, `group:<name>`)",
        ))
    }
}

/// Checks a schedule as written and what the caller may put in it.
async fn checked(ctx: &Ctx, body: &NewReportSchedule) -> Result<Timestamp, ApiError> {
    check_text("name", &body.name, 1, 200)?;
    check_subject(body.kind, body.subject.as_deref())?;
    if body.hour_utc > 23 {
        return Err(ApiError::invalid_field("hour_utc", "0 to 23"));
    }
    match (body.cadence, body.weekday, body.day_of_month) {
        (Cadence::Daily, None, None) | (Cadence::Weekly, Some(_), None) => {}
        (Cadence::Monthly, None, Some(d)) if (1..=28).contains(&d) => {}
        (Cadence::Daily, ..) => {
            return Err(ApiError::invalid_field(
                "cadence",
                "a daily schedule has neither weekday nor day_of_month",
            ));
        }
        (Cadence::Weekly, ..) => {
            return Err(ApiError::invalid_field(
                "weekday",
                "a weekly schedule names its weekday (and no day_of_month)",
            ));
        }
        (Cadence::Monthly, ..) => {
            return Err(ApiError::invalid_field(
                "day_of_month",
                "a monthly schedule names its day, 1 to 28 (and no weekday)",
            ));
        }
    }
    if body.recipients.len() > 50 {
        return Err(ApiError::invalid_field(
            "recipients",
            "at most 50 recipients",
        ));
    }
    for r in &body.recipients {
        check_recipient(r)?;
    }
    access::note_standing(ctx).await;
    authorise_internals(ctx, body.include_internals).await?;
    // Without a runner nothing would be produced, and without a receiver nobody told.
    ctx.port::<dyn ScheduleRunner>()?;
    if !body.recipients.is_empty() {
        ctx.port::<dyn ReportNotifier>()?;
    }
    next_run(
        ctx.now(),
        body.cadence,
        body.hour_utc,
        body.weekday,
        body.day_of_month,
    )
    .ok_or_else(ApiError::internal)
}

async fn create_schedule(
    ctx: Ctx,
    ApiJson(body): ApiJson<NewReportSchedule>,
) -> Result<Response, ApiError> {
    let next_run_at = checked(&ctx, &body).await?;
    let schedule = ReportSchedule {
        id: ReportScheduleId::generate(ctx.env()),
        name: body.name.trim().to_owned(),
        kind: body.kind,
        cadence: body.cadence,
        weekday: body.weekday,
        day_of_month: body.day_of_month,
        hour_utc: body.hour_utc,
        format: body.format,
        subject: body.subject,
        recipients: body.recipients,
        enabled: body.enabled,
        include_internals: body.include_internals,
        next_run_at,
        created_by: ctx.principal().id.clone(),
        created_at: ctx.now(),
    };
    let key = schedule.id.to_string();
    ctx.audit_write(AuditEvent::object("report_schedule", &key).after(&schedule))
        .await?;
    let v = ScheduleView::of(schedules(&ctx)?.insert(&key, schedule).await?);
    Ok(tagged(StatusCode::CREATED, &v.etag.clone(), &v))
}

async fn held_schedule(
    ctx: &Ctx,
    id: ReportScheduleId,
    if_match: &IfMatch,
) -> Result<Versioned<ReportSchedule>, ApiError> {
    let cur = schedules(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("report schedule"))?;
    if_match.check(&etag("report_schedule", &id.to_string(), cur.revision))?;
    Ok(cur)
}

async fn replace_schedule(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ReportScheduleId>,
    ApiJson(body): ApiJson<NewReportSchedule>,
) -> Result<Response, ApiError> {
    let cur = held_schedule(&ctx, id, &if_match).await?;
    let next_run_at = checked(&ctx, &body).await?;
    let next = ReportSchedule {
        name: body.name.trim().to_owned(),
        kind: body.kind,
        cadence: body.cadence,
        weekday: body.weekday,
        day_of_month: body.day_of_month,
        hour_utc: body.hour_utc,
        format: body.format,
        subject: body.subject,
        recipients: body.recipients,
        enabled: body.enabled,
        include_internals: body.include_internals,
        next_run_at,
        ..cur.value.clone()
    };
    let key = id.to_string();
    ctx.audit_write(
        AuditEvent::object("report_schedule", &key)
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    let v = ScheduleView::of(schedules(&ctx)?.update(&key, cur.revision, next).await?);
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

async fn delete_schedule(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ReportScheduleId>,
) -> Result<Response, ApiError> {
    let cur = held_schedule(&ctx, id, &if_match).await?;
    let key = id.to_string();
    ctx.audit_write(AuditEvent::object("report_schedule", &key).before(&cur.value))
        .await?;
    schedules(&ctx)?.delete(&key, cur.revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects() {
        assert!(check_subject(ReportKind::Vulnerability, Some("CVE-2024-21762")).is_ok());
        assert!(check_subject(ReportKind::Vulnerability, Some("CVE 2024")).is_err());
        assert!(check_subject(ReportKind::Vulnerability, None).is_err());
        assert!(check_subject(ReportKind::Actor, Some("CVE-1")).is_err());
        assert!(check_subject(ReportKind::WeeklySocDigest, Some("x")).is_err());
        assert!(check_subject(ReportKind::WeeklySocDigest, None).is_ok());
        assert!(check_recipient("group:soc").is_ok());
        assert!(check_recipient("bob@example.net").is_err());
        assert!(check_recipient("user:").is_err());
    }
}
