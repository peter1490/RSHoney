//! The report renderer port (rendering is a long job: queued, then polled) and its in-memory
//! implementation, plus the calendar arithmetic of schedules.

use std::collections::BTreeMap;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::model::{Cadence, ReportFormat, ReportKind, ReportPeriod, Weekday};
use crate::ids::ReportId;
use crate::macros::api_enum;
use crate::modules::sharing::opsec::{OpsecFilter, OpsecSnapshot};

api_enum! {
    /// State of a rendering job.
    pub enum RenderState {
        /// Waiting for the renderer.
        Queued => "queued",
        /// Being rendered.
        Running => "running",
        /// Rendered; the output is available.
        Ready => "ready",
        /// Rendering failed.
        Failed => "failed",
    }
}

/// What a rendering job produced.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportOutput {
    /// Media type.
    pub media_type: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256, hex.
    pub sha256: String,
}

/// State of a job, as the renderer reports it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JobStatus {
    /// Job reference.
    pub job: String,
    /// State.
    pub state: RenderState,
    /// Output, when ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<ReportOutput>,
    /// Curated detail (failure cause, renderer notes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Completion time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
}

/// A rendering request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RenderJob {
    /// Report.
    pub report_id: ReportId,
    /// Kind.
    pub kind: ReportKind,
    /// Title (already scrubbed when the filter applies).
    pub title: String,
    /// Period covered.
    pub period: ReportPeriod,
    /// Subject (vulnerability or actor).
    pub subject: Option<String>,
    /// Output format.
    pub format: ReportFormat,
    /// What the output must not contain; `None` when internals were kept by request.
    pub opsec: Option<OpsecSnapshot>,
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
}

/// Renders reports (implemented by a report worker: data from the events store, the alert
/// repository and the actor store, output to the object store).
pub trait ReportRenderer: Send + Sync + 'static {
    /// Queues a job; returns its reference.
    fn enqueue(&self, job: RenderJob) -> BoxFuture<'_, Result<String, String>>;
    /// The state of a job.
    fn status<'a>(&'a self, job: &'a str) -> BoxFuture<'a, Result<Option<JobStatus>, String>>;
}

/// Most jobs kept by [`MemoryReportRenderer`].
pub const MAX_JOBS: usize = 10_000;

struct Job {
    spec: RenderJob,
    status: JobStatus,
    bytes: Option<Vec<u8>>,
}

/// In-memory renderer: a deterministic skeleton document per kind (no data source is
/// connected), passed through the operational-security filter. By default it renders on
/// enqueue; [`MemoryReportRenderer::queued`] keeps jobs queued until [`run_pending`] runs.
///
/// [`run_pending`]: MemoryReportRenderer::run_pending
pub struct MemoryReportRenderer {
    immediate: bool,
    jobs: RwLock<BTreeMap<String, Job>>,
}

impl Default for MemoryReportRenderer {
    fn default() -> Self {
        Self {
            immediate: true,
            jobs: RwLock::new(BTreeMap::new()),
        }
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Section titles of each kind (the structure docs/05 §2.15 names; the data comes from the
/// production renderer).
pub fn sections(kind: ReportKind) -> &'static [&'static str] {
    match kind {
        ReportKind::WeeklySocDigest => &[
            "Alerts by severity",
            "Exploited vulnerabilities",
            "New actors and campaigns",
            "Honeytoken trips",
            "Published indicators",
        ],
        ReportKind::MonthlyManagement => &[
            "What the platform found",
            "What it changed",
            "Exposure of our estate",
            "Fleet health",
        ],
        ReportKind::Vulnerability => {
            &["Activity", "Payloads and stages", "Sources", "Our exposure"]
        }
        ReportKind::Actor => &["Profile", "Sessions", "Techniques", "Indicators"],
    }
}

/// Renders a job (pure).
pub fn render(job: &RenderJob) -> Result<(String, Vec<u8>), String> {
    let filter = job.opsec.as_ref().map(OpsecFilter::new);
    let clean = |s: &str| match &filter {
        Some(f) => f.scrub(s).0,
        None => s.to_owned(),
    };
    let title = clean(&job.title);
    let subject = job.subject.as_deref().map(clean);
    let note = "No data source is connected to this renderer: sections are empty.";
    match job.format {
        ReportFormat::Pdf => Err("the in-memory renderer does not produce PDF".to_owned()),
        ReportFormat::Markdown => {
            let mut s = format!(
                "# {title}\n\nKind: {}\nPeriod: {} to {}\n",
                job.kind, job.period.from, job.period.to
            );
            if let Some(subj) = &subject {
                s.push_str(&format!("Subject: {subj}\n"));
            }
            s.push_str(&format!("Report: {}\n\n{note}\n", job.report_id));
            for sec in sections(job.kind) {
                s.push_str(&format!("\n## {sec}\n\n_No data._\n"));
            }
            Ok(("text/markdown".to_owned(), s.into_bytes()))
        }
        ReportFormat::Html => {
            let mut s = format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>{t}</title></head>\
                 <body><h1>{t}</h1><p>Kind: {}<br>ReportPeriod: {} to {}",
                job.kind,
                job.period.from,
                job.period.to,
                t = html_escape(&title)
            );
            if let Some(subj) = &subject {
                s.push_str(&format!("<br>Subject: {}", html_escape(subj)));
            }
            s.push_str(&format!("<br>Report: {}</p><p>{note}</p>", job.report_id));
            for sec in sections(job.kind) {
                s.push_str(&format!("<h2>{sec}</h2><p>No data.</p>"));
            }
            s.push_str("</body></html>");
            Ok(("text/html".to_owned(), s.into_bytes()))
        }
        ReportFormat::Json => {
            let doc = serde_json::json!({
                "report": job.report_id,
                "kind": job.kind,
                "title": title,
                "period": job.period,
                "subject": subject,
                "note": note,
                "sections": sections(job.kind)
                    .iter()
                    .map(|s| serde_json::json!({"title": s, "rows": []}))
                    .collect::<Vec<_>>(),
            });
            Ok((
                "application/json".to_owned(),
                serde_json::to_vec(&doc).unwrap_or_default(),
            ))
        }
    }
}

impl MemoryReportRenderer {
    /// A renderer that keeps jobs queued until [`MemoryReportRenderer::run_pending`].
    pub fn queued() -> Self {
        Self {
            immediate: false,
            jobs: RwLock::new(BTreeMap::new()),
        }
    }

    fn run(job: &mut Job, now: Timestamp) {
        match render(&job.spec) {
            Ok((media_type, bytes)) => {
                job.status.state = RenderState::Ready;
                job.status.output = Some(ReportOutput {
                    media_type,
                    size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                });
                job.bytes = Some(bytes);
            }
            Err(e) => {
                job.status.state = RenderState::Failed;
                job.status.detail = Some(e);
            }
        }
        job.status.finished_at = Some(now);
    }

    /// Renders every queued job; returns how many ran.
    pub fn run_pending(&self, now: Timestamp) -> usize {
        let mut jobs = self.jobs.write();
        let mut n = 0usize;
        for job in jobs.values_mut() {
            if job.status.state == RenderState::Queued {
                Self::run(job, now);
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// The rendered bytes of a job.
    pub fn output(&self, job: &str) -> Option<Vec<u8>> {
        self.jobs.read().get(job).and_then(|j| j.bytes.clone())
    }
}

impl ReportRenderer for MemoryReportRenderer {
    fn enqueue(&self, spec: RenderJob) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let job_ref = format!("render:{}", spec.report_id);
            let now = spec.requested_at;
            let mut job = Job {
                status: JobStatus {
                    job: job_ref.clone(),
                    state: RenderState::Queued,
                    output: None,
                    detail: None,
                    finished_at: None,
                },
                spec,
                bytes: None,
            };
            if self.immediate {
                Self::run(&mut job, now);
            }
            let mut jobs = self.jobs.write();
            if jobs.len() >= MAX_JOBS {
                return Err("the renderer queue is full".to_owned());
            }
            jobs.insert(job_ref.clone(), job);
            Ok(job_ref)
        })
    }

    fn status<'a>(&'a self, job: &'a str) -> BoxFuture<'a, Result<Option<JobStatus>, String>> {
        Box::pin(async move { Ok(self.jobs.read().get(job).map(|j| j.status.clone())) })
    }
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let d = i64::from(d);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// Civil date of a day count since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era.saturating_mul(400);
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y.saturating_add(1) } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// The next run of a schedule strictly after `now`.
pub fn next_run(
    now: Timestamp,
    cadence: Cadence,
    hour_utc: u8,
    weekday: Option<Weekday>,
    day_of_month: Option<u8>,
) -> Option<Timestamp> {
    let secs = now.unix_seconds();
    let today = secs.div_euclid(86_400);
    let at = |day: i64| {
        day.checked_mul(86_400)
            .and_then(|s| s.checked_add(i64::from(hour_utc) * 3600))
    };
    let candidate = match cadence {
        Cadence::Daily => (0..=1)
            .filter_map(|k| at(today.saturating_add(k)))
            .find(|s| *s > secs)?,
        Cadence::Weekly => {
            let want = i64::from(weekday?.index());
            (0..=7)
                .map(|k| today.saturating_add(k))
                // 1970-01-01 was a Thursday (index 3 with Monday = 0).
                .filter(|d| (d.saturating_add(3)).rem_euclid(7) == want)
                .filter_map(at)
                .find(|s| *s > secs)?
        }
        Cadence::Monthly => {
            let dom = u32::from(day_of_month?);
            let (y, m, _) = civil_from_days(today);
            let this = at(days_from_civil(y, m, dom))?;
            if this > secs {
                this
            } else {
                let (ny, nm) = if m == 12 {
                    (y.saturating_add(1), 1)
                } else {
                    (y, m + 1)
                };
                at(days_from_civil(ny, nm, dom))?
            }
        }
    };
    Timestamp::from_unix_seconds(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        Timestamp::parse(s).unwrap()
    }

    #[test]
    fn calendar_round_trip() {
        for z in [-1_000_000i64, -1, 0, 1, 19_723, 20_454, 2_000_000] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2026, 1, 1), 20_454);
    }

    #[test]
    fn next_runs() {
        // 2026-01-01 is a Thursday.
        let now = ts("2026-01-01T10:00:00Z");
        assert_eq!(
            next_run(now, Cadence::Daily, 9, None, None),
            Some(ts("2026-01-02T09:00:00Z"))
        );
        assert_eq!(
            next_run(now, Cadence::Daily, 11, None, None),
            Some(ts("2026-01-01T11:00:00Z"))
        );
        assert_eq!(
            next_run(now, Cadence::Weekly, 8, Some(Weekday::Monday), None),
            Some(ts("2026-01-05T08:00:00Z"))
        );
        assert_eq!(
            next_run(now, Cadence::Weekly, 8, Some(Weekday::Thursday), None),
            Some(ts("2026-01-08T08:00:00Z"))
        );
        assert_eq!(
            next_run(now, Cadence::Monthly, 6, None, Some(1)),
            Some(ts("2026-02-01T06:00:00Z"))
        );
        assert_eq!(
            next_run(
                ts("2026-12-20T00:00:00Z"),
                Cadence::Monthly,
                6,
                None,
                Some(15)
            ),
            Some(ts("2027-01-15T06:00:00Z"))
        );
        assert_eq!(next_run(now, Cadence::Weekly, 8, None, None), None);
    }
}
