//! The report renderer port (rendering is a long job: queued, then polled) and its in-memory
//! implementation, plus the calendar arithmetic of schedules.

use std::cell::RefCell;
use std::collections::BTreeMap;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::content::{ReportContent, when};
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
    /// What the report says, gathered when it was requested.
    #[serde(default)]
    pub content: ReportContent,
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

/// In-memory renderer: lays out the job's content with [`render`] and keeps the bytes in
/// memory (tests and development). By default it renders on enqueue;
/// [`MemoryReportRenderer::queued`] keeps jobs queued until [`run_pending`] runs.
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

/// Markdown text that stays text: the characters that open emphasis, code, HTML, links,
/// images, tables and autolinks (`http:`, `www.`, `user@host`) are escaped.
fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: [char; 3] = [' '; 3];
    for c in s.chars() {
        let www = c == '.' && prev.iter().all(|p| p.eq_ignore_ascii_case(&'w'));
        if www
            || matches!(
                c,
                '\\' | '`'
                    | '*'
                    | '_'
                    | '~'
                    | '<'
                    | '>'
                    | '&'
                    | '('
                    | ')'
                    | '|'
                    | '!'
                    | ':'
                    | '@'
                    | '#'
                    | '{'
                    | '}'
            )
        {
            out.push('\\');
        }
        out.push(c);
        prev = [prev[1], prev[2], c];
    }
    out
}

/// Section titles of each kind (the structure docs/05 §2.15 names).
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

fn kind_name(kind: ReportKind) -> &'static str {
    match kind {
        ReportKind::WeeklySocDigest => "Weekly SOC digest",
        ReportKind::MonthlyManagement => "Monthly management report",
        ReportKind::Vulnerability => "Vulnerability report",
        ReportKind::Actor => "Actor report",
    }
}

/// `content` with every text passed through `clean`.
fn scrubbed(content: &ReportContent, clean: &dyn Fn(&str) -> String) -> ReportContent {
    let mut c = content.clone();
    for s in &mut c.sections {
        s.title = clean(&s.title);
        for f in &mut s.facts {
            f.label = clean(&f.label);
            f.value = clean(&f.value);
        }
        for n in &mut s.notes {
            *n = clean(n);
        }
        for t in &mut s.tables {
            t.caption = clean(&t.caption);
            for col in &mut t.columns {
                *col = clean(col);
            }
            for row in &mut t.rows {
                for cell in row {
                    *cell = clean(cell);
                }
            }
        }
    }
    c
}

fn markdown(title: &str, header: &[(String, String)], c: &ReportContent) -> String {
    let mut s = format!("# {}\n\n", md_escape(title));
    for (k, v) in header {
        s.push_str(&format!("- **{}:** {}\n", md_escape(k), md_escape(v)));
    }
    if !c.unavailable.is_empty() {
        s.push_str(&format!(
            "\n_Sources that did not answer: {}._\n",
            md_escape(&c.unavailable.join(", "))
        ));
    }
    if c.truncated {
        s.push_str("\n_Some counts are lower bounds\\: a scan stopped at its cap._\n");
    }
    for sec in &c.sections {
        s.push_str(&format!("\n## {}\n\n", md_escape(&sec.title)));
        for f in &sec.facts {
            s.push_str(&format!(
                "- **{}:** {}\n",
                md_escape(&f.label),
                md_escape(&f.value)
            ));
        }
        if !sec.facts.is_empty() {
            s.push('\n');
        }
        for n in &sec.notes {
            s.push_str(&format!("_Note\\:_ {}\n\n", md_escape(n)));
        }
        for t in &sec.tables {
            s.push_str(&format!("**{}**\n\n", md_escape(&t.caption)));
            let cols: Vec<String> = t.columns.iter().map(|c| md_escape(c)).collect();
            s.push_str(&format!("| {} |\n", cols.join(" | ")));
            s.push_str(&format!("|{}\n", " --- |".repeat(cols.len().max(1))));
            for row in &t.rows {
                let cells: Vec<String> = row.iter().map(|c| md_escape(c)).collect();
                s.push_str(&format!("| {} |\n", cells.join(" | ")));
            }
            if t.omitted > 0 {
                s.push_str(&format!("\n_{} more rows not shown._\n", t.omitted));
            }
            s.push('\n');
        }
    }
    s
}

fn html(title: &str, header: &[(String, String)], c: &ReportContent) -> String {
    let e = html_escape;
    let mut s = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'\"><title>{t}</title><style>\
         body{{font-family:sans-serif;max-width:60em;margin:2em auto;color:#222}}\
         table{{border-collapse:collapse;margin:.5em 0 1.5em}}\
         th,td{{border-bottom:1px solid #ccc;padding:.2em .6em;text-align:left;\
         vertical-align:top}}dt{{font-weight:bold}}.note{{color:#555}}\
         </style></head><body><h1>{t}</h1><dl>",
        t = e(title)
    );
    for (k, v) in header {
        s.push_str(&format!("<dt>{}</dt><dd>{}</dd>", e(k), e(v)));
    }
    s.push_str("</dl>");
    if !c.unavailable.is_empty() {
        s.push_str(&format!(
            "<p class=\"note\">Sources that did not answer: {}.</p>",
            e(&c.unavailable.join(", "))
        ));
    }
    if c.truncated {
        s.push_str(
            "<p class=\"note\">Some counts are lower bounds: a scan stopped at its cap.</p>",
        );
    }
    for sec in &c.sections {
        s.push_str(&format!("<h2>{}</h2>", e(&sec.title)));
        if !sec.facts.is_empty() {
            s.push_str("<dl>");
            for f in &sec.facts {
                s.push_str(&format!("<dt>{}</dt><dd>{}</dd>", e(&f.label), e(&f.value)));
            }
            s.push_str("</dl>");
        }
        for n in &sec.notes {
            s.push_str(&format!("<p class=\"note\">{}</p>", e(n)));
        }
        for t in &sec.tables {
            s.push_str(&format!(
                "<table><caption>{}</caption><thead><tr>",
                e(&t.caption)
            ));
            for col in &t.columns {
                s.push_str(&format!("<th>{}</th>", e(col)));
            }
            s.push_str("</tr></thead><tbody>");
            for row in &t.rows {
                s.push_str("<tr>");
                for cell in row {
                    s.push_str(&format!("<td>{}</td>", e(cell)));
                }
                s.push_str("</tr>");
            }
            s.push_str("</tbody></table>");
            if t.omitted > 0 {
                s.push_str(&format!(
                    "<p class=\"note\">{} more rows not shown.</p>",
                    t.omitted
                ));
            }
        }
    }
    s.push_str("</body></html>");
    s
}

/// Renders a job (pure): the content gathered at request time, passed through the
/// operational-security filter, laid out in the requested format.
pub fn render(job: &RenderJob) -> Result<(String, Vec<u8>), String> {
    let filter = job.opsec.as_ref().map(OpsecFilter::new);
    // One document: what reading it may cost is counted over all its texts.
    let session = filter.as_ref().map(|f| RefCell::new(f.session()));
    let clean = |s: &str| match &session {
        Some(f) => f.borrow_mut().scrub(s).0,
        None => s.to_owned(),
    };
    let title = clean(&job.title);
    let subject = job.subject.as_deref().map(clean);
    let content = scrubbed(&job.content, &clean);
    let mut header: Vec<(String, String)> = vec![
        ("Kind".to_owned(), kind_name(job.kind).to_owned()),
        (
            "Period".to_owned(),
            format!("{} to {} (UTC)", when(job.period.from), when(job.period.to)),
        ),
    ];
    if let Some(subj) = &subject {
        header.push(("Subject".to_owned(), subj.clone()));
    }
    header.push(("Report".to_owned(), job.report_id.to_string()));
    if let Some(at) = content.generated_at {
        header.push(("Generated".to_owned(), format!("{} (UTC)", when(at))));
    }
    match job.format {
        ReportFormat::Pdf => Ok((
            "application/pdf".to_owned(),
            super::pdf::render(&title, &header, &content, content.generated_at),
        )),
        ReportFormat::Markdown => Ok((
            "text/markdown".to_owned(),
            markdown(&title, &header, &content).into_bytes(),
        )),
        ReportFormat::Html => Ok((
            "text/html".to_owned(),
            html(&title, &header, &content).into_bytes(),
        )),
        ReportFormat::Json => {
            let doc = serde_json::json!({
                "report": job.report_id,
                "kind": job.kind,
                "title": title,
                "period": job.period,
                "subject": subject,
                "generated_at": content.generated_at,
                "sections": content.sections,
                "unavailable": content.unavailable,
                "truncated": content.truncated,
            });
            serde_json::to_vec(&doc)
                .map(|b| ("application/json".to_owned(), b))
                .map_err(|e| format!("the report could not be serialised: {e}"))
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

/// Most bytes a rendered report may have.
pub const MAX_OUTPUT_BYTES: usize = 64 << 20;

/// [`ReportRenderer`] whose output goes to the object store: jobs render on a background task
/// with [`render`], the bytes are written to `objects` (content-addressed: `ReportOutput.sha256`
/// is the object's address) and the job state is kept in `jobs`, so it survives a restart.
/// The output leaves through the audited `GET /api/v1/objects/{sha256}`, as an attachment,
/// never as a page of the API's origin.
pub struct StoredReportRenderer {
    objects: std::sync::Arc<dyn rsh_core::ports::ObjectStore>,
    jobs: std::sync::Arc<dyn crate::store::Repository<JobStatus>>,
    restricted: std::sync::Arc<dyn crate::store::Repository<super::access::RestrictedObject>>,
    env: std::sync::Arc<dyn rsh_base::Env>,
}

impl StoredReportRenderer {
    /// A renderer writing to `objects`, keeping job states in `jobs`, and recording in
    /// `restricted` the files that keep internals.
    pub fn new(
        objects: std::sync::Arc<dyn rsh_core::ports::ObjectStore>,
        jobs: std::sync::Arc<dyn crate::store::Repository<JobStatus>>,
        restricted: std::sync::Arc<dyn crate::store::Repository<super::access::RestrictedObject>>,
        env: std::sync::Arc<dyn rsh_base::Env>,
    ) -> Self {
        Self {
            objects,
            jobs,
            restricted,
            env,
        }
    }

    async fn finish(
        jobs: &dyn crate::store::Repository<JobStatus>,
        key: &str,
        f: impl Fn(&mut JobStatus),
    ) {
        for _ in 0..2 {
            let Ok(Some(cur)) = jobs.get(key).await else {
                return;
            };
            let mut next = cur.value.clone();
            f(&mut next);
            match jobs.update(key, cur.revision, next).await {
                Ok(_) => return,
                Err(crate::store::StoreError::Conflict { .. }) => continue,
                Err(e) => {
                    tracing::error!(error = %e, job = key, "report job not updated");
                    return;
                }
            }
        }
    }
}

impl ReportRenderer for StoredReportRenderer {
    fn enqueue(&self, spec: RenderJob) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let job_ref = format!("render:{}", spec.report_id);
            let status = JobStatus {
                job: job_ref.clone(),
                state: RenderState::Queued,
                output: None,
                detail: None,
                finished_at: None,
            };
            match self.jobs.get(&job_ref).await.map_err(|e| e.to_string())? {
                Some(cur) => self
                    .jobs
                    .update(&job_ref, cur.revision, status)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())?,
                None => self
                    .jobs
                    .insert(&job_ref, status)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())?,
            }
            let objects = self.objects.clone();
            let jobs = self.jobs.clone();
            let restricted = self.restricted.clone();
            // A job without the filter's inventory keeps internals.
            let internals = spec.opsec.is_none().then_some(spec.report_id);
            let env = self.env.clone();
            let key = job_ref.clone();
            tokio::spawn(async move {
                Self::finish(jobs.as_ref(), &key, |s| s.state = RenderState::Running).await;
                let rendered = tokio::task::spawn_blocking(move || render(&spec))
                    .await
                    .unwrap_or_else(|_| Err("the renderer stopped".to_owned()))
                    .and_then(|(media, bytes)| {
                        if bytes.len() > MAX_OUTPUT_BYTES {
                            Err(format!(
                                "the report is larger than {MAX_OUTPUT_BYTES} bytes"
                            ))
                        } else {
                            Ok((media, bytes))
                        }
                    });
                let outcome = match rendered {
                    Ok((media_type, bytes)) => {
                        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                        objects
                            .put(bytes::Bytes::from(bytes))
                            .await
                            .map(|o| ReportOutput {
                                media_type,
                                size,
                                sha256: o.sha256.to_hex(),
                            })
                            .map_err(|e| {
                                tracing::error!(error = %e, job = %key, "report output not stored");
                                "the report could not be stored".to_owned()
                            })
                    }
                    Err(e) => Err(e),
                };
                let outcome = match (outcome, internals) {
                    (Ok(out), Some(report_id)) => {
                        // Who may download it is recorded before anybody can learn its address.
                        match restricted
                            .insert(&out.sha256, super::access::RestrictedObject { report_id })
                            .await
                        {
                            Ok(_) | Err(crate::store::StoreError::AlreadyExists) => Ok(out),
                            Err(e) => {
                                tracing::error!(error = %e, job = %key, "report output not restricted");
                                Err("the report could not be stored".to_owned())
                            }
                        }
                    }
                    (outcome, _) => outcome,
                };
                let now = Timestamp::now(env.as_ref());
                Self::finish(jobs.as_ref(), &key, |s| {
                    match &outcome {
                        Ok(out) => {
                            s.state = RenderState::Ready;
                            s.output = Some(out.clone());
                        }
                        Err(e) => {
                            s.state = RenderState::Failed;
                            s.detail = Some(e.clone());
                        }
                    }
                    s.finished_at = Some(now);
                })
                .await;
            });
            Ok(job_ref)
        })
    }

    fn status<'a>(&'a self, job: &'a str) -> BoxFuture<'a, Result<Option<JobStatus>, String>> {
        Box::pin(async move {
            Ok(self
                .jobs
                .get(job)
                .await
                .map_err(|e| e.to_string())?
                .map(|v| v.value))
        })
    }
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
