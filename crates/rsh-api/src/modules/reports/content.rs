//! What a report says: sections of facts, tables and notes, gathered from the platform's own
//! read ports when the report is requested ([`gather`]) and laid out by the renderer in every
//! format.
//!
//! The sources are the ones the console reads: the overview's computation (activity, alerts,
//! honeytoken trips, novelty, exposure call-outs, decoy health, fidelity), the clustering
//! engine (actors, campaigns), the exploit statistics and the exposure correlator, the trip
//! store and the feeds. A source that does not answer is named in
//! [`ReportContent::unavailable`] and its sections say so; the report is still produced.
//!
//! Everything is bounded ([`MAX_ROWS`] rows per table, [`MAX_CELL_CHARS`] characters per cell).
//! Values that come from attackers (tool names, fingerprints, payload labels) are plain text:
//! the renderer escapes them for the format and passes every string through the
//! operational-security filter. Decoy identities and the systems where tokens were seen are
//! only included when the report keeps internals.

use std::collections::BTreeMap;
use std::time::Duration;

use rsh_core::{ActorId, Timestamp};
use serde::{Deserialize, Serialize};

use super::model::{ReportKind, ReportPeriod};
use super::render::{civil_from_days, sections};
use crate::app::Ctx;
use crate::error::clip;
use crate::list::filter::{Cmp, Filter, Predicate, Term};
use crate::list::{FieldSet, ListQuery, SortSpec};
use crate::modules::actors::model::SessionBrief;
use crate::modules::actors::store::{ClusterPort, actor_fields, campaign_fields};
use crate::modules::exploits::exposure::{ExposureCorrelator, ExposureQuery};
use crate::modules::exploits::model::ExposureMatch;
use crate::modules::honeytokens::model::{TripStore, trip_fields};
use crate::modules::overview::{self, Overview, Period, Trend, TrendRow};
use crate::modules::sessions::model::{SessionStore, session_fields};
use crate::modules::sharing::model::{Feed, FeedOrigin, entry_fields};
use crate::modules::sharing::ports::{PipelineFeeds, PublicationEngine};
use crate::store::Repository;

/// Most rows of a table (the rest is counted in [`Table::omitted`]).
pub const MAX_ROWS: usize = 200;
/// Most characters of a cell, a fact or a note.
pub const MAX_CELL_CHARS: usize = 300;
/// Most facts of a section.
pub const MAX_FACTS: usize = 60;
/// Most tables of a section.
pub const MAX_TABLES: usize = 10;
/// Most notes of a section.
pub const MAX_NOTES: usize = 10;
/// Rows read from a list port for one table.
const LIST_ROWS: usize = 50;
/// Feeds read for the published-indicators table.
const MAX_FEEDS: usize = 200;
/// Assets counted for a vulnerability's exposure.
const EXPOSURE_ASSETS: usize = 5000;
/// Actor identifiers taken from an actor's lineage.
const MAX_LINEAGE: usize = 50;

/// The content of a report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReportContent {
    /// When it was gathered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<Timestamp>,
    /// Sections, in the order of the kind.
    pub sections: Vec<ReportSection>,
    /// Sources that did not answer.
    #[serde(default)]
    pub unavailable: Vec<String>,
    /// Some counts are lower bounds (a scan stopped at its cap).
    #[serde(default)]
    pub truncated: bool,
}

/// One section.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReportSection {
    /// Title.
    pub title: String,
    /// Key figures.
    #[serde(default)]
    pub facts: Vec<Fact>,
    /// Tables.
    #[serde(default)]
    pub tables: Vec<Table>,
    /// Remarks (what is missing and why).
    #[serde(default)]
    pub notes: Vec<String>,
}

/// A labelled value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fact {
    /// Label.
    pub label: String,
    /// Value.
    pub value: String,
}

/// A table.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Table {
    /// Caption.
    pub caption: String,
    /// Column headers.
    pub columns: Vec<String>,
    /// Rows, as many cells as columns.
    pub rows: Vec<Vec<String>>,
    /// Rows left out ([`MAX_ROWS`]).
    #[serde(default)]
    pub omitted: u64,
}

impl ReportSection {
    fn new(title: &str) -> Self {
        Self {
            title: title.to_owned(),
            ..Self::default()
        }
    }

    fn fact(&mut self, label: &str, value: impl std::fmt::Display) {
        if self.facts.len() < MAX_FACTS {
            self.facts.push(Fact {
                label: label.to_owned(),
                value: cell(&value.to_string()),
            });
        }
    }

    fn list_fact(&mut self, label: &str, values: &[String]) {
        if !values.is_empty() {
            self.fact(label, values.join(", "));
        }
    }

    fn note(&mut self, text: &str) {
        if self.notes.len() < MAX_NOTES && !self.notes.iter().any(|n| n == text) {
            self.notes.push(cell(text));
        }
    }

    fn table(&mut self, t: Table) {
        if self.tables.len() < MAX_TABLES {
            self.tables.push(t);
        }
    }
}

impl Table {
    fn new(caption: &str, columns: &[&str]) -> Self {
        Self {
            caption: caption.to_owned(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows: Vec::new(),
            omitted: 0,
        }
    }

    fn row(&mut self, cells: Vec<String>) {
        if self.rows.len() >= MAX_ROWS {
            self.omitted = self.omitted.saturating_add(1);
            return;
        }
        let mut cells: Vec<String> = cells.iter().map(|c| cell(c)).collect();
        cells.resize(self.columns.len(), String::new());
        self.rows.push(cells);
    }
}

impl ReportContent {
    fn unavailable(&mut self, source: &str) {
        if !self.unavailable.iter().any(|u| u == source) {
            self.unavailable.push(source.to_owned());
        }
    }
}

/// A cell: control characters become spaces, at most [`MAX_CELL_CHARS`] characters.
fn cell(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    clip(flat.trim(), MAX_CELL_CHARS)
}

/// The wire name of an enumeration value (its serde form).
fn label<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

fn opt_label<T: Serialize>(v: Option<&T>) -> String {
    v.map(label).unwrap_or_default()
}

/// `YYYY-MM-DD HH:MM` (UTC).
pub fn when(t: Timestamp) -> String {
    let secs = t.unix_seconds();
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}

/// `YYYY-MM-DD` (UTC).
pub fn day(t: Timestamp) -> String {
    let (y, m, d) = civil_from_days(t.unix_seconds().div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

fn opt_when(t: Option<Timestamp>) -> String {
    t.map(when).unwrap_or_default()
}

/// `+12 (+50.0 %)`.
fn change(t: &Trend) -> String {
    let sign = if t.delta > 0 { "+" } else { "" };
    match t.change_percent {
        Some(p) => format!("{sign}{} ({sign}{p:.1} %)", t.delta),
        None => format!("{sign}{}", t.delta),
    }
}

fn trend_table(caption: &str, key: &str, rows: &[TrendRow]) -> Table {
    let mut t = Table::new(caption, &[key, "This period", "Previous period", "Change"]);
    for r in rows {
        t.row(vec![
            r.key.clone(),
            r.trend.current.to_string(),
            r.trend.previous.to_string(),
            change(&r.trend),
        ]);
    }
    t
}

fn date_range(set: &FieldSet, field: &str, from: Timestamp, to: Timestamp) -> Option<Filter> {
    let (i, _) = set.get(field)?;
    let t = |cmp, at| {
        Filter::Term(Term {
            field: Some(i),
            predicate: Predicate::Date(cmp, at),
        })
    };
    Some(Filter::And(vec![t(Cmp::Ge, from), t(Cmp::Lt, to)]))
}

fn query(
    set: &'static FieldSet,
    limit: usize,
    date: &str,
    p: ReportPeriod,
    sort: &str,
) -> ListQuery {
    let mut q = ListQuery::all(set, limit);
    q.filter = date_range(set, date, p.from, p.to);
    if let Ok(s) = SortSpec::parse(sort, set) {
        q.sort = s;
    }
    q
}

/// The period of the same length before `p`.
fn previous(p: ReportPeriod) -> Period {
    let span = p.to.duration_since(p.from).unwrap_or(Duration::ZERO);
    Period {
        from: p.from.checked_sub(span).unwrap_or(p.from),
        to: p.from,
    }
}

/// Gathers the content of a report of `kind` over `period` (`subject` already checked against
/// the kind). `internals` keeps decoy identities and the systems where tokens were seen.
pub async fn gather(
    ctx: &Ctx,
    kind: ReportKind,
    period: ReportPeriod,
    subject: Option<&str>,
    internals: bool,
) -> ReportContent {
    let mut out = ReportContent {
        generated_at: Some(ctx.now()),
        ..ReportContent::default()
    };
    let mut secs: Vec<ReportSection> = sections(kind)
        .iter()
        .map(|t| ReportSection::new(t))
        .collect();
    match kind {
        ReportKind::WeeklySocDigest => digest(ctx, period, internals, &mut secs, &mut out).await,
        ReportKind::MonthlyManagement => management(ctx, period, &mut secs, &mut out).await,
        ReportKind::Vulnerability => {
            vulnerability(ctx, period, subject.unwrap_or(""), &mut secs, &mut out).await
        }
        ReportKind::Actor => {
            actor(
                ctx,
                period,
                subject.unwrap_or(""),
                internals,
                &mut secs,
                &mut out,
            )
            .await
        }
    }
    for s in &mut secs {
        if s.facts.is_empty() && s.tables.is_empty() && s.notes.is_empty() {
            s.note("Nothing was recorded for this section in the period.");
        }
    }
    out.sections = secs;
    out
}

/// The overview of the period (compared with the one before), or `None` with the reason noted.
async fn overview_of(ctx: &Ctx, period: ReportPeriod, out: &mut ReportContent) -> Option<Overview> {
    let cur = Period {
        from: period.from,
        to: period.to,
    };
    match overview::compute(ctx, cur, previous(period)).await {
        Ok(o) => {
            for u in &o.unavailable {
                out.unavailable(u);
            }
            out.truncated |= o.truncated;
            Some(o)
        }
        Err(e) => {
            tracing::warn!(code = %e.code, "report: activity statistics unavailable");
            out.unavailable("activity");
            None
        }
    }
}

fn down(s: &mut ReportSection, what: &str) {
    s.note(&format!(
        "The {what} did not answer; this section is incomplete."
    ));
}

fn get(secs: &mut [ReportSection], i: usize) -> Option<&mut ReportSection> {
    secs.get_mut(i)
}

async fn digest(
    ctx: &Ctx,
    period: ReportPeriod,
    internals: bool,
    secs: &mut [ReportSection],
    out: &mut ReportContent,
) {
    let ov = overview_of(ctx, period, out).await;
    let failed = |name: &str| {
        ov.as_ref()
            .is_none_or(|o| o.unavailable.iter().any(|u| u == name))
    };
    if let Some(s) = get(secs, 0) {
        match &ov {
            Some(o) if !failed("signals") => alerts_section(s, o),
            _ => down(s, "alert repository"),
        }
    }
    if let Some(s) = get(secs, 1) {
        match &ov {
            Some(o) => exploited(s, o, failed("exploits")),
            None => down(s, "activity statistics"),
        }
    }
    if let Some(s) = get(secs, 2) {
        if let Some(o) = &ov {
            let mut t = Table::new(
                "Most active actors",
                &["Actor", "Name", "Sessions", "Previous period", "Change"],
            );
            for a in &o.top_actors {
                t.row(vec![
                    a.id.to_string(),
                    a.name.clone().unwrap_or_default(),
                    a.sessions.current.to_string(),
                    a.sessions.previous.to_string(),
                    change(&a.sessions),
                ]);
            }
            if !t.rows.is_empty() {
                s.table(t);
            }
        }
        new_actors(ctx, period, s, out).await;
    }
    if let Some(s) = get(secs, 3) {
        if let Some(o) = &ov
            && !failed("signals")
        {
            s.fact("Token trips", o.token_trips.current);
            s.fact("Token trips, previous period", o.token_trips.previous);
            s.fact("Sessions on internal decoys", o.internal_hits.current);
            s.fact(
                "Sessions on internal decoys, previous period",
                o.internal_hits.previous,
            );
        }
        trips(ctx, period, internals, s, out).await;
    }
    if let Some(s) = get(secs, 4) {
        published(ctx, period, s, out).await;
    }
}

fn alerts_section(s: &mut ReportSection, o: &Overview) {
    let cur: u64 = o
        .alerts
        .iter()
        .map(|r| r.trend.current)
        .fold(0, u64::saturating_add);
    let prev: u64 = o
        .alerts
        .iter()
        .map(|r| r.trend.previous)
        .fold(0, u64::saturating_add);
    s.fact("Alerts raised", cur);
    s.fact("Alerts raised, previous period", prev);
    if !o.alerts.is_empty() {
        s.table(trend_table("Alerts by severity", "Severity", &o.alerts));
    }
}

fn exploited(s: &mut ReportSection, o: &Overview, exploits_down: bool) {
    if !o.by_exploit.is_empty() {
        s.table(trend_table(
            "Sessions by vulnerability",
            "Vulnerability",
            &o.by_exploit,
        ));
    }
    if exploits_down {
        down(s, "exploit statistics");
        return;
    }
    if let Some(n) = o.new_exploit_count {
        s.fact("Vulnerabilities first seen in the period", n);
    }
    let mut t = Table::new(
        "First seen in the period",
        &["Vulnerability", "Title", "First seen", "Sessions"],
    );
    for e in &o.new_exploits {
        t.row(vec![
            e.vuln.clone(),
            e.title.clone().unwrap_or_default(),
            when(e.first_seen),
            e.sessions.to_string(),
        ]);
    }
    if !t.rows.is_empty() {
        s.table(t);
    }
}

async fn new_actors(
    ctx: &Ctx,
    period: ReportPeriod,
    s: &mut ReportSection,
    out: &mut ReportContent,
) {
    let Ok(port) = ctx.port::<dyn ClusterPort>() else {
        out.unavailable("actors");
        down(s, "clustering engine");
        return;
    };
    let q = query(actor_fields(), LIST_ROWS, "first_seen", period, "-sessions");
    match port.list_actors(&q, false).await {
        Ok(page) => {
            if let Some(n) = page.total {
                s.fact("Actors first seen in the period", n);
            }
            let mut t = Table::new(
                "Actors first seen in the period",
                &[
                    "Actor",
                    "Name",
                    "First seen",
                    "Sessions",
                    "Sources",
                    "Vulnerabilities",
                ],
            );
            for a in page.items {
                t.row(vec![
                    a.id.to_string(),
                    a.name.unwrap_or_default(),
                    opt_when(a.first_seen),
                    a.sessions.to_string(),
                    a.source_count.to_string(),
                    a.vulns.join(", "),
                ]);
            }
            if !t.rows.is_empty() {
                s.table(t);
            }
        }
        Err(_) => {
            out.unavailable("actors");
            down(s, "clustering engine");
        }
    }
    let q = query(campaign_fields(), LIST_ROWS, "start", period, "-start");
    match port.list_campaigns(&q).await {
        Ok(page) => {
            if let Some(n) = page.total {
                s.fact("Campaigns started in the period", n);
            }
            let mut t = Table::new(
                "Campaigns started in the period",
                &[
                    "Campaign",
                    "Start",
                    "Ongoing",
                    "Actors",
                    "Sources",
                    "Vulnerabilities",
                    "Products",
                ],
            );
            for c in page.items {
                t.row(vec![
                    c.id.to_string(),
                    when(c.start),
                    if c.ongoing { "yes" } else { "no" }.to_owned(),
                    c.actor_count.to_string(),
                    c.source_count.to_string(),
                    c.vulns.join(", "),
                    c.products.join(", "),
                ]);
            }
            if !t.rows.is_empty() {
                s.table(t);
            }
        }
        Err(_) => {
            out.unavailable("campaigns");
            down(s, "campaign store");
        }
    }
}

async fn trips(
    ctx: &Ctx,
    period: ReportPeriod,
    internals: bool,
    s: &mut ReportSection,
    out: &mut ReportContent,
) {
    let Ok(port) = ctx.port::<dyn TripStore>() else {
        out.unavailable("honeytokens");
        down(s, "trip store");
        return;
    };
    let q = query(trip_fields(), LIST_ROWS, "at", period, "-at");
    let Ok(page) = port.search(&q).await else {
        out.unavailable("honeytokens");
        down(s, "trip store");
        return;
    };
    let mut cols = vec![
        "When",
        "Token",
        "Kind",
        "Observed on",
        "Method",
        "Source",
        "Session",
    ];
    if internals {
        cols.push("Observed system");
    }
    let mut t = Table::new("Most recent trips", &cols);
    for trip in page.items {
        let mut row = vec![
            when(trip.at),
            trip.token_id.to_string(),
            label(&trip.kind),
            label(&trip.observed_on),
            label(&trip.method),
            trip.source_ip.map(|i| i.to_string()).unwrap_or_default(),
            trip.session_id.map(|i| i.to_string()).unwrap_or_default(),
        ];
        if internals {
            row.push(trip.observed_system);
        }
        t.row(row);
    }
    if let Some(n) = page.total {
        t.omitted = t
            .omitted
            .max(n.saturating_sub(u64::try_from(t.rows.len()).unwrap_or(0)));
    }
    if !t.rows.is_empty() {
        s.table(t);
    }
}

/// Feeds with the entries first seen in the period and the live entries.
async fn published(
    ctx: &Ctx,
    period: ReportPeriod,
    s: &mut ReportSection,
    out: &mut ReportContent,
) {
    let mut feeds: Vec<Feed> = match ctx.port::<dyn Repository<Feed>>() {
        Ok(repo) => match repo.scan(MAX_FEEDS).await {
            Ok(rows) => rows.into_iter().map(|(_, v)| v.value).collect(),
            Err(_) => {
                out.unavailable("feeds");
                down(s, "feed repository");
                Vec::new()
            }
        },
        Err(_) => Vec::new(),
    };
    let pipeline = ctx.state.port::<dyn PipelineFeeds>();
    if let Some(p) = &pipeline {
        match p.feeds().await {
            Ok(more) => feeds.extend(more.into_iter().take(MAX_FEEDS)),
            Err(_) => {
                out.unavailable("pipeline_feeds");
                down(s, "pipeline feed store");
            }
        }
    }
    let engine = ctx.port::<dyn PublicationEngine>().ok();
    let q = query(entry_fields(), 1, "first_seen", period, "-first_seen");
    let mut t = Table::new(
        "Feeds",
        &[
            "Feed",
            "Origin",
            "Purpose",
            "Audience",
            "First seen in the period",
            "Live entries",
        ],
    );
    let (mut new_total, mut live_total) = (0u64, 0u64);
    for f in feeds {
        let counts = match (f.origin, &pipeline, &engine) {
            (FeedOrigin::Pipeline, Some(p), _) => {
                match (p.entries(f.id, &q).await, p.count(f.id).await) {
                    (Ok(page), Ok(n)) => Some((page.total, n)),
                    _ => None,
                }
            }
            (FeedOrigin::Api, _, Some(e)) => match (e.entries(f.id, &q).await, e.count(f.id).await)
            {
                (Ok(page), Ok(n)) => Some((page.total, n)),
                _ => None,
            },
            _ => None,
        };
        let (fresh, live) = match counts {
            Some((fresh, live)) => {
                new_total = new_total.saturating_add(fresh.unwrap_or(0));
                live_total = live_total.saturating_add(live);
                (
                    fresh
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "?".to_owned()),
                    live.to_string(),
                )
            }
            None => {
                out.unavailable("feeds");
                ("?".to_owned(), "?".to_owned())
            }
        };
        t.row(vec![
            f.name,
            f.origin.to_string(),
            label(&f.purpose),
            label(&f.audience),
            fresh,
            live,
        ]);
    }
    s.fact("Indicators first seen in the period, all feeds", new_total);
    s.fact("Live entries, all feeds", live_total);
    if !t.rows.is_empty() {
        s.table(t);
    }
}

async fn management(
    ctx: &Ctx,
    period: ReportPeriod,
    secs: &mut [ReportSection],
    out: &mut ReportContent,
) {
    let ov = overview_of(ctx, period, out).await;
    let failed = |name: &str| {
        ov.as_ref()
            .is_none_or(|o| o.unavailable.iter().any(|u| u == name))
    };
    if let Some(s) = get(secs, 0) {
        match &ov {
            Some(o) => {
                s.fact("Sessions", o.sessions.current);
                s.fact("Sessions, change", change(&o.sessions));
                s.fact("Distinct sources", o.sources.current);
                s.fact("Distinct sources, change", change(&o.sources));
                if let Some(n) = o.new_exploit_count {
                    s.fact("Vulnerabilities first seen", n);
                }
                if !failed("novelty") {
                    s.fact("Novel activity found", o.novelty.created.current);
                    s.fact("Novel activity awaiting triage", o.novelty.open);
                }
                if o.truncated {
                    s.note("Session counts are lower bounds: the scan stopped at its cap.");
                }
                for (caption, key, rows) in [
                    ("Sessions by product", "Product", &o.by_product),
                    ("Sessions by vulnerability", "Vulnerability", &o.by_exploit),
                    ("Sessions by severity", "Severity", &o.by_severity),
                    (
                        "Sessions by source class",
                        "Source class",
                        &o.by_source_class,
                    ),
                ] {
                    if !rows.is_empty() {
                        s.table(trend_table(caption, key, rows));
                    }
                }
            }
            None => down(s, "activity statistics"),
        }
    }
    if let Some(s) = get(secs, 1) {
        published(ctx, period, s, out).await;
        match &ov {
            Some(o) if !failed("signals") => {
                alerts_section(s, o);
                s.fact("Honeytoken trips detected", o.token_trips.current);
            }
            _ => down(s, "alert repository"),
        }
    }
    if let Some(s) = get(secs, 2) {
        match &ov {
            Some(o) if !failed("exposure") => {
                let mut t = Table::new(
                    "Exploited vulnerabilities matching our assets",
                    &[
                        "Vulnerability",
                        "Sessions",
                        "Our assets",
                        "Scanner confirmed",
                        "Internet facing",
                    ],
                );
                for e in &o.exposure {
                    t.row(vec![
                        e.vuln.clone(),
                        e.sessions.to_string(),
                        e.assets.to_string(),
                        e.scanner_confirmed.to_string(),
                        e.internet_facing.to_string(),
                    ]);
                }
                if t.rows.is_empty() {
                    s.note(
                        "None of the period's most exploited vulnerabilities matches an asset \
                         of the inventory.",
                    );
                } else {
                    s.table(t);
                }
            }
            _ => down(s, "exposure correlation"),
        }
    }
    if let Some(s) = get(secs, 3) {
        match &ov {
            Some(o) if !failed("status") => {
                s.fact("Decoys", o.decoys.total);
                s.fact("Healthy", o.decoys.healthy);
                s.fact("Degraded", o.decoys.degraded);
                s.fact("Down", o.decoys.down);
                s.fact("Burned", o.decoys.burned);
                s.fact("Fidelity", label(&o.fidelity.level));
                s.fact(
                    "Profiles below the fidelity gate",
                    o.fidelity.profiles_below_gate,
                );
                s.fact("Open fidelity misses", o.fidelity.open_misses);
                if let Some(at) = o.fidelity.as_of {
                    s.fact("Fidelity as of", when(at));
                }
            }
            _ => down(s, "fleet telemetry"),
        }
    }
}

async fn vulnerability(
    ctx: &Ctx,
    period: ReportPeriod,
    vuln: &str,
    secs: &mut [ReportSection],
    out: &mut ReportContent,
) {
    let detail = match crate::modules::exploits::load_exploit(ctx, vuln).await {
        Ok(d) => d,
        Err(e) => {
            let text = if !e.status().is_server_error() {
                format!("No activity is recorded for {}.", clip(vuln, 64))
            } else {
                out.unavailable("exploits");
                "The exploit statistics did not answer.".to_owned()
            };
            for s in secs.iter_mut() {
                s.note(&text);
            }
            return;
        }
    };
    let e = &detail.summary;
    if let Some(s) = get(secs, 0) {
        s.fact("Vulnerability", &e.vuln);
        if let Some(t) = &e.title {
            s.fact("Title", t);
        }
        s.list_fact("Products", &e.products);
        s.fact("First seen", when(e.first_seen));
        s.fact("Last seen", when(e.last_seen));
        s.fact("Sessions, all time", e.sessions);
        s.fact("Distinct sources, all time", e.sources);
        s.fact("Furthest stage", opt_label(e.max_stage.as_ref()));
        s.fact("Highest severity", opt_label(e.severity.as_ref()));
        s.fact(
            "Attribution",
            if e.certain { "certain" } else { "probable" },
        );
        s.fact("Detection rules", e.rule_count);
        let mut t = Table::new(
            "Volume per day in the period",
            &["Day", "Sessions", "Sources"],
        );
        let (mut n, mut first) = (0u64, true);
        for v in detail
            .volume
            .iter()
            .filter(|v| v.day >= period.from && v.day < period.to)
        {
            n = n.saturating_add(v.sessions);
            first = false;
            t.row(vec![
                day(v.day),
                v.sessions.to_string(),
                v.sources.to_string(),
            ]);
        }
        s.fact("Sessions in the period", n);
        if first {
            s.note("No session in the period.");
        } else {
            s.table(t);
        }
        if !detail.references.is_empty() {
            s.list_fact("References", &detail.references);
        }
    }
    if let Some(s) = get(secs, 1) {
        let mut t = Table::new("Sessions per furthest stage", &["Stage", "Sessions"]);
        for st in &detail.stages {
            t.row(vec![label(&st.stage), st.sessions.to_string()]);
        }
        if !t.rows.is_empty() {
            s.table(t);
        }
        let mut t = Table::new(
            "Payload variants",
            &[
                "Variant",
                "Label",
                "Sessions",
                "Sources",
                "First seen",
                "Last seen",
                "Furthest stage",
            ],
        );
        for v in &detail.variants {
            t.row(vec![
                v.id.clone(),
                v.label.clone().unwrap_or_default(),
                v.sessions.to_string(),
                v.sources.to_string(),
                when(v.first_seen),
                when(v.last_seen),
                opt_label(v.max_stage.as_ref()),
            ]);
        }
        if !t.rows.is_empty() {
            s.table(t);
        }
        s.list_fact("ATT&CK techniques", &detail.techniques);
        s.list_fact("Tools", &detail.tools);
    }
    if let Some(s) = get(secs, 2) {
        let mut t = Table::new(
            "Most active sources",
            &[
                "Source",
                "Address",
                "Class",
                "Sessions",
                "First seen",
                "Last seen",
            ],
        );
        for src in &detail.top_sources {
            t.row(vec![
                src.source.clone(),
                src.address.map(|a| a.to_string()).unwrap_or_default(),
                opt_label(src.class.as_ref()),
                src.sessions.to_string(),
                when(src.first_seen),
                when(src.last_seen),
            ]);
        }
        if !t.rows.is_empty() {
            s.table(t);
        }
        let actors: Vec<String> = detail.actors.iter().map(ToString::to_string).collect();
        s.list_fact("Actors", &actors);
        let campaigns: Vec<String> = detail.campaigns.iter().map(ToString::to_string).collect();
        s.list_fact("Campaigns", &campaigns);
    }
    if let Some(s) = get(secs, 3) {
        exposure(ctx, &detail, s, out).await;
    }
}

async fn exposure(
    ctx: &Ctx,
    detail: &crate::modules::exploits::model::ExploitDetail,
    s: &mut ReportSection,
    out: &mut ReportContent,
) {
    if detail.affected.is_empty() {
        s.note("The affected products and versions are not known: no asset can be matched.");
        return;
    }
    let mut t = Table::new(
        "Affected versions",
        &["Product", "Vendor", "Introduced", "Fixed", "Last affected"],
    );
    for a in &detail.affected {
        for r in &a.ranges {
            t.row(vec![
                a.product.clone(),
                a.vendor.clone().unwrap_or_default(),
                r.introduced.clone().unwrap_or_default(),
                r.fixed.clone().unwrap_or_default(),
                r.last_affected.clone().unwrap_or_default(),
            ]);
        }
    }
    if !t.rows.is_empty() {
        s.table(t);
    }
    let Ok(corr) = ctx.port::<dyn ExposureCorrelator>() else {
        out.unavailable("exposure");
        down(s, "exposure correlation");
        return;
    };
    let found = match corr
        .correlate(&ExposureQuery {
            vuln: detail.summary.vuln.clone(),
            affected: detail.affected.clone(),
            limit: EXPOSURE_ASSETS,
        })
        .await
    {
        Ok(f) => f,
        Err(_) => {
            out.unavailable("exposure");
            down(s, "exposure correlation");
            return;
        }
    };
    let count = |f: &dyn Fn(&crate::modules::exploits::model::ExposedAsset) -> bool| {
        found.assets.iter().filter(|a| f(a)).count()
    };
    s.fact("Matching assets", found.assets.len());
    s.fact(
        "Scanner confirmed",
        count(&|a| a.assessment == ExposureMatch::ScannerConfirmed),
    );
    s.fact(
        "Affected by version",
        count(&|a| a.assessment == ExposureMatch::Affected),
    );
    s.fact(
        "Version unknown",
        count(&|a| a.assessment == ExposureMatch::VersionUnknown),
    );
    s.fact(
        "Internet facing",
        count(&|a| a.internet_facing == Some(true)),
    );
    let mut groups: BTreeMap<(String, String, String), (u64, u64)> = BTreeMap::new();
    for a in &found.assets {
        let k = (
            clip(&a.product, 100),
            a.version
                .as_deref()
                .map(|v| clip(v, 60))
                .unwrap_or_default(),
            label(&a.assessment),
        );
        if groups.len() < MAX_ROWS || groups.contains_key(&k) {
            let e = groups.entry(k).or_insert((0, 0));
            e.0 = e.0.saturating_add(1);
            if a.internet_facing == Some(true) {
                e.1 = e.1.saturating_add(1);
            }
        }
    }
    let mut t = Table::new(
        "Matching assets by product and version",
        &[
            "Product",
            "Version",
            "Assessment",
            "Assets",
            "Internet facing",
        ],
    );
    for ((p, v, a), (n, i)) in groups {
        t.row(vec![p, v, a, n.to_string(), i.to_string()]);
    }
    if !t.rows.is_empty() {
        s.table(t);
    }
    let missing: Vec<String> = found
        .sources
        .iter()
        .filter(|x| !x.available)
        .map(|x| label(&x.source))
        .collect();
    if !missing.is_empty() {
        s.note(&format!(
            "Inventory sources that did not answer: {}.",
            missing.join(", ")
        ));
    }
    if found.truncated {
        s.note(&format!("Counted up to {EXPOSURE_ASSETS} assets."));
        out.truncated = true;
    }
    s.note("Asset names are in the audited exposure report of the console, not in this report.");
}

async fn actor(
    ctx: &Ctx,
    period: ReportPeriod,
    subject: &str,
    internals: bool,
    secs: &mut [ReportSection],
    out: &mut ReportContent,
) {
    let loaded = match subject.parse::<ActorId>() {
        Ok(id) => crate::modules::actors::load(ctx, id).await,
        Err(_) => Err(crate::error::ApiError::not_found("actor")),
    };
    let detail = match loaded {
        Ok(d) => d,
        Err(e) => {
            let text = if !e.status().is_server_error() {
                format!("No actor {} is known.", clip(subject, 64))
            } else {
                out.unavailable("actors");
                "The clustering engine did not answer.".to_owned()
            };
            for s in secs.iter_mut() {
                s.note(&text);
            }
            return;
        }
    };
    let a = &detail.summary;
    if let Some(s) = get(secs, 0) {
        s.fact("Actor", a.id);
        if let Some(n) = &a.name {
            s.fact("Name", n);
        }
        s.fact("Status", label(&a.status));
        s.fact("First seen", opt_when(a.first_seen));
        s.fact("Last seen", opt_when(a.last_seen));
        s.fact("Sessions, all time", a.sessions);
        s.fact("Sources", a.source_count);
        let classes: Vec<String> = a.source_classes.iter().map(label).collect();
        s.list_fact("Source classes", &classes);
        s.list_fact("Vulnerabilities", &a.vulns);
        if let Some(c) = a.cohesion {
            s.fact("Cohesion", format!("{c:.2}"));
        }
        s.fact(
            "Review required",
            if a.review_required { "yes" } else { "no" },
        );
        if let Some(m) = a.merged_into {
            s.fact("Merged into", m);
        }
        let campaigns: Vec<String> = detail
            .campaigns
            .iter()
            .map(|c| {
                format!(
                    "{} ({}{})",
                    c.id,
                    label(&c.role),
                    if c.ongoing { ", ongoing" } else { "" }
                )
            })
            .collect();
        s.list_fact("Campaigns", &campaigns);
        s.list_fact("Intelligence references", &detail.intel_refs);
    }
    if let Some(s) = get(secs, 1) {
        sessions_of(ctx, period, &detail, internals, s, out).await;
    }
    if let Some(s) = get(secs, 2) {
        for (caption, key, rows) in [
            ("ATT&CK techniques", "Technique", &detail.attack),
            ("Tools", "Tool", &detail.tool_counts),
            ("Products targeted", "Product", &detail.products),
        ] {
            let mut t = Table::new(caption, &[key, "Sources"]);
            for r in rows {
                t.row(vec![r.value.clone(), r.sources.to_string()]);
            }
            if !t.rows.is_empty() {
                s.table(t);
            }
        }
        let mut t = Table::new("Client fingerprints", &["Kind", "Value", "Sources"]);
        for f in &detail.fingerprints {
            t.row(vec![label(&f.kind), f.value.clone(), f.sources.to_string()]);
        }
        if !t.rows.is_empty() {
            s.table(t);
        }
        if internals {
            let mut t = Table::new("Decoys reached", &["Decoy", "Sources"]);
            for r in &detail.decoy_counts {
                t.row(vec![r.value.clone(), r.sources.to_string()]);
            }
            if !t.rows.is_empty() {
                s.table(t);
            }
        }
    }
    if let Some(s) = get(secs, 3) {
        let mut t = Table::new(
            "Sources",
            &["Source", "Class", "Sessions", "First seen", "Last seen"],
        );
        for src in &detail.sources {
            t.row(vec![
                src.source.clone(),
                opt_label(src.class.as_ref()),
                src.sessions.to_string(),
                when(src.first_seen),
                when(src.last_seen),
            ]);
        }
        if detail.sources_truncated {
            s.note("The actor has more sources than the clustering engine lists.");
        }
        if !t.rows.is_empty() {
            s.table(t);
        }
        for (caption, key, rows) in [
            ("Networks", "Network", &detail.infrastructure.networks),
            ("Hosting", "Hosting", &detail.infrastructure.hosting),
        ] {
            let mut t = Table::new(caption, &[key, "Sources"]);
            for r in rows {
                t.row(vec![r.value.clone(), r.sources.to_string()]);
            }
            if !t.rows.is_empty() {
                s.table(t);
            }
        }
        let asns: Vec<String> = detail
            .infrastructure
            .autonomous_systems
            .iter()
            .map(|n| format!("AS{n}"))
            .collect();
        s.list_fact("Autonomous systems", &asns);
        s.list_fact("Honeytokens taken", &detail.honeytokens.taken);
        s.list_fact("Honeytokens reused", &detail.honeytokens.reused);
    }
}

async fn sessions_of(
    ctx: &Ctx,
    period: ReportPeriod,
    detail: &crate::modules::actors::model::ActorDetail,
    internals: bool,
    s: &mut ReportSection,
    out: &mut ReportContent,
) {
    let set = session_fields();
    let (Some((actor_field, _)), Ok(store)) = (set.get("actor"), ctx.port::<dyn SessionStore>())
    else {
        out.unavailable("sessions");
        down(s, "session store");
        return;
    };
    let terms: Vec<Filter> = std::iter::once(detail.summary.id)
        .chain(detail.lineage.absorbed.iter().copied())
        .take(MAX_LINEAGE)
        .map(|id| {
            Filter::Term(Term {
                field: Some(actor_field),
                predicate: Predicate::Equals(id.to_string().to_lowercase()),
            })
        })
        .collect();
    let mut q = query(set, MAX_ROWS, "started_at", period, "-started_at");
    q.filter = Some(match q.filter.take() {
        Some(range) => Filter::And(vec![range, Filter::Or(terms)]),
        None => Filter::Or(terms),
    });
    let page = match store.search(&q).await {
        Ok(p) => p,
        Err(_) => {
            out.unavailable("sessions");
            down(s, "session store");
            return;
        }
    };
    if let Some(n) = page.total {
        s.fact("Sessions in the period", n);
    }
    let mut cols = vec![
        "Started",
        "Session",
        "Protocol",
        "Source",
        "Vulnerabilities",
        "Stage",
        "Severity",
    ];
    if internals {
        cols.push("Decoy");
    }
    let mut t = Table::new("Sessions in the period, newest first", &cols);
    for summary in page.items {
        let b = SessionBrief::from(summary);
        let mut row = vec![
            when(b.started_at),
            b.id.to_string(),
            b.protocol.unwrap_or_default(),
            b.source_ip.map(|i| i.to_string()).unwrap_or_default(),
            b.vulns.join(", "),
            opt_label(b.max_stage.as_ref()),
            opt_label(b.severity.as_ref()),
        ];
        if internals {
            row.push(b.decoy_id.unwrap_or_default());
        }
        t.row(row);
    }
    if let Some(n) = page.total {
        t.omitted = t
            .omitted
            .max(n.saturating_sub(u64::try_from(t.rows.len()).unwrap_or(0)));
    }
    if !t.rows.is_empty() {
        s.table(t);
    }
}
