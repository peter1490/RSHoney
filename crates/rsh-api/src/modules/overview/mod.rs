//! Overview (docs/05 §2.1): what is happening now and what changed since the previous period
//! (sessions by product and exploit, new and novel activity, top actors, internal hits,
//! honeytoken trips, alerts, exposure call-outs, decoy health, fidelity), and the global
//! search.
//!
//! Ports: [`ports::ActivityStats`] (default over the session store), [`ports::PlatformSignals`]
//! (honeytokens, alerts, fleet health, fidelity; in-memory [`ports::MemorySignals`]), and the
//! actors and exploits modules' ports (`ClusterPort`, `ExploitStats`, `ExposureCorrelator`,
//! `NoveltyQueue`).

pub mod ports;
pub mod search;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use rsh_core::{ActorId, Timestamp};
use schemars::JsonSchema;
use serde::Serialize;

use crate::app::{ApiQuery, Ctx, Registrar};
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::list::filter::{Cmp, Filter, Predicate, Term};
use crate::list::{FieldSet, ListQuery, SortSpec};
use crate::modules::actors::store::ClusterPort;
use crate::modules::assist::Window;
use crate::modules::exploits::exposure::{ExposureCorrelator, ExposureQuery};
use crate::modules::exploits::model::{CandidateState, ExposureMatch};
use crate::modules::exploits::novelty::{NoveltyQueue, novelty_fields};
use crate::modules::exploits::registry_catalogue;
use crate::modules::exploits::stats::{ExploitStats, exploit_fields};
use crate::modules::sessions::model::{MemorySessionStore, SessionStore};
use ports::{
    ActivityFigures, ActivityStats, DecoyHealth, FidelityStatus, MemorySignals, PlatformSignals,
    SessionActivity, SignalFigures,
};
use search::{GlobalSearch, SearchResults};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "overview",
    title: "Overview",
    description: "What is happening now and what changed since yesterday: sessions by product and exploit, new and novel activity, top actors, internal hits, token trips, exposure call-outs, decoy health, fidelity status.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);

/// Default period: the last 24 hours.
pub const DEFAULT_PERIOD: Duration = Duration::from_secs(24 * 3600);
/// Longest period.
pub const MAX_PERIOD: Duration = Duration::from_secs(90 * 24 * 3600);
/// Sessions read per period by the default activity port.
pub const MAX_SCAN: usize = 200_000;
/// Rows per breakdown.
const TOP: usize = 10;
/// Vulnerabilities checked for exposure call-outs.
const EXPOSURE_CHECKS: usize = 10;
/// Assets counted per call-out.
const EXPOSURE_LIMIT: usize = 5000;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    // The session store is shared with the sessions module (same default).
    let sessions = r.port(|| Arc::new(MemorySessionStore::default()) as Arc<dyn SessionStore>);
    r.port(move || Arc::new(SessionActivity::new(sessions, MAX_SCAN)) as Arc<dyn ActivityStats>);
    r.port(|| Arc::new(MemorySignals::default()) as Arc<dyn PlatformSignals>);
    r.add(
        Op::get("/api/v1/overview", "getOverview", READ)
            .summary("What is happening now and what changed since yesterday")
            .describe(
                "Compares the period `[from, to)` (default: the last 24 hours; at most 90 days) \
                 with the period of the same length just before it. Exposure call-outs carry \
                 counts only; the assets are behind the audited `getExposure`. Sections whose \
                 store did not answer are named in `unavailable`.",
            )
            .query::<Window>()
            .ok::<Overview>(200, "The overview.")
            .error(ErrorCode::InvalidTimeRange),
        get_overview,
    );
    r.add(
        Op::get("/api/v1/search", "globalSearch", READ)
            .summary("Search everything by one term (addresses, hashes, identifiers, names)")
            .describe(
                "The term is read as an address, a network, an identifier, a digest, a \
                 vulnerability or free text, then looked up in sessions, actors, campaigns, \
                 vulnerabilities and novelty candidates.",
            )
            .query::<GlobalSearch>()
            .ok::<SearchResults>(200, "Hits by kind."),
        global_search,
    );
}

/// A time period.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Period {
    /// Start (inclusive).
    pub from: Timestamp,
    /// End (exclusive).
    pub to: Timestamp,
}

/// A count in the period and in the previous one.
#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct Trend {
    /// This period.
    pub current: u64,
    /// The previous period.
    pub previous: u64,
    /// `current - previous`.
    pub delta: i64,
    /// Change in percent of `previous` (absent when `previous` is 0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_percent: Option<f64>,
}

impl Trend {
    /// Builds a trend.
    pub fn of(current: u64, previous: u64) -> Self {
        let delta = i128::from(current) - i128::from(previous);
        let change_percent = if previous == 0 {
            None
        } else {
            #[allow(clippy::cast_precision_loss)]
            let p = (delta as f64) * 100.0 / (previous as f64);
            Some((p * 10.0).round() / 10.0)
        };
        Self {
            current,
            previous,
            delta: i64::try_from(delta).unwrap_or(if delta < 0 { i64::MIN } else { i64::MAX }),
            change_percent,
        }
    }
}

/// One row of a breakdown.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TrendRow {
    /// Value (product, vulnerability, severity, class).
    pub key: String,
    /// Counts.
    #[serde(flatten)]
    pub trend: Trend,
}

/// An actor among the most active.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ActorTrend {
    /// Actor.
    pub id: ActorId,
    /// Analyst-given name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Sessions.
    #[serde(flatten)]
    pub sessions: Trend,
}

/// A vulnerability first seen in the period.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct NewExploit {
    /// Vulnerability.
    pub vuln: String,
    /// Title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// First seen.
    pub first_seen: Timestamp,
    /// Sessions.
    pub sessions: u64,
}

/// A novelty candidate in the queue.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct NoveltyBrief {
    /// Candidate.
    pub id: crate::ids::NoveltyCandidateId,
    /// Template (at most 200 characters).
    pub template_text: String,
    /// Score.
    pub score: f64,
    /// State.
    pub state: CandidateState,
    /// Distinct sources.
    pub sources: u64,
}

/// New and novel activity.
#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct NoveltyOverview {
    /// Candidates created.
    pub created: Trend,
    /// Candidates open now (`new`, `triaging`).
    pub open: u64,
    /// Best open candidates.
    pub top: Vec<NoveltyBrief>,
}

/// "This flaw is being exploited and we run N affected assets."
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ExposureCallout {
    /// Vulnerability.
    pub vuln: String,
    /// Sessions exploiting it in the period.
    pub sessions: u64,
    /// Our assets matching (all assessments).
    pub assets: u64,
    /// Of which confirmed by the scanner.
    pub scanner_confirmed: u64,
    /// Of which reachable from the internet.
    pub internet_facing: u64,
    /// The audited exposure report.
    pub href: String,
}

/// The overview.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Overview {
    /// The period.
    pub period: Period,
    /// The period compared with.
    pub previous: Period,
    /// When computed.
    pub generated_at: Timestamp,
    /// Sessions.
    pub sessions: Trend,
    /// Distinct source addresses.
    pub sources: Trend,
    /// Sessions by product.
    pub by_product: Vec<TrendRow>,
    /// Sessions by exploit.
    pub by_exploit: Vec<TrendRow>,
    /// Sessions by severity.
    pub by_severity: Vec<TrendRow>,
    /// Sessions by source class.
    pub by_source_class: Vec<TrendRow>,
    /// Most active actors.
    pub top_actors: Vec<ActorTrend>,
    /// Vulnerabilities first seen in the period (most sessions first).
    pub new_exploits: Vec<NewExploit>,
    /// Vulnerabilities first seen in the period, all of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_exploit_count: Option<u64>,
    /// Novelty.
    pub novelty: NoveltyOverview,
    /// Sessions on internal decoys.
    pub internal_hits: Trend,
    /// Honeytoken trips.
    pub token_trips: Trend,
    /// Alerts by severity.
    pub alerts: Vec<TrendRow>,
    /// Exposure call-outs.
    pub exposure: Vec<ExposureCallout>,
    /// Decoy health now.
    pub decoys: DecoyHealth,
    /// Fidelity now.
    pub fidelity: FidelityStatus,
    /// Session counts are lower bounds (the scan stopped at its cap).
    pub truncated: bool,
    /// Sections whose store did not answer (`signals`, `status`, `actors`, `exploits`,
    /// `novelty`, `exposure`).
    pub unavailable: Vec<String>,
}

fn range_error(detail: &str) -> ApiError {
    ApiError::new(ErrorCode::InvalidTimeRange).detail(detail.to_owned())
}

/// Resolves the window into the period and the previous one.
pub fn periods(w: Window, now: Timestamp) -> Result<(Period, Period), ApiError> {
    let to = w.to.unwrap_or(now);
    let from = match w.from {
        Some(f) => f,
        None => to
            .checked_sub(DEFAULT_PERIOD)
            .ok_or_else(|| range_error("`to` is too early"))?,
    };
    if from >= to {
        return Err(range_error("`from` must be before `to`"));
    }
    let span = to
        .duration_since(from)
        .ok_or_else(|| range_error("`from` must be before `to`"))?;
    if span > MAX_PERIOD {
        return Err(range_error("the period is longer than 90 days"));
    }
    let prev_from = from
        .checked_sub(span)
        .ok_or_else(|| range_error("`from` is too early"))?;
    Ok((
        Period { from, to },
        Period {
            from: prev_from,
            to: from,
        },
    ))
}

fn rows(current: &BTreeMap<String, u64>, previous: &BTreeMap<String, u64>) -> Vec<TrendRow> {
    let keys: BTreeSet<&String> = current.keys().chain(previous.keys()).collect();
    let mut out: Vec<TrendRow> = keys
        .into_iter()
        .map(|k| TrendRow {
            key: k.clone(),
            trend: Trend::of(
                current.get(k).copied().unwrap_or(0),
                previous.get(k).copied().unwrap_or(0),
            ),
        })
        .collect();
    out.sort_by(|a, b| {
        b.trend
            .current
            .cmp(&a.trend.current)
            .then_with(|| b.trend.previous.cmp(&a.trend.previous))
            .then_with(|| a.key.cmp(&b.key))
    });
    out.truncate(TOP);
    out
}

fn date_terms(set: &FieldSet, field: &str, p: Period) -> Option<Filter> {
    let (i, _) = set.get(field)?;
    let t = |cmp, at| {
        Filter::Term(Term {
            field: Some(i),
            predicate: Predicate::Date(cmp, at),
        })
    };
    Some(Filter::And(vec![t(Cmp::Ge, p.from), t(Cmp::Lt, p.to)]))
}

struct Sections {
    unavailable: Vec<String>,
}

impl Sections {
    fn fail(&mut self, name: &str) {
        if !self.unavailable.iter().any(|u| u == name) {
            self.unavailable.push(name.to_owned());
        }
    }
}

async fn signals(
    ctx: &Ctx,
    cur: Period,
    prev: Period,
    s: &mut Sections,
) -> (SignalFigures, SignalFigures, ports::PlatformStatus) {
    let Ok(port) = ctx.port::<dyn PlatformSignals>() else {
        s.fail("signals");
        s.fail("status");
        return Default::default();
    };
    let (a, b) = match (
        port.window(cur.from, cur.to).await,
        port.window(prev.from, prev.to).await,
    ) {
        (Ok(a), Ok(b)) => (a, b),
        _ => {
            s.fail("signals");
            (SignalFigures::default(), SignalFigures::default())
        }
    };
    let status = match port.status().await {
        Ok(st) => st,
        Err(_) => {
            s.fail("status");
            ports::PlatformStatus::default()
        }
    };
    (a, b, status)
}

async fn top_actors(
    ctx: &Ctx,
    cur: &ActivityFigures,
    prev: &ActivityFigures,
    s: &mut Sections,
) -> Vec<ActorTrend> {
    let mut ranked: Vec<(&ActorId, &u64)> = cur.by_actor.iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    ranked.truncate(TOP);
    let port = ctx.port::<dyn ClusterPort>().ok();
    let mut out = Vec::new();
    for (id, n) in ranked {
        let name = match &port {
            Some(p) => match p.actor(*id).await {
                Ok(a) => a.and_then(|a| a.summary.name),
                Err(_) => {
                    s.fail("actors");
                    None
                }
            },
            None => {
                s.fail("actors");
                None
            }
        };
        out.push(ActorTrend {
            id: *id,
            name,
            sessions: Trend::of(*n, prev.by_actor.get(id).copied().unwrap_or(0)),
        });
    }
    out
}

async fn new_exploits(ctx: &Ctx, cur: Period, s: &mut Sections) -> (Vec<NewExploit>, Option<u64>) {
    let set = exploit_fields();
    let mut q = ListQuery::all(set, TOP);
    q.filter = date_terms(set, "first_seen", cur);
    if let Ok(sort) = SortSpec::parse("-sessions", set) {
        q.sort = sort;
    }
    let page = match ctx.port::<dyn ExploitStats>() {
        Ok(p) => p.list(&q).await.ok(),
        Err(_) => None,
    };
    let Some(page) = page else {
        s.fail("exploits");
        return (Vec::new(), None);
    };
    (
        page.items
            .into_iter()
            .map(|e| NewExploit {
                vuln: e.vuln,
                title: e.title,
                first_seen: e.first_seen,
                sessions: e.sessions,
            })
            .collect(),
        page.total,
    )
}

async fn novelty(ctx: &Ctx, cur: Period, prev: Period, s: &mut Sections) -> NoveltyOverview {
    let Ok(port) = ctx.port::<dyn NoveltyQueue>() else {
        s.fail("novelty");
        return NoveltyOverview::default();
    };
    let set = novelty_fields();
    let created = |p: Period| {
        let mut q = ListQuery::all(set, 1);
        q.filter = date_terms(set, "created_at", p);
        q
    };
    let (qc, qp) = (created(cur), created(prev));
    let mut top_q = ListQuery::all(set, 5);
    if let Ok(sort) = SortSpec::parse("-score", set) {
        top_q.sort = sort;
    }
    match (
        port.list(&qc, true).await,
        port.list(&qp, true).await,
        port.list(&top_q, false).await,
    ) {
        (Ok(c), Ok(p), Ok(open)) => NoveltyOverview {
            created: Trend::of(c.total.unwrap_or(0), p.total.unwrap_or(0)),
            open: open.total.unwrap_or(0),
            top: open
                .items
                .into_iter()
                .map(|c| NoveltyBrief {
                    id: c.id,
                    template_text: crate::error::clip(&c.template_text, 200),
                    score: c.score,
                    state: c.state,
                    sources: c.sources,
                })
                .collect(),
        },
        _ => {
            s.fail("novelty");
            NoveltyOverview::default()
        }
    }
}

async fn exposure(ctx: &Ctx, cur: &ActivityFigures, s: &mut Sections) -> Vec<ExposureCallout> {
    let mut vulns: Vec<(&String, &u64)> = cur.by_vuln.iter().collect();
    vulns.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    vulns.truncate(EXPOSURE_CHECKS);
    if vulns.is_empty() {
        return Vec::new();
    }
    let (Ok(stats), Ok(corr)) = (
        ctx.port::<dyn ExploitStats>(),
        ctx.port::<dyn ExposureCorrelator>(),
    ) else {
        s.fail("exposure");
        return Vec::new();
    };
    // The versions the report this links to correlates with: the findings name products, the
    // profile releases say which of their versions are affected.
    let catalogue = registry_catalogue(ctx).await;
    let mut out = Vec::new();
    for (vuln, sessions) in vulns {
        let mut exploit = match stats.get(vuln).await {
            Ok(Some(e)) => e,
            Ok(None) => continue,
            Err(_) => {
                s.fail("exposure");
                continue;
            }
        };
        catalogue.enrich_detail(&mut exploit);
        if exploit.affected.is_empty() {
            continue;
        }
        let found = match corr
            .correlate(&ExposureQuery {
                vuln: exploit.summary.vuln.clone(),
                affected: exploit.affected,
                limit: EXPOSURE_LIMIT,
            })
            .await
        {
            Ok(f) => f,
            Err(_) => {
                s.fail("exposure");
                continue;
            }
        };
        if found.assets.is_empty() {
            continue;
        }
        let count = |f: &dyn Fn(&crate::modules::exploits::model::ExposedAsset) -> bool| {
            u64::try_from(found.assets.iter().filter(|a| f(a)).count()).unwrap_or(u64::MAX)
        };
        out.push(ExposureCallout {
            href: format!("/api/v1/exploits/{}/exposure", exploit.summary.vuln),
            vuln: exploit.summary.vuln,
            sessions: *sessions,
            assets: u64::try_from(found.assets.len()).unwrap_or(u64::MAX),
            scanner_confirmed: count(&|a| a.assessment == ExposureMatch::ScannerConfirmed),
            internet_facing: count(&|a| a.internet_facing == Some(true)),
        });
    }
    out
}

async fn get_overview(ctx: Ctx, ApiQuery(w): ApiQuery<Window>) -> Result<Json<Overview>, ApiError> {
    let (cur, prev) = periods(w, ctx.now())?;
    compute(&ctx, cur, prev).await.map(Json)
}

/// The overview of `cur` compared with `prev` (the reports use it for their period; the span is
/// not checked here). Fails only when the activity statistics do not answer; other sources that
/// fail are named in `unavailable`.
pub async fn compute(ctx: &Ctx, cur: Period, prev: Period) -> Result<Overview, ApiError> {
    let ctx = ctx.clone();
    let stats = ctx.port::<dyn ActivityStats>()?;
    let a = stats.window(cur.from, cur.to).await?;
    let b = stats.window(prev.from, prev.to).await?;
    let mut s = Sections {
        unavailable: Vec::new(),
    };
    let (sig_a, sig_b, status) = signals(&ctx, cur, prev, &mut s).await;
    let top_actors = top_actors(&ctx, &a, &b, &mut s).await;
    let (new_exploits, new_exploit_count) = new_exploits(&ctx, cur, &mut s).await;
    let novelty = novelty(&ctx, cur, prev, &mut s).await;
    let exposure = exposure(&ctx, &a, &mut s).await;
    Ok(Overview {
        period: cur,
        previous: prev,
        generated_at: ctx.now(),
        sessions: Trend::of(a.sessions, b.sessions),
        sources: Trend::of(a.distinct_sources, b.distinct_sources),
        by_product: rows(&a.by_product, &b.by_product),
        by_exploit: rows(&a.by_vuln, &b.by_vuln),
        by_severity: rows(&a.by_severity, &b.by_severity),
        by_source_class: rows(&a.by_source_class, &b.by_source_class),
        top_actors,
        new_exploits,
        new_exploit_count,
        novelty,
        internal_hits: Trend::of(sig_a.internal_hits, sig_b.internal_hits),
        token_trips: Trend::of(sig_a.token_trips, sig_b.token_trips),
        alerts: rows(&sig_a.alerts_by_severity, &sig_b.alerts_by_severity),
        exposure,
        decoys: status.decoys,
        fidelity: status.fidelity,
        truncated: a.truncated || b.truncated,
        unavailable: s.unavailable,
    })
}

async fn global_search(
    ctx: Ctx,
    ApiQuery(params): ApiQuery<GlobalSearch>,
) -> Result<Json<SearchResults>, ApiError> {
    search::run(&ctx, params).await.map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: i64) -> Timestamp {
        Timestamp::from_unix_seconds(s).unwrap_or(Timestamp::now(&rsh_base::TestEnv::default()))
    }

    #[test]
    fn trend_math() {
        let t = Trend::of(30, 20);
        assert_eq!(t.delta, 10);
        assert_eq!(t.change_percent, Some(50.0));
        assert_eq!(Trend::of(5, 0).change_percent, None);
        assert_eq!(Trend::of(0, 4).delta, -4);
        assert_eq!(Trend::of(u64::MAX, 0).delta, i64::MAX);
    }

    #[test]
    fn period_resolution() {
        let now = ts(1_767_225_600);
        let (c, p) = periods(Window::default(), now).unwrap();
        assert_eq!(c.to, now);
        assert_eq!(c.from, ts(1_767_225_600 - 86_400));
        assert_eq!(p.to, c.from);
        assert_eq!(p.from, ts(1_767_225_600 - 2 * 86_400));
        let bad = Window {
            from: Some(now),
            to: Some(now),
        };
        assert!(periods(bad, now).is_err());
        let long = Window {
            from: Some(ts(0)),
            to: Some(now),
        };
        assert!(periods(long, now).is_err());
    }

    #[test]
    fn rows_are_ranked_and_bounded() {
        let mut a = BTreeMap::new();
        let mut b = BTreeMap::new();
        for i in 0..20u64 {
            a.insert(format!("k{i:02}"), i);
            b.insert(format!("k{i:02}"), 1);
        }
        b.insert("gone".into(), 9);
        let r = rows(&a, &b);
        assert_eq!(r.len(), TOP);
        assert_eq!(r[0].key, "k19");
        assert!(
            r.windows(2)
                .all(|w| w[0].trend.current >= w[1].trend.current)
        );
    }
}
