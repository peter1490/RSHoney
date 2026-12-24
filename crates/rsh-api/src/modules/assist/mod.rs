//! Read-only endpoints for the AI assistant (docs/05 §5): search sessions, look up an address,
//! exploit activity for a vulnerability, an actor's activity. They are plain API operations
//! under `data.read`, so an assistant acting for a person sees exactly what that person sees,
//! and an assistant with its own API key is scoped like any other key.
//!
//! Answers are compact and bounded: aggregates over at most [`MAX_SCAN`] sessions (newest
//! first; `truncated` says when more matched), top lists of at most [`TOP`] entries, at most
//! [`RECENT`] recent sessions, over at most [`MAX_RANGE_DAYS`] days (without `from`, the last
//! [`MAX_RANGE_DAYS`] days before `to` or now). Secrets are never included. No bulk export:
//! session search answers JSON pages only. Every call is audited (who asked what, over which
//! range), so what an assistant read on someone's behalf can be traced.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::response::Response;
use rsh_base::BoxFuture;
use rsh_core::vocab::{AttackStage, Severity, SourceClass};
use rsh_core::{ActorId, SessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::app::{ApiPath, ApiQuery, Ctx, ListReq, Registrar};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode, Location};
use crate::list::export::ListSource;
use crate::list::filter::{Cmp, Predicate, Term};
use crate::list::{Filter, ListQuery, ListSpec, NoParams, PageOut, SortSpec};
use crate::modules::sessions::model::{SessionStore, SessionSummary, session_fields};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "assist",
    title: "AI assistant tools",
    description: "Read-only, compact answers for an AI assistant: session search, address \
                  lookup, exploit activity, actor activity.",
    status: ModuleStatus::Complete,
};

/// Most sessions an aggregate reads.
pub const MAX_SCAN: usize = 10_000;
/// Longest top list.
pub const TOP: usize = 20;
/// Most recent sessions returned.
pub const RECENT: usize = 20;
/// Longest time range of one call, days.
pub const MAX_RANGE_DAYS: u64 = 90;
const MAX_RANGE: std::time::Duration = std::time::Duration::from_secs(MAX_RANGE_DAYS * 86_400);
const PAGE: usize = 500;

const READ: Access = Access::Permission(Permission::Read);

/// A session, compact.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AssistSession {
    /// Identifier.
    pub id: SessionId,
    /// Start.
    pub started_at: Timestamp,
    /// Decoy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// Source address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Protocol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Transactions.
    pub transaction_count: u64,
    /// Furthest stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_stage: Option<AttackStage>,
    /// Vulnerabilities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vulns: Vec<String>,
    /// Source class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_class: Option<SourceClass>,
    /// Actor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<ActorId>,
    /// Severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

impl From<SessionSummary> for AssistSession {
    fn from(s: SessionSummary) -> Self {
        Self {
            id: s.id,
            started_at: s.started_at,
            decoy_id: s.decoy_id,
            source_ip: s.source_ip,
            protocol: s.protocol,
            transaction_count: s.transaction_count,
            max_stage: s.max_stage,
            vulns: s.vulns,
            source_class: s.source_class,
            actor_id: s.actor_id,
            severity: s.severity,
        }
    }
}

/// A value and how many sessions had it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Count {
    /// Value.
    pub value: String,
    /// Sessions.
    pub sessions: u64,
}

/// Activity aggregated over matching sessions.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Activity {
    /// Sessions read.
    pub sessions: u64,
    /// More sessions matched than were read.
    pub truncated: bool,
    /// Earliest session start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Timestamp>,
    /// Latest session start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Timestamp>,
    /// Distinct source addresses.
    pub distinct_sources: u64,
    /// Top source addresses.
    pub sources: Vec<Count>,
    /// Top decoys.
    pub decoys: Vec<Count>,
    /// Top protocols.
    pub protocols: Vec<Count>,
    /// Top vulnerabilities.
    pub vulns: Vec<Count>,
    /// Top actors.
    pub actors: Vec<Count>,
    /// Source classes seen.
    pub source_classes: Vec<SourceClass>,
    /// Furthest stage reached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_stage: Option<AttackStage>,
    /// Highest severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    /// Credential attempts.
    pub credential_attempts: u64,
    /// Most recent sessions.
    pub recent: Vec<AssistSession>,
}

/// An address lookup.
#[derive(Serialize, JsonSchema)]
pub struct AddressReport {
    /// The address.
    pub address: IpAddr,
    /// Its activity on the decoys.
    pub activity: Activity,
}

/// Exploit activity for one vulnerability.
#[derive(Serialize, JsonSchema)]
pub struct ExploitReport {
    /// Vulnerability identifier (CVE or internal).
    pub vuln: String,
    /// Sessions attributed to it.
    pub activity: Activity,
}

/// An actor's activity.
#[derive(Serialize, JsonSchema)]
pub struct ActorReport {
    /// Actor.
    pub actor_id: ActorId,
    /// Its sessions.
    pub activity: Activity,
}

/// Time window (on the session start).
#[derive(Clone, Copy, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Window {
    /// From (inclusive, RFC 3339).
    #[serde(default)]
    pub from: Option<Timestamp>,
    /// To (exclusive, RFC 3339).
    #[serde(default)]
    pub to: Option<Timestamp>,
}

/// Query of `assistExploitActivity`: the time window and, optionally, the product.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExploitWindow {
    /// From (inclusive, RFC 3339).
    #[serde(default)]
    pub from: Option<Timestamp>,
    /// To (exclusive, RFC 3339).
    #[serde(default)]
    pub to: Option<Timestamp>,
    /// Only sessions on decoys of this product (the profile name, `fortios`…; 1–128
    /// characters of letters, digits, `-`, `_`, `.`).
    #[serde(default)]
    pub product: Option<String>,
}

/// The schema of a vulnerability identifier in a path (the handler checks the same rule).
pub struct VulnId;

impl JsonSchema for VulnId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "VulnId".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": 64,
            "pattern": "^[A-Za-z0-9._:-]{1,64}$",
            "description": "A vulnerability identifier: letters, digits, `-`, `_`, `.`, `:`.",
            "examples": ["CVE-2024-3400"]
        })
    }
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.add(
        Op::get("/api/v1/assist/sessions", "assistSearchSessions", READ)
            .summary("Search sessions (compact rows)")
            .describe(
                "Same filter grammar and fields as `searchSessions`; compact rows, JSON pages \
                 only (no export). The time range is at most 90 days; without `from` it is the \
                 90 days before `to` (or now). Every call is audited.",
            )
            .list::<AssistSession, NoParams>(ListSpec {
                fields: session_fields,
                default_sort: "-started_at",
            })
            .no_export()
            .audit_read(),
        search,
    );
    r.add(
        Op::get("/api/v1/assist/addresses/{ip}", "assistLookupAddress", READ)
            .summary("What an address did on the decoys")
            .describe(RANGE_NOTE)
            .path_param::<IpAddr>("ip", "IPv4 or IPv6 address.")
            .query::<Window>()
            .error(ErrorCode::InvalidTimeRange)
            .ok::<AddressReport>(200, "Aggregated activity and recent sessions.")
            .no_not_found()
            .audit_read(),
        address,
    );
    r.add(
        Op::get(
            "/api/v1/assist/exploits/{vuln}",
            "assistExploitActivity",
            READ,
        )
        .summary("Exploit activity for a vulnerability")
        .describe(RANGE_NOTE)
        .path_param::<VulnId>(
            "vuln",
            "Vulnerability identifier (`CVE-2024-3400`…), 1–64 characters.",
        )
        .query::<ExploitWindow>()
        .error(ErrorCode::InvalidTimeRange)
        .error(ErrorCode::InvalidParameter)
        .ok::<ExploitReport>(200, "Aggregated activity and recent sessions.")
        .no_not_found()
        .audit_read(),
        exploit,
    );
    r.add(
        Op::get("/api/v1/assist/actors/{id}", "assistGetActor", READ)
            .summary("An actor's activity")
            .describe(RANGE_NOTE)
            .path_param::<ActorId>("id", "Actor identifier.")
            .query::<Window>()
            .error(ErrorCode::InvalidTimeRange)
            .ok::<ActorReport>(200, "Aggregated activity and recent sessions.")
            .no_not_found()
            .audit_read(),
        actor,
    );
}

const RANGE_NOTE: &str = "The time range (`from`, `to`) is at most 90 days; without `from` it is \
the 90 days before `to` (or now). An unknown value answers an empty activity, not `not_found`. \
Every call is audited.";

/// `from` and `to` of a raw query string (already validated by the list parser).
fn raw_range(raw: Option<&str>) -> (Option<Timestamp>, Option<Timestamp>) {
    let pairs: Vec<(String, String)> = raw
        .and_then(|r| serde_urlencoded::from_str(r).ok())
        .unwrap_or_default();
    let get = |k: &str| {
        pairs
            .iter()
            .find(|(n, _)| n == k)
            .and_then(|(_, v)| Timestamp::parse(v).ok())
    };
    (get("from"), get("to"))
}

/// The enforced range: at most [`MAX_RANGE`]; without `from`, the [`MAX_RANGE`] before `to`
/// or `now`.
fn bounded(
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    now: Timestamp,
) -> Result<(Timestamp, Option<Timestamp>), ApiError> {
    let end = to.unwrap_or(now);
    if let Some(f) = from {
        if f >= end && to.is_some() {
            return Err(
                ApiError::new(ErrorCode::InvalidTimeRange).detail("`from` must be before `to`")
            );
        }
        // No difference for an `end` after `f` means one too long for a `Duration`.
        if f < end && end.duration_since(f).is_none_or(|d| d > MAX_RANGE) {
            return Err(ApiError::new(ErrorCode::InvalidTimeRange).detail(format!(
                "the time range is longer than {MAX_RANGE_DAYS} days"
            )));
        }
        return Ok((f, to));
    }
    let start = end
        .checked_sub(MAX_RANGE)
        .unwrap_or_else(|| Timestamp::from_unix_seconds(0).unwrap_or(end));
    Ok((start, to))
}

async fn search(
    ctx: Ctx,
    ListReq(mut req): ListReq,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Result<Response, ApiError> {
    let (from, to) = raw_range(raw.as_deref());
    let (start, _) = bounded(from, to, ctx.now())?;
    if from.is_none() {
        req.query.filter = Filter::and_opt(
            req.query.filter.take(),
            term("started_at", Predicate::Date(Cmp::Ge, start)),
        );
    }
    ctx.audit(
        AuditEvent::object("assist", "sessions").detail(serde_json::json!({
            "filter": req.query.filter.is_some(),
            "from": start,
            "to": to,
            "limit": req.query.limit,
        })),
    )
    .await?;
    let store = ctx.port::<dyn SessionStore>()?;
    let source: Arc<dyn ListSource<AssistSession>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<AssistSession>, ApiError>> {
            let store = store.clone();
            Box::pin(async move { Ok(store.search(&q).await?.map(AssistSession::from)) })
        },
    );
    ctx.list(req, source).await
}

fn term(name: &str, predicate: Predicate) -> Option<Filter> {
    session_fields().get(name).map(|(i, _)| {
        Filter::Term(Term {
            field: Some(i),
            predicate,
        })
    })
}

fn window_filter(w: Window, now: Timestamp) -> Result<Option<Filter>, ApiError> {
    if let (Some(f), Some(t)) = (w.from, w.to)
        && f >= t
    {
        return Err(ApiError::new(ErrorCode::InvalidTimeRange).detail("`from` must be before `to`"));
    }
    let (start, end) = bounded(w.from, w.to, now)?;
    let from = term("started_at", Predicate::Date(Cmp::Ge, start));
    let to = end.and_then(|t| term("started_at", Predicate::Date(Cmp::Lt, t)));
    Ok(Filter::and_opt(from, to))
}

/// Audits one call of a report operation before its answer is returned.
async fn audit_report(ctx: &Ctx, what: &str, subject: &str, w: &Window) -> Result<(), ApiError> {
    ctx.audit(
        AuditEvent::object("assist", what).detail(serde_json::json!({
            "subject": crate::error::clip(subject, 128),
            "from": w.from,
            "to": w.to,
        })),
    )
    .await
    .map(|_| ())
}

/// Reads up to [`MAX_SCAN`] sessions matching `filter`, newest first, and aggregates them.
pub async fn activity(
    store: &dyn SessionStore,
    filter: Option<Filter>,
) -> Result<Activity, ApiError> {
    let set = session_fields();
    let sort = SortSpec::parse("-started_at", set)?;
    let mut query = ListQuery::all(set, PAGE);
    query.sort = sort;
    query.filter = filter;
    let mut acc = Accumulator::default();
    loop {
        let page = store.search(&query).await?;
        for s in page.items {
            if acc.read >= MAX_SCAN {
                acc.truncated = true;
                break;
            }
            acc.add(s);
        }
        match page.next {
            Some(next) if !acc.truncated => {
                if acc.read >= MAX_SCAN {
                    acc.truncated = true;
                    break;
                }
                query.after = Some(next);
            }
            _ => break,
        }
    }
    Ok(acc.finish())
}

#[derive(Default)]
struct Accumulator {
    read: usize,
    truncated: bool,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
    sources: BTreeMap<String, u64>,
    decoys: BTreeMap<String, u64>,
    protocols: BTreeMap<String, u64>,
    vulns: BTreeMap<String, u64>,
    actors: BTreeMap<String, u64>,
    classes: BTreeSet<SourceClass>,
    stage: Option<AttackStage>,
    severity: Option<Severity>,
    credentials: u64,
    recent: Vec<AssistSession>,
}

/// Keys kept per counter (a hostile spread of values cannot grow memory without bound).
const MAX_KEYS: usize = 10_000;

fn bump(map: &mut BTreeMap<String, u64>, key: String) {
    if map.len() < MAX_KEYS || map.contains_key(&key) {
        let n = map.entry(key).or_insert(0);
        *n = n.saturating_add(1);
    }
}

fn top(map: BTreeMap<String, u64>) -> Vec<Count> {
    let mut v: Vec<Count> = map
        .into_iter()
        .map(|(value, sessions)| Count { value, sessions })
        .collect();
    v.sort_by(|a, b| {
        b.sessions
            .cmp(&a.sessions)
            .then_with(|| a.value.cmp(&b.value))
    });
    v.truncate(TOP);
    v
}

impl Accumulator {
    fn add(&mut self, s: SessionSummary) {
        self.read = self.read.saturating_add(1);
        self.first = Some(self.first.map_or(s.started_at, |f| f.min(s.started_at)));
        self.last = Some(self.last.map_or(s.started_at, |l| l.max(s.started_at)));
        if let Some(ip) = s.source_ip {
            bump(&mut self.sources, ip.to_string());
        }
        if let Some(d) = &s.decoy_id {
            bump(&mut self.decoys, d.clone());
        }
        if let Some(p) = &s.protocol {
            bump(&mut self.protocols, p.clone());
        }
        let vulns: BTreeSet<&String> = s.vulns.iter().collect();
        for v in vulns {
            bump(&mut self.vulns, v.clone());
        }
        if let Some(a) = s.actor_id {
            bump(&mut self.actors, a.to_string());
        }
        if let Some(c) = s.source_class {
            self.classes.insert(c);
        }
        self.stage = self.stage.max(s.max_stage);
        self.severity = self.severity.max(s.severity);
        self.credentials = self.credentials.saturating_add(s.credential_count);
        if self.recent.len() < RECENT {
            self.recent.push(AssistSession::from(s));
        }
    }

    fn finish(self) -> Activity {
        Activity {
            sessions: u64::try_from(self.read).unwrap_or(u64::MAX),
            truncated: self.truncated,
            first_seen: self.first,
            last_seen: self.last,
            distinct_sources: u64::try_from(self.sources.len()).unwrap_or(u64::MAX),
            sources: top(self.sources),
            decoys: top(self.decoys),
            protocols: top(self.protocols),
            vulns: top(self.vulns),
            actors: top(self.actors),
            source_classes: self.classes.into_iter().collect(),
            max_stage: self.stage,
            max_severity: self.severity,
            credential_attempts: self.credentials,
            recent: self.recent,
        }
    }
}

async fn address(
    ctx: Ctx,
    ApiPath(ip): ApiPath<IpAddr>,
    ApiQuery(w): ApiQuery<Window>,
) -> Result<Json<AddressReport>, ApiError> {
    let filter = Filter::and_opt(
        term("source.ip", Predicate::Ip(ip)),
        window_filter(w, ctx.now())?,
    );
    let activity = activity(ctx.port::<dyn SessionStore>()?.as_ref(), filter).await?;
    audit_report(&ctx, "address", &ip.to_string(), &w).await?;
    Ok(Json(AddressReport {
        address: ip,
        activity,
    }))
}

/// True for a plausible vulnerability identifier.
fn vuln_ok(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

async fn exploit(
    ctx: Ctx,
    ApiPath(vuln): ApiPath<String>,
    ApiQuery(q): ApiQuery<ExploitWindow>,
) -> Result<Json<ExploitReport>, ApiError> {
    if !vuln_ok(&vuln) {
        return Err(ApiError::invalid_param(
            Location::Path,
            "vuln",
            "1–64 characters: letters, digits, `-`, `_`, `.`, `:`",
        ));
    }
    let product = match q.product.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(p)
            if p.len() <= 128
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
        {
            Some(p.to_ascii_lowercase())
        }
        Some(_) => {
            return Err(ApiError::invalid_param(
                Location::Query,
                "product",
                "1–128 characters: letters, digits, `-`, `_`, `.`",
            ));
        }
    };
    let w = Window {
        from: q.from,
        to: q.to,
    };
    let filter = Filter::and_opt(
        term("vuln", Predicate::Equals(vuln.to_lowercase())),
        window_filter(w, ctx.now())?,
    );
    let filter = Filter::and_opt(
        filter,
        product.and_then(|p| {
            term(
                "profile",
                Predicate::Glob(crate::list::filter::Glob {
                    pattern: format!("{p}@*"),
                    anchored: true,
                }),
            )
        }),
    );
    let activity = activity(ctx.port::<dyn SessionStore>()?.as_ref(), filter).await?;
    audit_report(&ctx, "exploit", &vuln, &w).await?;
    Ok(Json(ExploitReport { vuln, activity }))
}

async fn actor(
    ctx: Ctx,
    ApiPath(id): ApiPath<ActorId>,
    ApiQuery(w): ApiQuery<Window>,
) -> Result<Json<ActorReport>, ApiError> {
    let filter = Filter::and_opt(
        term("actor", Predicate::Equals(id.to_string().to_lowercase())),
        window_filter(w, ctx.now())?,
    );
    let activity = activity(ctx.port::<dyn SessionStore>()?.as_ref(), filter).await?;
    audit_report(&ctx, "actor", &id.to_string(), &w).await?;
    Ok(Json(ActorReport {
        actor_id: id,
        activity,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vulns() {
        assert!(vuln_ok("CVE-2024-3400"));
        assert!(vuln_ok("rsh:fortios.sslvpn.heap"));
        assert!(!vuln_ok(""));
        assert!(!vuln_ok("a b"));
        assert!(!vuln_ok(&"x".repeat(65)));
    }

    #[test]
    fn top_is_ordered_and_bounded() {
        let mut m = BTreeMap::new();
        for i in 0..50u64 {
            m.insert(format!("v{i:02}"), i % 7);
        }
        let t = top(m);
        assert_eq!(t.len(), TOP);
        assert!(t.windows(2).all(|w| w[0].sessions >= w[1].sessions));
    }
}
