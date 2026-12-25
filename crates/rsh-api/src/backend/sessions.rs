//! The sessions module's [`SessionStore`] on `rsh-store`'s [`EventStore`] (ClickHouse, or its
//! in-memory double).
//!
//! The events store holds events, not sessions: a session is the events sharing
//! `rshoney.session.id`. A search runs in two bounded steps:
//!
//! 1. **Candidates.** The API filter is translated to a typed [`EvFilter`] that is a *superset*
//!    of it (every session the API filter matches has at least one event the translated filter
//!    matches); what cannot be translated soundly becomes `All`. The store returns the newest
//!    matching events of the time range, of which only the session column is read, until
//!    [`BackendLimits::max_session_candidates`] distinct sessions are found.
//! 2. **Assembly.** The events of the candidates are read (`In` on the session column, in the
//!    window their identifiers' creation times give), each session is built with
//!    [`record_from_events`] and the API filter, sort and cursor are applied exactly by the same
//!    evaluator the in-memory store uses.
//!
//! Nothing of the request becomes query text: field names are resolved against the session
//! catalogue and the event schema, values are typed, and `rsh-store` binds them as parameters.
//!
//! Time range: `started_at` bounds at the top level of the filter select the range; without a
//! lower bound the last [`BackendLimits::default_session_window`] is searched. A range longer
//! than the events store accepts is refused (`invalid_time_range`). When the candidate bound is
//! reached the page has no `total` and pagination ends with the newest candidates (narrow the
//! filter or the range to reach older sessions).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::event::{Column, ColumnType, FlatValue};
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use rsh_store::config::QueryLimits;
use rsh_store::events::{
    EventStore, Filter as EvFilter, Order, SearchQuery, StoredEvent, TimeRange, Value as EvValue,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{BackendLimits, store_error};
use crate::list::eval::select;
use crate::list::filter::{Cmp, Filter, Predicate};
use crate::list::{FieldSet, ListQuery, PageOut};
use crate::modules::sessions::marks;
use crate::modules::sessions::model::{
    SessionRecord, SessionStore, SessionSummary, record_from_events, session_fields,
};
use crate::store::StoreError;

/// Event column holding the session identifier.
const SESSION_COLUMN: &str = "rshoney_session_id";
/// Event column holding the transaction identifier.
const TRANSACTION_COLUMN: &str = "rshoney_transaction_id";
/// Event column holding the whole event.
const EVENT_COLUMN: &str = "event_json";
/// Most identifiers in one `In` filter.
const MAX_IN_VALUES: usize = 500;
/// Clock skew allowed around a session identifier's creation time and the present.
const SKEW: Duration = Duration::from_secs(3600);

/// Most windows of the events store's longest span asked about one captured file.
const MAX_MARK_WINDOWS: usize = 5;

/// The event column each summary field of the session catalogue is derived from. A summary
/// value is the value of one of the session's events (first, last, largest) or the set of all
/// of them, so "some event matches" is implied by "the summary matches" for equality and
/// substring predicates.
const SUMMARY_SOURCES: &[(&str, &str)] = &[
    ("id", "rshoney.session.id"),
    ("decoy", "rshoney.decoy.id"),
    ("sensor", "rshoney.sensor.id"),
    ("source.ip", "source.ip"),
    ("destination.port", "destination.port"),
    ("protocol", "network.protocol"),
    ("profile", "rshoney.decoy.profile"),
    ("response_source", "rshoney.response.source"),
    ("stage", "rshoney.attribution.stage"),
    ("source_class", "rshoney.attribution.source_class"),
    ("actor", "rshoney.actor.id"),
    ("severity", "rshoney.alert.severity"),
];

/// Field name of the session catalogue → event column.
fn field_columns() -> &'static HashMap<String, &'static Column> {
    static MAP: LazyLock<HashMap<String, &'static Column>> = LazyLock::new(|| {
        let by_source: HashMap<&str, &'static Column> =
            rsh_core::event::columns().map(|c| (c.source, c)).collect();
        let mut m = HashMap::new();
        for (field, source) in SUMMARY_SOURCES {
            if let Some(c) = by_source.get(source) {
                m.insert((*field).to_owned(), *c);
            }
        }
        for c in rsh_core::event::columns() {
            m.insert(format!("event.{}", c.source.trim_start_matches('@')), c);
        }
        m
    });
    &MAP
}

/// The event column a free-text pointer of the catalogue reads
/// (`/transactions/*/event/url/original` → `url_original`).
fn free_text_column(pointer: &str) -> Option<&'static Column> {
    let source = pointer
        .strip_prefix("/transactions/*/event/")?
        .replace('/', ".");
    rsh_core::event::columns().find(|c| c.source == source)
}

/// Translates a session filter to an event filter matching a superset of it.
pub(crate) struct Translator<'a> {
    set: &'a FieldSet,
    limits: &'a QueryLimits,
    columns: &'a HashMap<String, &'static Column>,
}

impl<'a> Translator<'a> {
    /// For the session catalogue.
    pub(crate) fn new(set: &'a FieldSet, limits: &'a QueryLimits) -> Self {
        Self {
            set,
            limits,
            columns: field_columns(),
        }
    }

    /// For another catalogue: `columns` maps its field names to event columns.
    pub(crate) fn with_columns(
        set: &'a FieldSet,
        limits: &'a QueryLimits,
        columns: &'a HashMap<String, &'static Column>,
    ) -> Self {
        Self {
            set,
            limits,
            columns,
        }
    }

    /// The superset filter (`All` when nothing can be pushed down).
    pub(crate) fn translate(&self, f: &Filter) -> EvFilter {
        let out = self.node(f);
        if nodes(&out) > self.limits.max_filter_nodes || depth(&out) > self.limits.max_filter_depth
        {
            return EvFilter::All;
        }
        out
    }

    fn node(&self, f: &Filter) -> EvFilter {
        match f {
            Filter::And(children) => {
                let mut kept: Vec<EvFilter> = children
                    .iter()
                    .map(|c| self.node(c))
                    .filter(|c| *c != EvFilter::All)
                    .collect();
                match kept.len() {
                    0 => EvFilter::All,
                    1 => kept.pop().unwrap_or(EvFilter::All),
                    _ => EvFilter::And { filters: kept },
                }
            }
            Filter::Or(children) => {
                let mut out = Vec::with_capacity(children.len());
                for c in children {
                    let t = self.node(c);
                    if t == EvFilter::All {
                        return EvFilter::All;
                    }
                    out.push(t);
                }
                match out.len() {
                    0 => EvFilter::All,
                    1 => out.pop().unwrap_or(EvFilter::All),
                    _ => EvFilter::Or { filters: out },
                }
            }
            // The negation of a superset is not a superset of the negation.
            Filter::Not(_) => EvFilter::All,
            Filter::Term(t) => match t.field {
                None => self.free_text(&t.predicate),
                Some(i) => {
                    let Some(def) = self.set.at(i) else {
                        return EvFilter::All;
                    };
                    match self.columns.get(&def.name) {
                        Some(col) => self.predicate(col, &t.predicate),
                        None => EvFilter::All,
                    }
                }
            },
        }
    }

    fn free_text(&self, p: &Predicate) -> EvFilter {
        let (Predicate::Contains(v) | Predicate::Equals(v)) = p else {
            return EvFilter::All;
        };
        if !self.pushable_text(v) {
            return EvFilter::All;
        }
        let mut out = Vec::new();
        for pointer in &self.set.free_text {
            match free_text_column(pointer) {
                Some(c) if c.ty == ColumnType::String => out.push(EvFilter::Contains {
                    column: c.name.to_owned(),
                    value: v.clone(),
                    case_insensitive: true,
                }),
                _ => return EvFilter::All,
            }
        }
        match out.len() {
            0 => EvFilter::All,
            1 => out.pop().unwrap_or(EvFilter::All),
            _ => EvFilter::Or { filters: out },
        }
    }

    /// The events store folds case with full Unicode lower-casing (as the API does), so any
    /// needle within the value bound is pushed down.
    fn pushable_text(&self, v: &str) -> bool {
        !v.is_empty() && v.len() <= self.limits.max_value_bytes
    }

    fn predicate(&self, col: &'static Column, p: &Predicate) -> EvFilter {
        use ColumnType as C;
        let column = col.name.to_owned();
        match (col.ty, p) {
            (_, Predicate::Exists) if col.nullable => EvFilter::NotNull { column },
            (C::String, Predicate::Equals(v) | Predicate::Contains(v)) if self.pushable_text(v) => {
                EvFilter::Contains {
                    column,
                    value: v.clone(),
                    case_insensitive: true,
                }
            }
            (C::Ip, Predicate::Ip(ip)) => EvFilter::Eq {
                column,
                value: EvValue::String(ip.to_string()),
            },
            (C::Ip, Predicate::Cidr(net, len)) => EvFilter::Cidr {
                column,
                value: format!("{net}/{len}"),
            },
            (C::UInt16 | C::UInt32 | C::UInt64 | C::Int64, Predicate::Number(cmp, x)) => {
                integer_filter(column, col.ty, *cmp, *x)
            }
            (C::Float64, Predicate::Number(cmp, x)) if x.is_finite() => {
                compare(column, *cmp, EvValue::from(*x))
            }
            (C::Timestamp, Predicate::Date(cmp, t)) if storable(*t) => {
                compare(column, *cmp, EvValue::String(t.to_string()))
            }
            (C::Bool, Predicate::Bool(b)) => EvFilter::Eq {
                column,
                value: EvValue::Bool(*b),
            },
            _ => EvFilter::All,
        }
    }
}

fn compare(column: String, cmp: Cmp, value: EvValue) -> EvFilter {
    match cmp {
        Cmp::Eq => EvFilter::Eq { column, value },
        Cmp::Gt => EvFilter::Gt { column, value },
        Cmp::Ge => EvFilter::Ge { column, value },
        Cmp::Lt => EvFilter::Lt { column, value },
        Cmp::Le => EvFilter::Le { column, value },
    }
}

/// A comparison on an integer column, widened to whole numbers the column can hold.
fn integer_filter(column: String, ty: ColumnType, cmp: Cmp, x: f64) -> EvFilter {
    const LIMIT: f64 = 9.0e15; // inside f64's exact integers
    if !x.is_finite() || x.abs() > LIMIT {
        return EvFilter::All;
    }
    let (lo, hi): (f64, f64) = match ty {
        ColumnType::UInt16 => (0.0, f64::from(u16::MAX)),
        ColumnType::UInt32 => (0.0, f64::from(u32::MAX)),
        ColumnType::UInt64 => (0.0, LIMIT),
        _ => (-LIMIT, LIMIT),
    };
    let fits = |v: f64| v >= lo && v <= hi;
    #[allow(clippy::cast_possible_truncation)]
    let int = |v: f64| EvValue::Number(serde_json::Number::from(v as i64));
    match cmp {
        Cmp::Eq if x.fract() == 0.0 && fits(x) => EvFilter::Eq {
            column,
            value: int(x),
        },
        // v > x and v >= x both imply v >= floor(x).
        Cmp::Gt | Cmp::Ge if fits(x.floor()) => EvFilter::Ge {
            column,
            value: int(x.floor()),
        },
        // v < x and v <= x both imply v <= ceil(x).
        Cmp::Lt | Cmp::Le if fits(x.ceil()) => EvFilter::Le {
            column,
            value: int(x.ceil()),
        },
        _ => EvFilter::All,
    }
}

/// Whether the events store can hold `t` (1970 – 2262).
fn storable(t: Timestamp) -> bool {
    t.unix_nanos() >= 0 && t.unix_seconds() < 9_000_000_000
}

fn nodes(f: &EvFilter) -> usize {
    match f {
        EvFilter::And { filters } | EvFilter::Or { filters } => filters
            .iter()
            .fold(1usize, |n, c| n.saturating_add(nodes(c))),
        EvFilter::Not { filter } => nodes(filter).saturating_add(1),
        _ => 1,
    }
}

fn depth(f: &EvFilter) -> usize {
    match f {
        EvFilter::And { filters } | EvFilter::Or { filters } => filters
            .iter()
            .map(depth)
            .max()
            .unwrap_or(0)
            .saturating_add(1),
        EvFilter::Not { filter } => depth(filter).saturating_add(1),
        _ => 0,
    }
}

/// `[from, to)` on `started_at` given by the top-level conjuncts of the filter.
pub(crate) fn started_bounds(
    filter: Option<&Filter>,
    set: &FieldSet,
) -> (Option<Timestamp>, Option<Timestamp>) {
    let Some(time) = set.time_field else {
        return (None, None);
    };
    let terms: Vec<&Filter> = match filter {
        Some(Filter::And(children)) => children.iter().collect(),
        Some(t @ Filter::Term(_)) => vec![t],
        _ => Vec::new(),
    };
    let next = |t: Timestamp| t.checked_add(Duration::from_nanos(1)).unwrap_or(t);
    let (mut lo, mut hi): (Option<Timestamp>, Option<Timestamp>) = (None, None);
    for t in terms {
        let Filter::Term(term) = t else { continue };
        if term.field != Some(time) {
            continue;
        }
        let Predicate::Date(cmp, at) = term.predicate else {
            continue;
        };
        let (l, h) = match cmp {
            Cmp::Ge => (Some(at), None),
            Cmp::Gt => (Some(next(at)), None),
            Cmp::Eq => (Some(at), Some(next(at))),
            Cmp::Lt => (None, Some(at)),
            Cmp::Le => (None, Some(next(at))),
        };
        if let Some(l) = l {
            lo = Some(lo.map_or(l, |x| x.max(l)));
        }
        if let Some(h) = h {
            hi = Some(hi.map_or(h, |x| x.min(h)));
        }
    }
    (lo, hi)
}

/// [`SessionStore`] on an [`EventStore`].
pub struct EventSessionStore {
    events: Arc<dyn EventStore>,
    env: Arc<dyn rsh_base::Env>,
    limits: BackendLimits,
    query: QueryLimits,
}

impl EventSessionStore {
    /// Sessions of `events`; `query` are the events store's own limits (pages are sized to fit).
    pub fn new(
        events: Arc<dyn EventStore>,
        env: Arc<dyn rsh_base::Env>,
        limits: BackendLimits,
        query: QueryLimits,
    ) -> Self {
        Self {
            events,
            env,
            limits,
            query,
        }
    }

    fn page_rows(&self) -> u32 {
        u32::try_from(self.query.max_result_rows.min(5_000))
            .unwrap_or(5_000)
            .max(1)
    }

    fn max_span(&self) -> Duration {
        let days = self
            .query
            .max_range_days
            .min(self.limits.max_session_range_days);
        Duration::from_secs(u64::from(days).saturating_mul(86_400))
    }

    /// The time range searched for candidates.
    fn search_range(
        &self,
        query: &ListQuery,
        pushed: bool,
    ) -> Result<Option<TimeRange>, StoreError> {
        let now = Timestamp::now(self.env.as_ref());
        let (lo, hi) = started_bounds(query.filter.as_ref(), query.fields);
        let floor = Timestamp::UNIX_EPOCH;
        let from = match lo {
            Some(l) => l.max(floor),
            None => now
                .checked_sub(self.limits.default_session_window)
                .unwrap_or(floor),
        };
        let mut to = hi.unwrap_or_else(|| now.checked_add(SKEW).unwrap_or(now));
        if pushed && hi.is_some() {
            // An event matching the pushed-down filter may come after the session started.
            to = to
                .checked_add(self.limits.max_session_duration)
                .unwrap_or(to);
        }
        if from >= to {
            return Ok(None);
        }
        // `from` is before `to`: no difference means one too long for a `Duration`.
        let span = to.duration_since(from).unwrap_or(Duration::MAX);
        if span > self.max_span() {
            return Err(StoreError::InvalidTimeRange(format!(
                "session search covers at most {} days; bound started_at",
                self.max_span().as_secs() / 86_400
            )));
        }
        Ok(Some(TimeRange::new(from, to)))
    }

    /// Distinct sessions with an event matching `filter` in `range`, newest first, and whether
    /// a bound stopped the scan.
    async fn candidates(
        &self,
        range: TimeRange,
        filter: EvFilter,
    ) -> Result<(Vec<SessionId>, bool), StoreError> {
        let filter = match filter {
            EvFilter::All => EvFilter::NotNull {
                column: SESSION_COLUMN.to_owned(),
            },
            f => EvFilter::And {
                filters: vec![
                    f,
                    EvFilter::NotNull {
                        column: SESSION_COLUMN.to_owned(),
                    },
                ],
            },
        };
        let max = usize::try_from(self.limits.max_session_candidates).unwrap_or(usize::MAX);
        let scan_cap = self.limits.max_session_events.saturating_mul(10);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut read = 0usize;
        let mut after = None;
        loop {
            let q = SearchQuery {
                range,
                filter: filter.clone(),
                columns: Some(vec![SESSION_COLUMN.to_owned()]),
                order: Order::NewestFirst,
                limit: self.page_rows(),
                after: after.take(),
            };
            let page = self.events.search(&q).await.map_err(query_error)?;
            read = read.saturating_add(page.rows.len());
            for row in &page.rows {
                let Some(FlatValue::String(s)) = row.row.get(SESSION_COLUMN) else {
                    continue;
                };
                if !seen.insert(s.clone()) {
                    continue;
                }
                if let Ok(id) = SessionId::from_str(s) {
                    out.push(id);
                    if out.len() >= max {
                        return Ok((out, true));
                    }
                }
            }
            match page.next {
                Some(c) if read < scan_cap => after = Some(c),
                Some(_) => return Ok((out, true)),
                None => return Ok((out, false)),
            }
        }
    }

    /// The events of `ids` (one `In` per chunk), grouped by session in time order. Stops before
    /// a chunk that would pass the event bound; returns whether it stopped.
    async fn assemble(
        &self,
        mut ids: Vec<SessionId>,
    ) -> Result<(Vec<SessionRecord>, bool), StoreError> {
        // Newest sessions first, so a bound keeps the most recent ones.
        ids.sort_by_key(|id| std::cmp::Reverse(id.timestamp_millis()));
        let chunk_cap = MAX_IN_VALUES.min(self.query.max_list_values).max(1);
        let max_span = self.max_span();
        let mut records = Vec::new();
        let mut total = 0usize;
        let mut rest = ids.as_slice();
        while !rest.is_empty() {
            // A chunk: ids whose creation windows fit one range the store accepts.
            let newest = rest.first().map(created).unwrap_or(Timestamp::UNIX_EPOCH);
            let mut n = 0usize;
            for id in rest.iter().take(chunk_cap) {
                let span = session_window(newest, self.limits.max_session_duration)
                    .to
                    .duration_since(created(id))
                    .unwrap_or(Duration::MAX)
                    .saturating_add(SKEW);
                if n > 0 && span > max_span {
                    break;
                }
                n = n.saturating_add(1);
            }
            let (chunk, tail) = rest.split_at(n.min(rest.len()).max(1));
            rest = tail;
            let oldest = chunk.last().map(created).unwrap_or(newest);
            let range = TimeRange::new(
                oldest.checked_sub(SKEW).unwrap_or(Timestamp::UNIX_EPOCH),
                session_window(newest, self.limits.max_session_duration).to,
            );
            let filter = EvFilter::In {
                column: SESSION_COLUMN.to_owned(),
                values: chunk
                    .iter()
                    .map(|i| EvValue::String(i.to_string()))
                    .collect(),
            };
            let budget = self.limits.max_session_events.saturating_sub(total);
            let Some(rows) = self.read_all(range, filter, budget).await? else {
                if records.is_empty() {
                    return Err(StoreError::TooBroad(
                        "events of the matching sessions".to_owned(),
                    ));
                }
                return Ok((records, true));
            };
            total = total.saturating_add(rows.len());
            let mut grouped: BTreeMap<String, Vec<(TransactionId, rsh_core::Event)>> =
                BTreeMap::new();
            for row in rows {
                let Some(FlatValue::String(sid)) = row.row.get(SESSION_COLUMN) else {
                    continue;
                };
                let sid = sid.clone();
                if let Some(pair) = transaction(&row) {
                    grouped.entry(sid).or_default().push(pair);
                }
            }
            for id in chunk {
                if let Some(events) = grouped.remove(&id.to_string())
                    && let Some(r) = record_from_events(*id, events)
                {
                    records.push(r);
                }
            }
        }
        Ok((records, false))
    }

    /// Every event matching `filter` in `range`, oldest first, or `None` past `budget` rows.
    async fn read_all(
        &self,
        range: TimeRange,
        filter: EvFilter,
        budget: usize,
    ) -> Result<Option<Vec<StoredEvent>>, StoreError> {
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let q = SearchQuery {
                range,
                filter: filter.clone(),
                columns: Some(vec![
                    EVENT_COLUMN.to_owned(),
                    SESSION_COLUMN.to_owned(),
                    TRANSACTION_COLUMN.to_owned(),
                ]),
                order: Order::OldestFirst,
                limit: self.page_rows(),
                after: after.take(),
            };
            let page = self.events.search(&q).await.map_err(query_error)?;
            out.extend(page.rows);
            if out.len() > budget {
                return Ok(None);
            }
            match page.next {
                Some(c) => after = Some(c),
                None => return Ok(Some(out)),
            }
        }
    }
}

/// Creation time of a session identifier (UUIDv7).
fn created(id: &SessionId) -> Timestamp {
    i64::try_from(id.timestamp_millis())
        .ok()
        .and_then(Timestamp::from_unix_millis)
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Where the events of a session created at `at` lie.
fn session_window(at: Timestamp, max_duration: Duration) -> TimeRange {
    TimeRange::around(at, SKEW, max_duration.saturating_add(SKEW))
}

/// The transaction identifier and the event of a stored row (rows whose document does not
/// parse are skipped and logged).
fn transaction(row: &StoredEvent) -> Option<(TransactionId, rsh_core::Event)> {
    let event = match row.event() {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(key = %row.key, error = %e, "stored event skipped");
            return None;
        }
    };
    let tid = match row.row.get(TRANSACTION_COLUMN) {
        Some(FlatValue::String(s)) => TransactionId::from_str(s).ok(),
        _ => None,
    }
    .or_else(|| synthetic_transaction(row));
    tid.map(|t| (t, event))
}

/// A stable transaction identifier for an event that carries none: its time and a digest of
/// its key.
fn synthetic_transaction(row: &StoredEvent) -> Option<TransactionId> {
    let millis = u128::try_from(row.timestamp.unix_millis()).unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    let digest = Sha256::digest(row.key.as_bytes());
    let mut tail = [0u8; 16];
    tail.copy_from_slice(digest.get(..16)?);
    let bits = u128::from_be_bytes(tail);
    let v = (millis << 80)
        | (7u128 << 76)
        | (((bits >> 64) & 0xFFF) << 64)
        | (0b10u128 << 62)
        | (bits & ((1u128 << 62) - 1));
    TransactionId::from_uuid(uuid::Uuid::from_u128(v)).ok()
}

/// Errors of a search: what the store refuses in a query derived from the request is the
/// caller's to fix.
pub(crate) fn query_error(e: rsh_store::StoreError) -> StoreError {
    match e {
        rsh_store::StoreError::Invalid(m) => StoreError::InvalidQuery(m),
        rsh_store::StoreError::LimitExceeded { what, limit } => {
            StoreError::InvalidQuery(format!("{what} over the limit of {limit}"))
        }
        other => store_error(other),
    }
}

impl EventSessionStore {
    async fn select_page(
        &self,
        query: &ListQuery,
        hide: bool,
    ) -> Result<PageOut<SessionSummary>, StoreError> {
        let pushed = query.filter.as_ref().map_or(EvFilter::All, |f| {
            Translator::new(query.fields, &self.query).translate(f)
        });
        let Some(range) = self.search_range(query, pushed != EvFilter::All)? else {
            return Ok(PageOut {
                items: Vec::new(),
                next: None,
                total: Some(0),
            });
        };
        let (ids, capped) = self.candidates(range, pushed).await?;
        let (records, cut) = self.assemble(ids).await?;
        let hide = hide && marks::searches_text(query);
        let rows: Vec<(String, Value, &SessionRecord)> = records
            .iter()
            .filter_map(|r| {
                // A search over the text of events does not look at what is hidden from it.
                let shown = if hide {
                    serde_json::to_value(marks::searchable(r))
                } else {
                    serde_json::to_value(r)
                };
                shown.ok().map(|j| (r.summary.id.to_string(), j, r))
            })
            .collect();
        let sel = select(rows.iter().map(|(id, j, _)| (id.as_str(), j)), query);
        let index: HashMap<&str, &SessionRecord> =
            rows.iter().map(|(id, _, r)| (id.as_str(), *r)).collect();
        Ok(PageOut {
            items: sel
                .ids
                .iter()
                .filter_map(|id| index.get(id.as_str()).map(|r| r.summary.clone()))
                .collect(),
            next: sel.next,
            total: (!capped && !cut).then_some(sel.total),
        })
    }
}

impl SessionStore for EventSessionStore {
    fn marked_naming<'a>(
        &'a self,
        sha: &'a Sha256Digest,
        from: Timestamp,
        to: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let contains = |value: &str| EvFilter::Contains {
                column: EVENT_COLUMN.to_owned(),
                value: value.to_owned(),
                case_insensitive: false,
            };
            let filter = EvFilter::And {
                filters: vec![
                    contains(&sha.to_hex()),
                    EvFilter::Or {
                        filters: marks::MARK_TEXTS.iter().map(|m| contains(m)).collect(),
                    },
                ],
            };
            // The store searches a bounded span at once: window by window, newest first.
            let days = u64::from(self.query.max_range_days.max(1));
            let span = Duration::from_secs(days.saturating_mul(86_400));
            let oldest = from.checked_sub(SKEW).unwrap_or(from);
            let mut end = to.checked_add(SKEW).unwrap_or(to);
            for _ in 0..MAX_MARK_WINDOWS {
                let start = end.checked_sub(span).map_or(oldest, |t| t.max(oldest));
                // One row is enough; the digest is not in a column of its own.
                let q = SearchQuery {
                    range: TimeRange::new(start, end),
                    filter: filter.clone(),
                    columns: Some(vec![SESSION_COLUMN.to_owned()]),
                    order: Order::NewestFirst,
                    limit: 1,
                    after: None,
                };
                let page = self.events.search(&q).await.map_err(store_error)?;
                if !page.rows.is_empty() {
                    return Ok(true);
                }
                if start <= oldest {
                    return Ok(false);
                }
                end = start;
            }
            Err(StoreError::Unavailable(
                "the file was seen over a longer time than is asked about".to_owned(),
            ))
        })
    }

    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        Box::pin(self.select_page(query, true))
    }

    fn search_cleartext<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<SessionSummary>, StoreError>> {
        Box::pin(self.select_page(query, false))
    }

    fn get<'a>(
        &'a self,
        id: SessionId,
        max_transactions: usize,
    ) -> BoxFuture<'a, Result<Option<(SessionRecord, bool)>, StoreError>> {
        Box::pin(async move {
            let range = session_window(created(&id), self.limits.max_session_duration);
            let filter = EvFilter::Eq {
                column: SESSION_COLUMN.to_owned(),
                value: EvValue::String(id.to_string()),
            };
            let mut rows = Vec::new();
            let mut after = None;
            let mut truncated = false;
            loop {
                let q = SearchQuery {
                    range,
                    filter: filter.clone(),
                    columns: Some(vec![
                        EVENT_COLUMN.to_owned(),
                        SESSION_COLUMN.to_owned(),
                        TRANSACTION_COLUMN.to_owned(),
                    ]),
                    order: Order::OldestFirst,
                    limit: self.page_rows(),
                    after: after.take(),
                };
                let page = self.events.search(&q).await.map_err(store_error)?;
                rows.extend(page.rows);
                if rows.len() >= self.limits.max_session_events {
                    rows.truncate(self.limits.max_session_events);
                    truncated = page.next.is_some() || truncated;
                    break;
                }
                match page.next {
                    Some(c) => after = Some(c),
                    None => break,
                }
            }
            let events: Vec<(TransactionId, rsh_core::Event)> =
                rows.iter().filter_map(transaction).collect();
            Ok(record_from_events(id, events).map(|mut r| {
                let more = truncated || r.transactions.len() > max_transactions;
                r.transactions.truncate(max_transactions);
                (r, more)
            }))
        })
    }
}

/// The session catalogue (re-exported for tests of the translation).
pub fn catalogue() -> &'static FieldSet {
    session_fields()
}
