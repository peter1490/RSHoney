//! In-memory events store with the observable behaviour of the ClickHouse backend:
//! rows deduplicated on `(timestamp, key)` (the `ReplacingMergeTree` sorting key), batch tokens
//! remembered over the same window as ClickHouse's insert deduplication, roll-ups accumulated
//! per accepted batch (so a re-delivered event is counted twice until rebuilt, exactly as a
//! materialised view does), two-valued filter semantics, the same orderings and tie-breaks.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_core::event::{ColumnType, FlatRow, FlatValue};
use tokio::sync::oneshot;

use crate::config::QueryLimits;
use crate::error::{StoreError, StoreResult};
use crate::events::columns::{ColumnRef, INSERTED_AT_COLUMN, KEY_COLUMN};
use crate::events::expiry::{REFERENCE_KINDS, RefKind, RefMark, RefScope, References, Spare};
use crate::events::query::{
    self, AggregateQuery, AggregateResult, ExportQuery, HistogramBucket, Order, RAggregation,
    RFilter, SearchPage, SearchQuery, StoredEvent, TailPage, TailQuery, TermBucket, TimeRange,
    TypedValue, ip_of,
};
use crate::events::rollup::{
    Acc, DimFilter, DimType, MetricValue, RRollupQuery, Rollup, RollupQuery, RollupRow,
    SessionSummary, contributions, dim_cmp, validate_rollup,
};
use crate::events::{
    DeleteRequest, EventBatch, EventStore, EventStream, Filter, InsertReport, NOT_WHOLE, RefSet,
    SessionListQuery, SessionPage, require_whole_days,
};
use crate::health::{HealthReport, SchemaVersion};
use crate::observer::Backend;
use crate::retention::RetentionPolicy;

/// Batch tokens remembered (ClickHouse `non_replicated_deduplication_window`).
const TOKEN_WINDOW: usize = 1000;

#[derive(Clone, Debug)]
struct Stored {
    key: String,
    timestamp: Timestamp,
    inserted_at: Timestamp,
    row: FlatRow,
    text: String,
}

type RollupTable = BTreeMap<(i64, Vec<String>), Vec<Acc>>;

#[derive(Default)]
struct Inner {
    rows: BTreeMap<(Timestamp, String), Stored>,
    tokens: VecDeque<String>,
    token_set: HashSet<String>,
    rollups: HashMap<Rollup, RollupTable>,
}

/// The references deletes read.
#[derive(Default)]
struct Refs {
    /// The set of each scope.
    sets: HashMap<String, References>,
    /// Sets being written in parts, by number: the scope, the parts so far and their length.
    open: HashMap<u64, (String, References, u64)>,
    /// What was protected, each with its place in the order of protections.
    protected: Vec<(u64, References)>,
    /// The last place given.
    order: u64,
    /// While set, nothing can be added to what is protected.
    refusing: bool,
}

/// Deletes that were sent and have not run.
#[derive(Default)]
struct Sent {
    /// While set, a delete that is sent waits, as one behind a busy merge does.
    stalled: bool,
    /// While set, a delete that is sent gets no answer and does not arrive.
    unanswered: bool,
    waiting: Vec<(DeleteRequest, Spare, Timestamp)>,
}

/// The in-memory events store.
pub struct MemoryEventStore {
    env: Arc<dyn Env>,
    limits: QueryLimits,
    max_rows: usize,
    inner: RwLock<Inner>,
    /// The tier moves last applied.
    moves: RwLock<Option<RetentionPolicy>>,
    /// Whether the store holds a rule that deletes by itself (set by hand: nothing here
    /// sets one).
    delete_rule: RwLock<bool>,
    references: RwLock<Refs>,
    sent: Mutex<Sent>,
    /// Why nothing may be deleted by age, once set.
    unfit: Mutex<Option<String>>,
    /// Where the next count waits, once armed.
    hold_count: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
}

impl std::fmt::Debug for MemoryEventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryEventStore")
            .field("rows", &self.inner.read().rows.len())
            .field("max_rows", &self.max_rows)
            .finish()
    }
}

impl MemoryEventStore {
    /// A store holding at most `max_rows` rows, with `limits` and `env`'s clock.
    pub fn new(env: Arc<dyn Env>, limits: QueryLimits, max_rows: usize) -> Self {
        Self {
            env,
            limits,
            max_rows,
            inner: RwLock::new(Inner::default()),
            moves: RwLock::new(None),
            delete_rule: RwLock::new(false),
            references: RwLock::new(Refs::default()),
            sent: Mutex::new(Sent::default()),
            hold_count: Mutex::new(None),
            unfit: Mutex::new(None),
        }
    }

    /// Puts or removes a rule that deletes by itself, as somebody setting one by hand would.
    pub fn set_delete_rule(&self, on: bool) {
        *self.delete_rule.write() = on;
    }

    /// While `on`, a delete that is sent stays unfinished; turning it off runs those that
    /// were not cancelled, with the references of that moment. One that waits for its delete
    /// ([`EventStore::delete_sparing`]) is answered an error.
    pub fn stall_deletes(&self, on: bool) {
        let waiting = {
            let mut sent = self.sent.lock();
            sent.stalled = on;
            if on {
                Vec::new()
            } else {
                std::mem::take(&mut sent.waiting)
            }
        };
        for (req, spare, day) in waiting {
            // What was accepted when it was sent is accepted now. One whose set is gone takes
            // nothing and stays under way, as a delete that fails does.
            if self.delete_day(&req, &spare, day).is_err() && !self.holds_set(&spare) {
                self.sent.lock().waiting.push((req, spare, day));
            }
        }
    }

    /// While `on`, a delete that is sent is answered an error that does not say whether it
    /// will run, as when the answer is lost.
    pub fn lose_answers(&self, on: bool) {
        self.sent.lock().unanswered = on;
    }

    /// Makes [`EventStore::delete_preconditions`] fail with `why`, or succeed again.
    pub fn refuse_deletes(&self, why: Option<String>) {
        *self.unfit.lock() = why;
    }

    /// While `on`, [`EventStore::add_protected`] fails, as with its table gone for good.
    pub fn refuse_protected(&self, on: bool) {
        self.references.write().refusing = on;
    }

    /// Makes the next [`EventStore::count_sparing`] stop until it is told to go on: the first
    /// end says when it has stopped, sending on the second lets it go on. For a test that acts
    /// between what a caller reads and what it does next.
    pub fn hold_next_count(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (stopped, seen) = oneshot::channel();
        let (go, gone) = oneshot::channel();
        *self.hold_count.lock() = Some((stopped, gone));
        (seen, go)
    }

    /// Loses every set of references, as a truncated table would.
    pub fn lose_references(&self) {
        self.references.write().sets.clear();
    }

    /// Whether the set `spare` reads is there.
    fn holds_set(&self, spare: &Spare) -> bool {
        self.references
            .read()
            .sets
            .contains_key(&spare.scope.name())
    }

    /// Whether `row` is named by what `spare` reads.
    fn spared(refs: &Refs, row: &Stored, spare: &Spare) -> bool {
        let named = |set: &References| {
            REFERENCE_KINDS.iter().any(|(kind, column)| {
                let value = if *column == KEY_COLUMN {
                    Some(row.key.as_str())
                } else {
                    match row.row.get(column) {
                        Some(FlatValue::String(v)) => Some(v.as_str()),
                        _ => None,
                    }
                };
                value.is_some_and(|v| set.of(kind).is_some_and(|s| s.contains(v)))
            })
        };
        refs.sets.get(&spare.scope.name()).is_some_and(named)
            || refs
                .protected
                .iter()
                .any(|(order, set)| *order > spare.since.0 && named(set))
    }

    /// The keys of the rows a delete of `req` sparing `spare` takes.
    fn due(&self, req: &DeleteRequest, spare: &Spare) -> StoreResult<Vec<(Timestamp, String)>> {
        req.range.validate(u32::MAX / 86_400)?;
        let filter = query::validate_filter(&req.filter, &self.limits)?;
        if !self.holds_set(spare) {
            return Err(StoreError::Unavailable(format!(
                "{NOT_WHOLE}: there is no set of {}",
                spare.scope.name()
            )));
        }
        let refs = self.references.read();
        Ok(self
            .inner
            .read()
            .rows
            .range(span(&req.range))
            .filter(|(_, s)| eval(&filter, s) && !Self::spared(&refs, s, spare))
            .map(|(k, _)| k.clone())
            .collect())
    }

    /// Runs the delete of one day.
    fn delete_day(&self, req: &DeleteRequest, spare: &Spare, day: Timestamp) -> StoreResult<u64> {
        let doomed: Vec<(Timestamp, String)> = self
            .due(req, spare)?
            .into_iter()
            .filter(|(t, _)| day_of(*t) == day)
            .collect();
        let mut inner = self.inner.write();
        for k in &doomed {
            inner.rows.remove(k);
        }
        Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
    }

    /// Number of stored rows.
    pub fn len(&self) -> usize {
        self.inner.read().rows.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn accumulate(inner: &mut Inner, row: &FlatRow, ts: Timestamp) {
        for r in Rollup::ALL {
            let spec = r.spec();
            let table = inner.rollups.entry(r).or_default();
            for (bucket, dims, deltas) in contributions(spec, row, ts) {
                let slot = table
                    .entry((bucket, dims))
                    .or_insert_with(|| spec.metrics.iter().map(|m| Acc::new(m.kind)).collect());
                for (a, d) in slot.iter_mut().zip(deltas.iter()) {
                    a.merge(d);
                }
            }
        }
    }
}

/// The row as the table holds it: the event's columns followed by the derived ones.
fn with_derived(row: &FlatRow, derived: &[FlatValue]) -> FlatRow {
    let mut all = row.0.clone();
    let names = ColumnRef::derived_columns().map(ColumnRef::name);
    all.extend(names.zip(derived.iter().cloned()));
    FlatRow(all)
}

// ---------------------------------------------------------------------------------------------
// Value access and comparison
// ---------------------------------------------------------------------------------------------

fn value<'a>(s: &'a Stored, col: ColumnRef, tmp: &'a mut Option<FlatValue>) -> &'a FlatValue {
    match col.name() {
        KEY_COLUMN => tmp.insert(FlatValue::String(s.key.clone())),
        INSERTED_AT_COLUMN => tmp.insert(FlatValue::Timestamp(s.inserted_at)),
        name => s.row.get(name).unwrap_or(&FlatValue::Null),
    }
}

fn cmp_typed(col: ColumnRef, v: &FlatValue, t: &TypedValue) -> Option<Ordering> {
    match (v, t) {
        (FlatValue::Null, _) => None,
        (FlatValue::String(a), TypedValue::Str(b)) => Some(a.as_bytes().cmp(b.as_bytes())),
        (FlatValue::UInt(a), TypedValue::UInt(b)) => Some(a.cmp(b)),
        (FlatValue::Int(a), TypedValue::Int(b)) => Some(a.cmp(b)),
        (FlatValue::Float(a), TypedValue::Float(b)) => a.partial_cmp(b),
        (FlatValue::Bool(a), TypedValue::Bool(b)) => Some(a.cmp(b)),
        (FlatValue::Timestamp(a), TypedValue::Ts(b)) => Some(a.cmp(b)),
        (v, TypedValue::Ip(b)) if col.ty() == ColumnType::Ip => {
            ip_of(v).map(|a| a.octets().cmp(&b.octets()))
        }
        _ => None,
    }
}

fn eval(f: &RFilter, s: &Stored) -> bool {
    let mut tmp = None;
    match f {
        RFilter::True => true,
        RFilter::And(v) => v.iter().all(|x| eval(x, s)),
        RFilter::Or(v) => v.iter().any(|x| eval(x, s)),
        RFilter::Not(x) => !eval(x, s),
        RFilter::Cmp(c, op, t) => {
            cmp_typed(*c, value(s, *c, &mut tmp), t).is_some_and(|o| op.holds(o))
        }
        RFilter::In(c, ts) => {
            let v = value(s, *c, &mut tmp);
            ts.iter()
                .any(|t| cmp_typed(*c, v, t) == Some(Ordering::Equal))
        }
        RFilter::IsNull(c) => matches!(value(s, *c, &mut tmp), FlatValue::Null),
        RFilter::NotNull(c) => !matches!(value(s, *c, &mut tmp), FlatValue::Null),
        RFilter::Contains { col, needle, ci } => match value(s, *col, &mut tmp) {
            FlatValue::String(h) => {
                if *ci {
                    h.to_lowercase().contains(&needle.to_lowercase())
                } else {
                    h.contains(needle.as_str())
                }
            }
            _ => false,
        },
        RFilter::Prefix(c, p) => {
            matches!(value(s, *c, &mut tmp), FlatValue::String(h) if h.starts_with(p.as_str()))
        }
        RFilter::Has(c, e) => {
            matches!(value(s, *c, &mut tmp), FlatValue::StringArray(a) if a.contains(e))
        }
        RFilter::HasAny(c, es) => matches!(
            value(s, *c, &mut tmp),
            FlatValue::StringArray(a) if a.iter().any(|x| es.contains(x))
        ),
        RFilter::IpRange(c, lo, hi) => ip_of(value(s, *c, &mut tmp))
            .is_some_and(|ip| ip.octets() >= lo.octets() && ip.octets() <= hi.octets()),
        RFilter::Text(n) => s.text.contains(n.as_str()),
    }
}

/// Orders values as ClickHouse does for `ORDER BY … ASC` (null last).
fn flat_cmp(ty: ColumnType, a: &FlatValue, b: &FlatValue) -> Ordering {
    match (a, b) {
        (FlatValue::Null, FlatValue::Null) => Ordering::Equal,
        (FlatValue::Null, _) => Ordering::Greater,
        (_, FlatValue::Null) => Ordering::Less,
        (FlatValue::String(x), FlatValue::String(y)) if ty == ColumnType::Ip => ip_of(a)
            .map(|v| v.octets())
            .cmp(&ip_of(b).map(|v| v.octets()))
            .then_with(|| x.as_bytes().cmp(y.as_bytes())),
        (FlatValue::String(x), FlatValue::String(y)) => x.as_bytes().cmp(y.as_bytes()),
        (FlatValue::UInt(x), FlatValue::UInt(y)) => x.cmp(y),
        (FlatValue::Int(x), FlatValue::Int(y)) => x.cmp(y),
        (FlatValue::Float(x), FlatValue::Float(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (FlatValue::Bool(x), FlatValue::Bool(y)) => x.cmp(y),
        (FlatValue::Timestamp(x), FlatValue::Timestamp(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

/// Grouping identity of a value.
fn group_key(v: &FlatValue) -> String {
    match v {
        FlatValue::Null => "\u{0}null".into(),
        FlatValue::Bool(b) => format!("b{b}"),
        FlatValue::UInt(u) => format!("u{u}"),
        FlatValue::Int(i) => format!("i{i}"),
        FlatValue::Float(f) => format!("f{}", f.to_bits()),
        FlatValue::String(s) => format!("s{s}"),
        FlatValue::Timestamp(t) => format!("t{}", t.unix_nanos()),
        FlatValue::StringArray(a) => format!("a{}", a.join("\u{0}")),
    }
}

/// The values a row contributes to a grouping on `col` (array elements, or the scalar).
fn group_values(s: &Stored, col: ColumnRef) -> Vec<FlatValue> {
    let mut tmp = None;
    match value(s, col, &mut tmp) {
        FlatValue::StringArray(a) => a.iter().cloned().map(FlatValue::String).collect(),
        v => vec![v.clone()],
    }
}

fn project(s: &Stored, cols: &[ColumnRef]) -> StoredEvent {
    let row = cols
        .iter()
        .map(|c| {
            let mut tmp = None;
            (c.name(), value(s, *c, &mut tmp).clone())
        })
        .collect();
    StoredEvent {
        key: s.key.clone(),
        inserted_at: s.inserted_at,
        timestamp: s.timestamp,
        row: FlatRow(row),
    }
}

fn metric_cmp(a: &MetricValue, b: &MetricValue) -> Ordering {
    // Descending, nulls last.
    match (a, b) {
        (MetricValue::Count(x), MetricValue::Count(y)) => y.cmp(x),
        (MetricValue::Time(x), MetricValue::Time(y)) => match (x, y) {
            (Some(x), Some(y)) => y.cmp(x),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
        (MetricValue::Float(x), MetricValue::Float(y)) => match (x, y) {
            (Some(x), Some(y)) => y.partial_cmp(x).unwrap_or(Ordering::Equal),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
        _ => Ordering::Equal,
    }
}

/// Keys of rows whose timestamp is in `[from, to)` (keys are never below the empty string).
fn span(r: &TimeRange) -> std::ops::Range<(Timestamp, String)> {
    (r.from, String::new())..(r.to, String::new())
}

/// The first instant of the day of `t`.
fn day_of(t: Timestamp) -> Timestamp {
    Timestamp::from_unix_seconds(t.unix_seconds().div_euclid(86_400) * 86_400).unwrap_or(t)
}

// ---------------------------------------------------------------------------------------------
// EventStore
// ---------------------------------------------------------------------------------------------

impl MemoryEventStore {
    fn search_sync(&self, q: &SearchQuery) -> StoreResult<SearchPage> {
        q.range.validate(self.limits.max_range_days)?;
        if q.limit == 0 || u64::from(q.limit) > self.limits.max_result_rows {
            return Err(StoreError::LimitExceeded {
                what: "search page rows",
                limit: self.limits.max_result_rows,
            });
        }
        let filter = query::validate_filter(&q.filter, &self.limits)?;
        let cols = query::resolve_columns(q.columns.as_ref())?;
        let inner = self.inner.read();
        let iter = inner.rows.range(span(&q.range)).map(|(_, s)| s);
        let after = q.after.as_ref();
        let keep = |s: &&Stored| -> bool {
            let pos_ok = match (after, q.order) {
                (None, _) => true,
                (Some(c), Order::NewestFirst) => {
                    (s.timestamp, s.key.as_bytes()) < (c.timestamp, c.key.as_bytes())
                }
                (Some(c), Order::OldestFirst) => {
                    (s.timestamp, s.key.as_bytes()) > (c.timestamp, c.key.as_bytes())
                }
            };
            pos_ok && eval(&filter, s)
        };
        let want = usize::try_from(q.limit)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let mut rows: Vec<StoredEvent> = match q.order {
            Order::NewestFirst => iter
                .rev()
                .filter(keep)
                .take(want)
                .map(|s| project(s, &cols))
                .collect(),
            Order::OldestFirst => iter
                .filter(keep)
                .take(want)
                .map(|s| project(s, &cols))
                .collect(),
        };
        let next = if rows.len() > usize::try_from(q.limit).unwrap_or(usize::MAX) {
            rows.truncate(usize::try_from(q.limit).unwrap_or(usize::MAX));
            rows.last().map(StoredEvent::cursor)
        } else {
            None
        };
        Ok(SearchPage { rows, next })
    }

    fn aggregate_sync(&self, q: &AggregateQuery) -> StoreResult<AggregateResult> {
        q.range.validate(self.limits.max_range_days)?;
        let filter = query::validate_filter(&q.filter, &self.limits)?;
        let agg = query::validate_aggregation(q, &self.limits)?;
        let inner = self.inner.read();
        let matching = inner
            .rows
            .range(span(&q.range))
            .map(|(_, s)| s)
            .filter(|s| eval(&filter, s));
        Ok(match agg {
            RAggregation::Count => {
                AggregateResult::Count(u64::try_from(matching.count()).unwrap_or(u64::MAX))
            }
            RAggregation::CountDistinct(c) => {
                let mut set = BTreeSet::new();
                for s in matching {
                    for v in group_values(s, c) {
                        if !matches!(v, FlatValue::Null) {
                            set.insert(group_key(&v));
                        }
                    }
                }
                AggregateResult::Distinct(u64::try_from(set.len()).unwrap_or(u64::MAX))
            }
            RAggregation::TopN(c, limit) => {
                let mut counts: HashMap<String, (FlatValue, u64)> = HashMap::new();
                for s in matching {
                    for v in group_values(s, c) {
                        let e = counts.entry(group_key(&v)).or_insert((v, 0));
                        e.1 += 1;
                    }
                }
                let mut buckets: Vec<TermBucket> = counts
                    .into_values()
                    .map(|(key, count)| TermBucket { key, count })
                    .collect();
                buckets.sort_by(|a, b| {
                    b.count
                        .cmp(&a.count)
                        .then_with(|| flat_cmp(c.ty(), &a.key, &b.key))
                });
                buckets.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
                AggregateResult::Terms(buckets)
            }
            RAggregation::Histogram { step_ms, split } => {
                let mut counts: HashMap<(i64, String), (Option<FlatValue>, u64)> = HashMap::new();
                for s in matching {
                    let ms = s.timestamp.unix_millis();
                    let bucket = ms.div_euclid(step_ms).saturating_mul(step_ms);
                    match split {
                        None => {
                            counts.entry((bucket, String::new())).or_insert((None, 0)).1 += 1;
                        }
                        Some(c) => {
                            for v in group_values(s, c) {
                                let e = counts
                                    .entry((bucket, group_key(&v)))
                                    .or_insert((Some(v), 0));
                                e.1 += 1;
                            }
                        }
                    }
                }
                let ty = split.map_or(ColumnType::String, |c| c.ty());
                let mut buckets: Vec<HistogramBucket> = counts
                    .into_iter()
                    .filter_map(|((b, _), (key, count))| {
                        Timestamp::from_unix_millis(b).map(|start| HistogramBucket {
                            start,
                            key,
                            count,
                        })
                    })
                    .collect();
                buckets.sort_by(|a, b| {
                    a.start.cmp(&b.start).then_with(|| match (&a.key, &b.key) {
                        (Some(x), Some(y)) => flat_cmp(ty, x, y),
                        _ => Ordering::Equal,
                    })
                });
                let max = usize::try_from(self.limits.max_buckets).unwrap_or(usize::MAX);
                let truncated = buckets.len() > max;
                buckets.truncate(max);
                AggregateResult::Histogram { buckets, truncated }
            }
        })
    }

    fn tail_sync(&self, q: &TailQuery) -> StoreResult<TailPage> {
        if q.limit == 0 || u64::from(q.limit) > self.limits.max_result_rows {
            return Err(StoreError::LimitExceeded {
                what: "tail rows",
                limit: self.limits.max_result_rows,
            });
        }
        let filter = query::validate_filter(&q.filter, &self.limits)?;
        let cols = query::resolve_columns(q.columns.as_ref())?;
        let now = Timestamp::now(&*self.env);
        let since = now
            .checked_sub(Duration::from_secs(q.window_seconds))
            .unwrap_or(query::min_timestamp())
            .max(query::min_timestamp());
        let inner = self.inner.read();
        let mut rows: Vec<&Stored> = inner
            .rows
            .range((since, String::new())..)
            .map(|(_, s)| s)
            .filter(|s| eval(&filter, s))
            .filter(|s| match &q.after {
                None => true,
                Some(c) => (s.inserted_at, s.key.as_bytes()) > (c.inserted_at, c.key.as_bytes()),
            })
            .collect();
        rows.sort_by(|a, b| {
            (a.inserted_at, a.key.as_bytes()).cmp(&(b.inserted_at, b.key.as_bytes()))
        });
        let limit = usize::try_from(q.limit).unwrap_or(usize::MAX);
        let selected: Vec<&Stored> = if q.after.is_some() {
            rows.into_iter().take(limit).collect()
        } else {
            let skip = rows.len().saturating_sub(limit);
            rows.into_iter().skip(skip).collect()
        };
        let rows: Vec<StoredEvent> = selected.into_iter().map(|s| project(s, &cols)).collect();
        let cursor = rows
            .last()
            .map(StoredEvent::tail_cursor)
            .or_else(|| q.after.clone());
        Ok(TailPage { rows, cursor })
    }

    /// Every group of a checked roll-up query, unordered and uncut.
    fn rollup_groups(&self, rq: &RRollupQuery) -> Vec<RollupRow> {
        let spec = rq.spec;
        let inner = self.inner.read();
        let Some(table) = inner.rollups.get(&spec.rollup) else {
            return Vec::new();
        };
        let dim_index = |name: &str| spec.dims.iter().position(|d| d.name == name);
        let mut groups: BTreeMap<Vec<String>, Vec<Acc>> = BTreeMap::new();
        for ((bucket, dims), accs) in table {
            if *bucket < rq.lo || *bucket >= rq.hi {
                continue;
            }
            let pass = rq.filters.iter().all(|(d, values)| {
                dim_index(d.name)
                    .and_then(|i| dims.get(i))
                    .is_some_and(|v| {
                        values
                            .iter()
                            .any(|x| dim_cmp(d.ty, x, v) == Ordering::Equal)
                    })
            });
            if !pass {
                continue;
            }
            let key: Vec<String> = rq
                .group_by
                .iter()
                .filter_map(|d| dim_index(d.name).and_then(|i| dims.get(i)).cloned())
                .collect();
            let slot = groups
                .entry(key)
                .or_insert_with(|| spec.metrics.iter().map(|m| Acc::new(m.kind)).collect());
            for (a, b) in slot.iter_mut().zip(accs) {
                a.merge(b);
            }
        }
        groups
            .into_iter()
            .map(|(key, accs)| RollupRow {
                dims: rq.group_by.iter().map(|d| d.name).zip(key).collect(),
                metrics: spec
                    .metrics
                    .iter()
                    .map(|m| m.name)
                    .zip(accs.iter().map(Acc::value))
                    .collect(),
            })
            .collect()
    }

    fn rollup_sync(&self, q: &RollupQuery) -> StoreResult<Vec<RollupRow>> {
        let rq = validate_rollup(
            q,
            self.limits.max_result_rows,
            self.limits.max_list_values,
            self.limits.max_range_days,
        )?;
        let mut rows = self.rollup_groups(&rq);
        let group_types: Vec<DimType> = rq.group_by.iter().map(|d| d.ty).collect();
        rows.sort_by(|a, b| {
            let ma = a.metrics.get(rq.order_by).map(|m| m.1);
            let mb = b.metrics.get(rq.order_by).map(|m| m.1);
            let first = match (ma, mb) {
                (Some(x), Some(y)) => metric_cmp(&x, &y),
                _ => Ordering::Equal,
            };
            first.then_with(|| {
                for ((ty, (_, x)), (_, y)) in group_types.iter().zip(&a.dims).zip(&b.dims) {
                    let o = dim_cmp(*ty, x, y);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                Ordering::Equal
            })
        });
        rows.truncate(usize::try_from(rq.limit).unwrap_or(usize::MAX));
        Ok(rows)
    }
}

impl EventStore for MemoryEventStore {
    fn apply_retention<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            policy.validate().map_err(StoreError::invalid)?;
            *self.delete_rule.write() = false;
            *self.moves.write() = Some(policy.clone());
            Ok(())
        })
    }

    fn retention_drift<'a>(
        &'a self,
        policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async move {
            let mut rules = Vec::new();
            if *self.delete_rule.read() {
                rules.push("events: the store has a rule that deletes rows by itself".to_owned());
            }
            match &*self.moves.read() {
                Some(p) if p == policy => {}
                Some(_) => rules.push("events: the store holds other retention rules".to_owned()),
                None => rules.push("events: no retention rules were applied".to_owned()),
            }
            Ok(rules)
        })
    }

    fn remove_delete_rules<'a>(&'a self, _limit: Duration) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            *self.delete_rule.write() = false;
            Ok(())
        })
    }

    fn reference_mark<'a>(&'a self) -> BoxFuture<'a, StoreResult<RefMark>> {
        Box::pin(async move { Ok(RefMark(self.references.read().order)) })
    }

    fn set_references<'a>(
        &'a self,
        scope: &'a RefScope,
        references: &'a References,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            self.references
                .write()
                .sets
                .insert(scope.name(), references.clone());
            Ok(())
        })
    }

    fn open_references<'a>(&'a self, scope: &'a RefScope) -> BoxFuture<'a, StoreResult<RefSet>> {
        Box::pin(async move {
            let mut refs = self.references.write();
            refs.order = refs.order.saturating_add(1);
            let number = refs.order;
            refs.open
                .insert(number, (scope.name(), References::default(), 0));
            Ok(RefSet(number))
        })
    }

    fn append_references<'a>(
        &'a self,
        scope: &'a RefScope,
        set: RefSet,
        references: &'a References,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let mut refs = self.references.write();
            let open = refs
                .open
                .get_mut(&set.0)
                .filter(|(name, _, _)| *name == scope.name())
                .ok_or_else(|| StoreError::Unavailable(NOT_WHOLE.to_owned()))?;
            open.2 = open.2.saturating_add(references.len() as u64);
            open.1.extend(references.clone());
            Ok(())
        })
    }

    fn seal_references<'a>(
        &'a self,
        scope: &'a RefScope,
        set: RefSet,
        count: u64,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let mut refs = self.references.write();
            match refs.open.remove(&set.0) {
                Some((name, references, length)) if name == scope.name() && length == count => {
                    refs.open
                        .retain(|number, (other, _, _)| *number > set.0 || *other != name);
                    refs.sets.insert(name, references);
                    Ok(())
                }
                _ => Err(StoreError::Unavailable(NOT_WHOLE.to_owned())),
            }
        })
    }

    fn add_protected<'a>(&'a self, references: &'a References) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let mut refs = self.references.write();
            if refs.refusing {
                return Err(StoreError::Unavailable("the references are refused".into()));
            }
            refs.order = refs.order.saturating_add(1);
            let order = refs.order;
            refs.protected.push((order, references.clone()));
            Ok(())
        })
    }

    fn referenced<'a>(
        &'a self,
        scope: &'a RefScope,
        kind: RefKind,
        values: &'a [String],
    ) -> BoxFuture<'a, StoreResult<BTreeSet<String>>> {
        Box::pin(async move {
            let refs = self.references.read();
            let set = refs
                .sets
                .get(&scope.name())
                .ok_or_else(|| StoreError::Unavailable(NOT_WHOLE.to_owned()))?;
            let named = set.of(kind.name());
            Ok(values
                .iter()
                .filter(|v| named.is_some_and(|n| n.contains(v.as_str())))
                .cloned()
                .collect())
        })
    }

    fn referenced_page<'a>(
        &'a self,
        scope: &'a RefScope,
        kind: RefKind,
        after: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async move {
            let refs = self.references.read();
            let set = refs
                .sets
                .get(&scope.name())
                .ok_or_else(|| StoreError::Unavailable(NOT_WHOLE.to_owned()))?;
            Ok(set
                .of(kind.name())
                .into_iter()
                .flatten()
                .filter(|v| after.is_none_or(|a| v.as_str() > a))
                .take(limit)
                .cloned()
                .collect())
        })
    }

    fn drop_references<'a>(&'a self, scope: &'a RefScope) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let name = scope.name();
            let mut refs = self.references.write();
            refs.sets.remove(&name);
            refs.open.retain(|_, (other, _, _)| *other != name);
            Ok(())
        })
    }

    fn count_sparing<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            let held = self.hold_count.lock().take();
            if let Some((stopped, go)) = held {
                // A test that gave up lets the count go on.
                let _ = stopped.send(());
                let _ = go.await;
            }
            Ok(u64::try_from(self.due(req, spare)?.len()).unwrap_or(u64::MAX))
        })
    }

    fn days_sparing<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
        max: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<Timestamp>>> {
        Box::pin(async move {
            let days: BTreeSet<Timestamp> = self
                .due(req, spare)?
                .into_iter()
                .map(|(t, _)| day_of(t))
                .collect();
            Ok(days.into_iter().take(max).collect())
        })
    }

    fn start_delete<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
        day: Timestamp,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            {
                let mut sent = self.sent.lock();
                if sent.unanswered {
                    return Err(StoreError::Timeout("no answer to the delete".into()));
                }
                if sent.stalled {
                    sent.waiting.push((req.clone(), spare.clone(), day));
                    return Ok(());
                }
            }
            self.delete_day(req, spare, day).map(drop)
        })
    }

    fn delete_sparing<'a>(
        &'a self,
        req: &'a DeleteRequest,
        spare: &'a Spare,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            // It waits, so what stays unfinished is answered as a delete that was stopped.
            if self.sent.lock().stalled {
                return Err(StoreError::Unavailable(
                    "the delete was stopped before it finished".into(),
                ));
            }
            let doomed = self.due(req, spare)?;
            let mut inner = self.inner.write();
            for k in &doomed {
                inner.rows.remove(k);
            }
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }

    fn sessions_matching<'a>(
        &'a self,
        range: &'a TimeRange,
        filter: &'a Filter,
        max: usize,
    ) -> BoxFuture<'a, StoreResult<(Vec<String>, bool)>> {
        Box::pin(async move {
            range.validate(u32::MAX / 86_400)?;
            let filter = query::validate_filter(filter, &self.limits)?;
            let mut sessions: BTreeSet<String> = self
                .inner
                .read()
                .rows
                .range(span(range))
                .filter(|(_, s)| eval(&filter, s))
                .filter_map(|(_, s)| match s.row.get("rshoney_session_id") {
                    Some(FlatValue::String(v)) => Some(v.clone()),
                    _ => None,
                })
                .collect();
            let more = sessions.len() > max;
            while sessions.len() > max {
                sessions.pop_last();
            }
            Ok((sessions.into_iter().collect(), more))
        })
    }

    fn delete_refusal<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<String>>> {
        Box::pin(async move {
            // Once deletes are no longer held, only refused ones are left.
            let sent = self.sent.lock();
            Ok((!sent.stalled && !sent.waiting.is_empty()).then(|| NOT_WHOLE.to_owned()))
        })
    }

    fn pending_deletes<'a>(&'a self) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(
            async move { Ok(u64::try_from(self.sent.lock().waiting.len()).unwrap_or(u64::MAX)) },
        )
    }

    fn delete_preconditions<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            match self.unfit.lock().clone() {
                Some(why) => Err(StoreError::Unavailable(why)),
                None => Ok(()),
            }
        })
    }

    fn cancel_deletes<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            self.sent.lock().waiting.clear();
            Ok(())
        })
    }

    fn insert<'a>(&'a self, batch: &'a EventBatch) -> BoxFuture<'a, StoreResult<InsertReport>> {
        Box::pin(async move {
            let inserted_at = Timestamp::now(&*self.env);
            let mut inner = self.inner.write();
            let rows = u64::try_from(batch.len()).unwrap_or(u64::MAX);
            if batch.is_empty() || inner.token_set.contains(batch.token()) {
                return Ok(InsertReport { rows });
            }
            let new_keys = batch
                .rows()
                .iter()
                .filter(|r| !inner.rows.contains_key(&(r.timestamp, r.key.clone())))
                .count();
            if inner.rows.len().saturating_add(new_keys) > self.max_rows {
                return Err(StoreError::LimitExceeded {
                    what: "memory store rows",
                    limit: u64::try_from(self.max_rows).unwrap_or(u64::MAX),
                });
            }
            for r in batch.rows() {
                Self::accumulate(&mut inner, &r.row, r.timestamp);
                inner.rows.insert(
                    (r.timestamp, r.key.clone()),
                    Stored {
                        key: r.key.clone(),
                        timestamp: r.timestamp,
                        inserted_at,
                        row: with_derived(&r.row, &r.derived),
                        text: r.text.clone(),
                    },
                );
            }
            inner.tokens.push_back(batch.token().to_owned());
            inner.token_set.insert(batch.token().to_owned());
            while inner.tokens.len() > TOKEN_WINDOW {
                if let Some(old) = inner.tokens.pop_front() {
                    inner.token_set.remove(&old);
                }
            }
            Ok(InsertReport { rows })
        })
    }

    fn search<'a>(&'a self, q: &'a SearchQuery) -> BoxFuture<'a, StoreResult<SearchPage>> {
        Box::pin(async move { self.search_sync(q) })
    }

    fn aggregate<'a>(
        &'a self,
        q: &'a AggregateQuery,
    ) -> BoxFuture<'a, StoreResult<AggregateResult>> {
        Box::pin(async move { self.aggregate_sync(q) })
    }

    fn export<'a>(&'a self, q: &'a ExportQuery) -> BoxFuture<'a, StoreResult<EventStream<'a>>> {
        Box::pin(async move {
            q.range.validate(self.limits.max_range_days)?;
            let filter = query::validate_filter(&q.filter, &self.limits)?;
            let cols = query::resolve_columns(q.columns.as_ref())?;
            let inner = self.inner.read();
            let iter = inner
                .rows
                .range(span(&q.range))
                .map(|(_, s)| s)
                .filter(|s| eval(&filter, s));
            let max = usize::try_from(self.limits.max_export_rows).unwrap_or(usize::MAX);
            let mut rows: Vec<StoreResult<StoredEvent>> = match q.order {
                Order::OldestFirst => iter
                    .take(max.saturating_add(1))
                    .map(|s| Ok(project(s, &cols)))
                    .collect(),
                Order::NewestFirst => iter
                    .rev()
                    .take(max.saturating_add(1))
                    .map(|s| Ok(project(s, &cols)))
                    .collect(),
            };
            if rows.len() > max {
                rows.truncate(max);
                rows.push(Err(StoreError::LimitExceeded {
                    what: "export rows",
                    limit: self.limits.max_export_rows,
                }));
            }
            let stream: EventStream<'a> = Box::pin(futures::stream::iter(rows));
            Ok(stream)
        })
    }

    fn tail<'a>(&'a self, q: &'a TailQuery) -> BoxFuture<'a, StoreResult<TailPage>> {
        Box::pin(async move { self.tail_sync(q) })
    }

    fn rollup<'a>(&'a self, q: &'a RollupQuery) -> BoxFuture<'a, StoreResult<Vec<RollupRow>>> {
        Box::pin(async move { self.rollup_sync(q) })
    }

    fn session_list<'a>(
        &'a self,
        q: &'a SessionListQuery,
    ) -> BoxFuture<'a, StoreResult<SessionPage>> {
        Box::pin(async move {
            let q = q.validate(&self.limits)?;
            let sessions = self
                .rollup_groups(&q.rollup)
                .iter()
                .filter_map(SessionSummary::from_row)
                .collect();
            Ok(q.page_of(sessions))
        })
    }

    fn delete<'a>(&'a self, req: &'a DeleteRequest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            req.range.validate(u32::MAX / 86_400)?;
            let filter = query::validate_filter(&req.filter, &self.limits)?;
            let mut inner = self.inner.write();
            let doomed: Vec<(Timestamp, String)> = inner
                .rows
                .range(span(&req.range))
                .filter(|(_, s)| eval(&filter, s))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &doomed {
                inner.rows.remove(k);
            }
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }

    fn count_matching<'a>(&'a self, req: &'a DeleteRequest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move {
            req.range.validate(u32::MAX / 86_400)?;
            let filter = query::validate_filter(&req.filter, &self.limits)?;
            let n = self
                .inner
                .read()
                .rows
                .range(span(&req.range))
                .filter(|(_, s)| eval(&filter, s))
                .count();
            Ok(u64::try_from(n).unwrap_or(u64::MAX))
        })
    }

    fn rebuild_rollups<'a>(&'a self, range: &'a TimeRange) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            require_whole_days(range)?;
            let lo = range.from.unix_seconds();
            let hi = range.to.unix_seconds();
            let mut inner = self.inner.write();
            for r in Rollup::ALL {
                if let Some(t) = inner.rollups.get_mut(&r) {
                    t.retain(|(b, _), _| *b < lo || *b >= hi);
                }
            }
            let rows: Vec<(FlatRow, Timestamp)> = inner
                .rows
                .range(span(range))
                .map(|(_, s)| (s.row.clone(), s.timestamp))
                .collect();
            for (row, ts) in rows {
                Self::accumulate(&mut inner, &row, ts);
            }
            Ok(())
        })
    }

    fn delete_rollup_rows<'a>(
        &'a self,
        rollup: Rollup,
        before: Option<Timestamp>,
        filter: Option<&'a DimFilter>,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let spec = rollup.spec();
            let dim = match filter {
                Some(f) => {
                    let i = spec
                        .dims
                        .iter()
                        .position(|d| d.name == f.dim)
                        .ok_or_else(|| StoreError::invalid("unknown rollup dimension"))?;
                    let ty = spec.dims.get(i).map_or(DimType::Text, |d| d.ty);
                    Some((i, ty, f.values.clone()))
                }
                None => None,
            };
            let cut = before.map(|t| spec.bucket.floor(t));
            let mut inner = self.inner.write();
            if let Some(t) = inner.rollups.get_mut(&rollup) {
                t.retain(|(bucket, dims), _| {
                    let old = cut.is_none_or(|c| *bucket < c);
                    let hit = dim.as_ref().is_none_or(|(i, ty, values)| {
                        dims.get(*i).is_some_and(|v| {
                            values.iter().any(|x| dim_cmp(*ty, x, v) == Ordering::Equal)
                        })
                    });
                    !(old && hit)
                });
            }
            Ok(())
        })
    }

    fn delete_rollup_network<'a>(
        &'a self,
        rollup: Rollup,
        dim: &'a str,
        network: ipnet::IpNet,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let spec = rollup.spec();
            let i = spec
                .dims
                .iter()
                .position(|d| d.name == dim && d.ty == DimType::Ip)
                .ok_or_else(|| StoreError::invalid("unknown rollup address dimension"))?;
            let lo = crate::events::columns::ip_to_v6(network.trunc().network()).octets();
            let hi = crate::events::columns::ip_to_v6(network.trunc().broadcast()).octets();
            let mut inner = self.inner.write();
            if let Some(t) = inner.rollups.get_mut(&rollup) {
                t.retain(|(_, dims), _| {
                    let inside = dims
                        .get(i)
                        .and_then(|v| v.parse::<std::net::IpAddr>().ok())
                        .map(|a| crate::events::columns::ip_to_v6(a).octets())
                        .is_some_and(|o| o >= lo && o <= hi);
                    !inside
                });
            }
            Ok(())
        })
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        Box::pin(async move {
            let mut r = HealthReport::new(Backend::Memory, Duration::ZERO);
            r.reachable = true;
            r.schema = Some(SchemaVersion {
                component: "events".into(),
                version: i64::from(crate::events::schema::EVENTS_SCHEMA_VERSION),
                checksum: "memory".into(),
            });
            r.schema_current = true;
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_null_last_and_ip_bytes() {
        let a = FlatValue::String("10.0.0.2".into());
        let b = FlatValue::String("2001:db8::1".into());
        // IPv4 maps into ::ffff:0:0/96, below 2001:db8::/32.
        assert_eq!(flat_cmp(ColumnType::Ip, &a, &b), Ordering::Less);
        assert_eq!(
            flat_cmp(ColumnType::String, &FlatValue::Null, &a),
            Ordering::Greater
        );
    }
}
