//! The typed query model of the events store.
//!
//! Queries are plain data (serde), so a console URL, a saved search or an API request can carry
//! them. Column names are strings in the serialised form; [`validate_filter`] resolves them
//! through the [`ColumnRef`] registry and coerces every value to its column's type, so the SQL
//! compiler and the in-memory evaluator only ever see resolved, typed trees.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsh_core::Timestamp;
use rsh_core::event::{ColumnType, FlatRow, FlatValue};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::QueryLimits;
use crate::error::{StoreError, StoreResult};
use crate::events::columns::{ColumnRef, TEXT_COLUMN, ip_to_v6};

/// Earliest timestamp the events table holds (the TTL arithmetic uses `DateTime`, which starts
/// at the Unix epoch).
pub fn min_timestamp() -> Timestamp {
    Timestamp::UNIX_EPOCH
}

/// Latest timestamp `DateTime64(9)` can hold (2262-04-11T23:47:16Z).
pub fn max_timestamp() -> Timestamp {
    Timestamp::from_unix_seconds(9_223_372_036).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// A half-open time range `[from, to)` on `timestamp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeRange {
    /// Inclusive start.
    pub from: Timestamp,
    /// Exclusive end.
    pub to: Timestamp,
}

impl TimeRange {
    /// `[from, to)`.
    pub fn new(from: Timestamp, to: Timestamp) -> Self {
        Self { from, to }
    }

    /// The `duration` before `end`.
    pub fn last(end: Timestamp, duration: Duration) -> Self {
        Self {
            from: end.checked_sub(duration).unwrap_or(min_timestamp()),
            to: end,
        }
    }

    /// A range around an identifier's creation time: sessions and transactions carry their
    /// creation time (UUIDv7), so their events lie in a bounded window. This turns a lookup by
    /// session into a partition-pruned range scan.
    pub fn around(created: Timestamp, before: Duration, after: Duration) -> Self {
        Self {
            from: created.checked_sub(before).unwrap_or(min_timestamp()),
            to: created.checked_add(after).unwrap_or(max_timestamp()),
        }
    }

    /// Whether `t` is in the range.
    pub fn contains(&self, t: Timestamp) -> bool {
        self.from <= t && t < self.to
    }

    /// Checks order, bounds and span.
    pub fn validate(&self, max_days: u32) -> StoreResult<()> {
        if self.from >= self.to {
            return Err(StoreError::invalid("time range: from must be before to"));
        }
        if self.from < min_timestamp() || self.to > max_timestamp() {
            return Err(StoreError::invalid(
                "time range: outside 1970-01-01 .. 2262-04-11",
            ));
        }
        let span = self.to.duration_since(self.from).unwrap_or(Duration::MAX);
        if span > Duration::from_secs(u64::from(max_days) * 86_400) {
            return Err(StoreError::LimitExceeded {
                what: "time range days",
                limit: u64::from(max_days),
            });
        }
        Ok(())
    }
}

/// A scalar in a filter, coerced to the column's type at validation. In JSON: a string, a
/// number or a boolean. Timestamps are RFC 3339 strings, addresses are strings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    /// `true` / `false`.
    Bool(bool),
    /// A JSON number.
    Number(serde_json::Number),
    /// Text.
    String(String),
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.to_owned())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v)
    }
}
impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Value::Number(v.into())
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Number(v.into())
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        serde_json::Number::from_f64(v).map_or(Value::String(v.to_string()), Value::Number)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}
impl From<Timestamp> for Value {
    fn from(v: Timestamp) -> Self {
        Value::String(v.to_string())
    }
}
impl From<IpAddr> for Value {
    fn from(v: IpAddr) -> Self {
        Value::String(v.to_string())
    }
}

/// A filter over event rows. Every predicate is two-valued: a null column value never
/// satisfies `eq`, `ne`, a comparison, `in`, `contains` or `prefix`, and `not` turns that
/// into a match (so `not eq` matches rows where the column is null).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Filter {
    /// Every row.
    #[default]
    All,
    /// Every sub-filter matches (an empty list matches every row).
    And {
        /// Sub-filters.
        filters: Vec<Filter>,
    },
    /// At least one sub-filter matches (an empty list matches nothing).
    Or {
        /// Sub-filters.
        filters: Vec<Filter>,
    },
    /// The sub-filter does not match.
    Not {
        /// Sub-filter.
        filter: Box<Filter>,
    },
    /// Column equals value.
    Eq {
        /// Column name.
        column: String,
        /// Value.
        value: Value,
    },
    /// Column is not null and differs from value.
    Ne {
        /// Column name.
        column: String,
        /// Value.
        value: Value,
    },
    /// Column is less than value.
    Lt {
        /// Column name.
        column: String,
        /// Value.
        value: Value,
    },
    /// Column is at most value.
    Le {
        /// Column name.
        column: String,
        /// Value.
        value: Value,
    },
    /// Column is greater than value.
    Gt {
        /// Column name.
        column: String,
        /// Value.
        value: Value,
    },
    /// Column is at least value.
    Ge {
        /// Column name.
        column: String,
        /// Value.
        value: Value,
    },
    /// Column equals one of the values.
    In {
        /// Column name.
        column: String,
        /// Values (at least one).
        values: Vec<Value>,
    },
    /// Column is null (nullable columns only).
    IsNull {
        /// Column name.
        column: String,
    },
    /// Column is not null (nullable columns only).
    NotNull {
        /// Column name.
        column: String,
    },
    /// Text column contains a substring.
    Contains {
        /// Column name.
        column: String,
        /// Substring.
        value: String,
        /// Compare without case: Unicode full lower-casing of both sides (Rust's
        /// `str::to_lowercase`; ClickHouse's `lowerUTF8`, final sigma included).
        #[serde(default)]
        case_insensitive: bool,
    },
    /// Text column starts with a prefix.
    Prefix {
        /// Column name.
        column: String,
        /// Prefix.
        value: String,
    },
    /// Array column contains an element.
    Has {
        /// Column name.
        column: String,
        /// Element.
        value: String,
    },
    /// Array column contains at least one of the elements.
    HasAny {
        /// Column name.
        column: String,
        /// Elements (at least one).
        values: Vec<String>,
    },
    /// Address column is inside a CIDR block (`203.0.113.0/24`, `2001:db8::/32`).
    Cidr {
        /// Column name.
        column: String,
        /// Block.
        value: String,
    },
    /// Case-insensitive (ASCII) substring search over the free-text columns
    /// ([`crate::events::columns::TEXT_SOURCES`]).
    Text {
        /// Substring.
        value: String,
    },
}

impl Filter {
    /// `column = value`.
    pub fn eq(column: &str, value: impl Into<Value>) -> Self {
        Filter::Eq {
            column: column.into(),
            value: value.into(),
        }
    }

    /// `column IN values`.
    pub fn is_in<V: Into<Value>>(column: &str, values: impl IntoIterator<Item = V>) -> Self {
        Filter::In {
            column: column.into(),
            values: values.into_iter().map(Into::into).collect(),
        }
    }

    /// Conjunction.
    pub fn and(filters: impl IntoIterator<Item = Filter>) -> Self {
        Filter::And {
            filters: filters.into_iter().collect(),
        }
    }

    /// Disjunction.
    pub fn or(filters: impl IntoIterator<Item = Filter>) -> Self {
        Filter::Or {
            filters: filters.into_iter().collect(),
        }
    }

    /// Negation.
    pub fn negate(filter: Filter) -> Self {
        Filter::Not {
            filter: Box::new(filter),
        }
    }

    /// Free-text search.
    pub fn text(value: impl Into<String>) -> Self {
        Filter::Text {
            value: value.into(),
        }
    }
}

/// Sort order of search results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    /// Newest first (the default).
    #[default]
    NewestFirst,
    /// Oldest first.
    OldestFirst,
}

/// Position in a result set: the sort key of the last row returned. Serialises as an opaque
/// URL-safe token.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cursor {
    /// Timestamp of the last row.
    pub timestamp: Timestamp,
    /// Key of the last row.
    pub key: String,
}

/// Longest cursor token accepted.
pub const MAX_CURSOR_BYTES: usize = 2048;

impl Cursor {
    /// The opaque token.
    pub fn to_token(&self) -> String {
        URL_SAFE_NO_PAD.encode(format!("{}\n{}", self.timestamp.unix_nanos(), self.key))
    }

    /// Parses a token produced by [`Cursor::to_token`].
    pub fn from_token(token: &str) -> StoreResult<Self> {
        let (nanos, key) = decode_token(token)?;
        let timestamp = Timestamp::from_unix_nanos(nanos)
            .ok_or_else(|| StoreError::invalid("cursor: timestamp out of range"))?;
        Ok(Self { timestamp, key })
    }
}

fn decode_token(token: &str) -> StoreResult<(i128, String)> {
    let bad = || StoreError::invalid("malformed cursor");
    if token.len() > MAX_CURSOR_BYTES {
        return Err(bad());
    }
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| bad())?;
    let text = String::from_utf8(bytes).map_err(|_| bad())?;
    let (nanos, key) = text.split_once('\n').ok_or_else(bad)?;
    let nanos: i128 = nanos.parse().map_err(|_| bad())?;
    if key.is_empty() || key.len() > 1024 {
        return Err(bad());
    }
    Ok((nanos, key.to_owned()))
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_token())
    }
}

impl FromStr for Cursor {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Cursor::from_token(s)
    }
}

impl Serialize for Cursor {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_token())
    }
}

impl<'de> Deserialize<'de> for Cursor {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Cursor::from_token(&s).map_err(serde::de::Error::custom)
    }
}

/// Position in the live feed: insertion time and key of the last row seen.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TailCursor {
    /// `store_inserted_at` of the last row.
    pub inserted_at: Timestamp,
    /// Its key.
    pub key: String,
}

impl Serialize for TailCursor {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Cursor {
            timestamp: self.inserted_at,
            key: self.key.clone(),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for TailCursor {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let c = Cursor::deserialize(d)?;
        Ok(TailCursor {
            inserted_at: c.timestamp,
            key: c.key,
        })
    }
}

/// A page of search results.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    /// Time range on `timestamp` (required: it selects partitions).
    pub range: TimeRange,
    /// Filter.
    #[serde(default)]
    pub filter: Filter,
    /// Columns to return; `None` returns every event column.
    #[serde(default)]
    pub columns: Option<Vec<String>>,
    /// Sort order.
    #[serde(default)]
    pub order: Order,
    /// Rows per page.
    pub limit: u32,
    /// Continue after this row.
    #[serde(default)]
    pub after: Option<Cursor>,
}

impl SearchQuery {
    /// Newest-first page of every column.
    pub fn new(range: TimeRange, filter: Filter, limit: u32) -> Self {
        Self {
            range,
            filter,
            columns: None,
            order: Order::NewestFirst,
            limit,
            after: None,
        }
    }
}

/// A stored row: its key, when it was written and the requested columns.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredEvent {
    /// Deduplication key.
    pub key: String,
    /// When the store wrote it.
    pub inserted_at: Timestamp,
    /// Activity timestamp.
    pub timestamp: Timestamp,
    /// Requested columns, in table order.
    pub row: FlatRow,
}

impl StoredEvent {
    /// The full event, parsed from `event_json` (when that column was requested).
    pub fn event(&self) -> StoreResult<rsh_core::Event> {
        match self.row.get("event_json") {
            Some(FlatValue::String(json)) => rsh_core::Event::from_json_slice(
                json.as_bytes(),
                &rsh_core::event::EventLimits::default(),
            )
            .map_err(|e| StoreError::Integrity(format!("stored event_json: {e}"))),
            _ => Err(StoreError::invalid("event_json was not selected")),
        }
    }

    /// The cursor positioned on this row.
    pub fn cursor(&self) -> Cursor {
        Cursor {
            timestamp: self.timestamp,
            key: self.key.clone(),
        }
    }

    /// The live-feed cursor positioned on this row.
    pub fn tail_cursor(&self) -> TailCursor {
        TailCursor {
            inserted_at: self.inserted_at,
            key: self.key.clone(),
        }
    }
}

/// One page.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchPage {
    /// Rows, in the requested order.
    pub rows: Vec<StoredEvent>,
    /// Cursor for the next page, when there is one.
    pub next: Option<Cursor>,
}

/// Every matching row, streamed (for exports).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportQuery {
    /// Time range.
    pub range: TimeRange,
    /// Filter.
    #[serde(default)]
    pub filter: Filter,
    /// Columns; `None` for every event column.
    #[serde(default)]
    pub columns: Option<Vec<String>>,
    /// Order.
    #[serde(default)]
    pub order: Order,
}

/// The live feed: rows written after a cursor, oldest first.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailQuery {
    /// Filter.
    #[serde(default)]
    pub filter: Filter,
    /// Rows written strictly after this position; `None` for the latest `limit` rows.
    #[serde(default)]
    pub after: Option<TailCursor>,
    /// Most rows.
    pub limit: u32,
    /// Only events whose activity timestamp is within this many seconds of now (bounds the
    /// scan; late events older than that appear in search, not in the feed).
    #[serde(default = "default_tail_window")]
    pub window_seconds: u64,
    /// Columns; `None` for every event column.
    #[serde(default)]
    pub columns: Option<Vec<String>>,
}

fn default_tail_window() -> u64 {
    3_600
}

/// A page of the live feed.
#[derive(Clone, Debug, PartialEq)]
pub struct TailPage {
    /// Rows in insertion order.
    pub rows: Vec<StoredEvent>,
    /// Pass back to get the following rows (the input cursor when nothing is new).
    pub cursor: Option<TailCursor>,
}

/// An aggregation over the rows that match a filter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Aggregation {
    /// Number of rows.
    Count,
    /// Number of distinct non-null values (array columns: distinct elements). Exact.
    CountDistinct {
        /// Column.
        column: String,
    },
    /// The most frequent values with their counts (array columns: elements), ties broken by
    /// value ascending, null last.
    TopN {
        /// Column.
        column: String,
        /// Most buckets.
        limit: u32,
    },
    /// Counts per time bucket (`interval_seconds` wide, aligned on the Unix epoch), optionally
    /// split by a column.
    Histogram {
        /// Bucket width.
        interval_seconds: u64,
        /// Split each bucket by this column.
        #[serde(default)]
        split_by: Option<String>,
    },
}

/// An aggregation request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateQuery {
    /// Time range.
    pub range: TimeRange,
    /// Filter.
    #[serde(default)]
    pub filter: Filter,
    /// What to compute.
    pub aggregation: Aggregation,
}

/// One value and its count.
#[derive(Clone, Debug, PartialEq)]
pub struct TermBucket {
    /// Value (`Null` for rows where the column is null).
    pub key: FlatValue,
    /// Rows (or array elements).
    pub count: u64,
}

/// One histogram bucket.
#[derive(Clone, Debug, PartialEq)]
pub struct HistogramBucket {
    /// Bucket start.
    pub start: Timestamp,
    /// Split value, when split.
    pub key: Option<FlatValue>,
    /// Rows.
    pub count: u64,
}

/// Result of an aggregation.
#[derive(Clone, Debug, PartialEq)]
pub enum AggregateResult {
    /// Row count.
    Count(u64),
    /// Distinct values.
    Distinct(u64),
    /// Top values, most frequent first.
    Terms(Vec<TermBucket>),
    /// Non-empty buckets in time order (then by split value); `truncated` when the bucket
    /// limit cut the list.
    Histogram {
        /// Buckets.
        buckets: Vec<HistogramBucket>,
        /// Whether rows were cut.
        truncated: bool,
    },
}

/// Deletes the rows that match (privacy erasure, retention).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRequest {
    /// Time range.
    pub range: TimeRange,
    /// Filter.
    pub filter: Filter,
}

// ---------------------------------------------------------------------------------------------
// Resolved forms
// ---------------------------------------------------------------------------------------------

/// A value coerced to a column type.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TypedValue {
    Str(String),
    UInt(u64),
    Int(i64),
    Float(f64),
    Bool(bool),
    Ts(Timestamp),
    Ip(Ipv6Addr),
}

/// Comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub(crate) fn sql(self) -> &'static str {
        match self {
            CmpOp::Eq => "=",
            CmpOp::Ne => "!=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
        }
    }

    pub(crate) fn holds(self, o: std::cmp::Ordering) -> bool {
        use std::cmp::Ordering::*;
        match self {
            CmpOp::Eq => o == Equal,
            CmpOp::Ne => o != Equal,
            CmpOp::Lt => o == Less,
            CmpOp::Le => o != Greater,
            CmpOp::Gt => o == Greater,
            CmpOp::Ge => o != Less,
        }
    }
}

/// A validated filter.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum RFilter {
    True,
    And(Vec<RFilter>),
    Or(Vec<RFilter>),
    Not(Box<RFilter>),
    Cmp(ColumnRef, CmpOp, TypedValue),
    In(ColumnRef, Vec<TypedValue>),
    IsNull(ColumnRef),
    NotNull(ColumnRef),
    Contains {
        col: ColumnRef,
        needle: String,
        ci: bool,
    },
    Prefix(ColumnRef, String),
    Has(ColumnRef, String),
    HasAny(ColumnRef, Vec<String>),
    IpRange(ColumnRef, Ipv6Addr, Ipv6Addr),
    /// Lower-cased needle searched in `store_text`.
    Text(String),
}

struct Budget<'a> {
    limits: &'a QueryLimits,
    nodes: usize,
}

/// Resolves column names, coerces values and enforces the size limits.
pub(crate) fn validate_filter(f: &Filter, limits: &QueryLimits) -> StoreResult<RFilter> {
    let mut budget = Budget { limits, nodes: 0 };
    resolve(f, 0, &mut budget)
}

fn column(name: &str) -> StoreResult<ColumnRef> {
    let col = ColumnRef::by_name(name)
        .ok_or_else(|| StoreError::invalid(format!("unknown column {:?}", truncate(name))))?;
    if col.name() == TEXT_COLUMN {
        return Err(StoreError::invalid(
            "store_text is only searchable through the text filter",
        ));
    }
    Ok(col)
}

fn truncate(s: &str) -> String {
    s.chars().take(64).collect()
}

fn check_len(s: &str, b: &Budget<'_>) -> StoreResult<()> {
    if s.len() > b.limits.max_value_bytes {
        return Err(StoreError::LimitExceeded {
            what: "filter value bytes",
            limit: u64::try_from(b.limits.max_value_bytes).unwrap_or(u64::MAX),
        });
    }
    Ok(())
}

fn check_list(n: usize, b: &Budget<'_>) -> StoreResult<()> {
    if n == 0 {
        return Err(StoreError::invalid("value list must not be empty"));
    }
    if n > b.limits.max_list_values {
        return Err(StoreError::LimitExceeded {
            what: "filter list values",
            limit: u64::try_from(b.limits.max_list_values).unwrap_or(u64::MAX),
        });
    }
    Ok(())
}

fn require_text(col: ColumnRef) -> StoreResult<()> {
    match col.ty() {
        ColumnType::String | ColumnType::Json => Ok(()),
        _ => Err(StoreError::invalid(format!(
            "{} is not a text column",
            col.name()
        ))),
    }
}

fn require_array(col: ColumnRef) -> StoreResult<()> {
    if col.ty() == ColumnType::StringArray {
        Ok(())
    } else {
        Err(StoreError::invalid(format!(
            "{} is not an array column",
            col.name()
        )))
    }
}

fn require_scalar(col: ColumnRef) -> StoreResult<()> {
    match col.ty() {
        ColumnType::StringArray | ColumnType::Json => Err(StoreError::invalid(format!(
            "{} cannot be compared as a scalar",
            col.name()
        ))),
        _ => Ok(()),
    }
}

/// Coerces a filter value to the column's type.
pub(crate) fn coerce(col: ColumnRef, v: &Value) -> StoreResult<TypedValue> {
    let mismatch = || {
        StoreError::invalid(format!(
            "value {v:?} does not fit column {} ({:?})",
            col.name(),
            col.ty()
        ))
    };
    let as_u64 = |v: &Value| -> Option<u64> {
        match v {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.parse().ok(),
            Value::Bool(_) => None,
        }
    };
    Ok(match col.ty() {
        ColumnType::String | ColumnType::Json => match v {
            Value::String(s) => TypedValue::Str(s.clone()),
            _ => return Err(mismatch()),
        },
        ColumnType::UInt16 => TypedValue::UInt(
            as_u64(v)
                .filter(|x| *x <= u64::from(u16::MAX))
                .ok_or_else(mismatch)?,
        ),
        ColumnType::UInt32 => TypedValue::UInt(
            as_u64(v)
                .filter(|x| *x <= u64::from(u32::MAX))
                .ok_or_else(mismatch)?,
        ),
        ColumnType::UInt64 => TypedValue::UInt(as_u64(v).ok_or_else(mismatch)?),
        ColumnType::Int64 => TypedValue::Int(match v {
            Value::Number(n) => n.as_i64().ok_or_else(mismatch)?,
            Value::String(s) => s.parse().map_err(|_| mismatch())?,
            Value::Bool(_) => return Err(mismatch()),
        }),
        ColumnType::Float64 => {
            let f = match v {
                Value::Number(n) => n.as_f64().ok_or_else(mismatch)?,
                Value::String(s) => s.parse::<f64>().map_err(|_| mismatch())?,
                Value::Bool(_) => return Err(mismatch()),
            };
            if !f.is_finite() {
                return Err(mismatch());
            }
            TypedValue::Float(f)
        }
        ColumnType::Bool => TypedValue::Bool(match v {
            Value::Bool(b) => *b,
            Value::String(s) if s == "true" => true,
            Value::String(s) if s == "false" => false,
            _ => return Err(mismatch()),
        }),
        ColumnType::Timestamp => match v {
            Value::String(s) => {
                let t = Timestamp::parse(s).map_err(|_| mismatch())?;
                if t < min_timestamp() || t > max_timestamp() {
                    return Err(mismatch());
                }
                TypedValue::Ts(t)
            }
            _ => return Err(mismatch()),
        },
        ColumnType::Ip => match v {
            Value::String(s) => TypedValue::Ip(ip_to_v6(
                s.trim().parse::<IpAddr>().map_err(|_| mismatch())?,
            )),
            _ => return Err(mismatch()),
        },
        ColumnType::StringArray => return Err(mismatch()),
    })
}

fn resolve(f: &Filter, depth: usize, b: &mut Budget<'_>) -> StoreResult<RFilter> {
    b.nodes = b.nodes.saturating_add(1);
    if b.nodes > b.limits.max_filter_nodes {
        return Err(StoreError::LimitExceeded {
            what: "filter nodes",
            limit: u64::try_from(b.limits.max_filter_nodes).unwrap_or(u64::MAX),
        });
    }
    if depth > b.limits.max_filter_depth {
        return Err(StoreError::LimitExceeded {
            what: "filter depth",
            limit: u64::try_from(b.limits.max_filter_depth).unwrap_or(u64::MAX),
        });
    }
    let cmp = |column: &str, op: CmpOp, value: &Value, b: &Budget<'_>| -> StoreResult<RFilter> {
        let col = column_checked(column, b)?;
        require_scalar(col)?;
        if let Value::String(s) = value {
            check_len(s, b)?;
        }
        Ok(RFilter::Cmp(col, op, coerce(col, value)?))
    };
    Ok(match f {
        Filter::All => RFilter::True,
        Filter::And { filters } => RFilter::And(
            filters
                .iter()
                .map(|x| resolve(x, depth + 1, b))
                .collect::<StoreResult<_>>()?,
        ),
        Filter::Or { filters } => RFilter::Or(
            filters
                .iter()
                .map(|x| resolve(x, depth + 1, b))
                .collect::<StoreResult<_>>()?,
        ),
        Filter::Not { filter } => RFilter::Not(Box::new(resolve(filter, depth + 1, b)?)),
        Filter::Eq { column, value } => cmp(column, CmpOp::Eq, value, b)?,
        Filter::Ne { column, value } => cmp(column, CmpOp::Ne, value, b)?,
        Filter::Lt { column, value } => cmp(column, CmpOp::Lt, value, b)?,
        Filter::Le { column, value } => cmp(column, CmpOp::Le, value, b)?,
        Filter::Gt { column, value } => cmp(column, CmpOp::Gt, value, b)?,
        Filter::Ge { column, value } => cmp(column, CmpOp::Ge, value, b)?,
        Filter::In { column, values } => {
            let col = column_checked(column, b)?;
            require_scalar(col)?;
            check_list(values.len(), b)?;
            let mut out = Vec::with_capacity(values.len());
            for v in values {
                if let Value::String(s) = v {
                    check_len(s, b)?;
                }
                out.push(coerce(col, v)?);
            }
            RFilter::In(col, out)
        }
        Filter::IsNull { column } | Filter::NotNull { column } => {
            let col = column_checked(column, b)?;
            if !col.info().nullable {
                return Err(StoreError::invalid(format!("{} is never null", col.name())));
            }
            if matches!(f, Filter::IsNull { .. }) {
                RFilter::IsNull(col)
            } else {
                RFilter::NotNull(col)
            }
        }
        Filter::Contains {
            column,
            value,
            case_insensitive,
        } => {
            let col = column_checked(column, b)?;
            require_text(col)?;
            check_len(value, b)?;
            RFilter::Contains {
                col,
                needle: value.clone(),
                ci: *case_insensitive,
            }
        }
        Filter::Prefix { column, value } => {
            let col = column_checked(column, b)?;
            require_text(col)?;
            check_len(value, b)?;
            RFilter::Prefix(col, value.clone())
        }
        Filter::Has { column, value } => {
            let col = column_checked(column, b)?;
            require_array(col)?;
            check_len(value, b)?;
            RFilter::Has(col, value.clone())
        }
        Filter::HasAny { column, values } => {
            let col = column_checked(column, b)?;
            require_array(col)?;
            check_list(values.len(), b)?;
            for v in values {
                check_len(v, b)?;
            }
            RFilter::HasAny(col, values.clone())
        }
        Filter::Cidr { column, value } => {
            let col = column_checked(column, b)?;
            if col.ty() != ColumnType::Ip {
                return Err(StoreError::invalid(format!(
                    "{} is not an address column",
                    col.name()
                )));
            }
            check_len(value, b)?;
            let (lo, hi) = cidr_bounds(value)?;
            RFilter::IpRange(col, lo, hi)
        }
        Filter::Text { value } => {
            check_len(value, b)?;
            RFilter::Text(value.to_ascii_lowercase())
        }
    })
}

fn column_checked(name: &str, b: &Budget<'_>) -> StoreResult<ColumnRef> {
    check_len(name, b)?;
    column(name)
}

/// Lowest and highest address of a CIDR block, as IPv6 (IPv4 blocks map into `::ffff:0:0/96`).
pub(crate) fn cidr_bounds(text: &str) -> StoreResult<(Ipv6Addr, Ipv6Addr)> {
    let net: ipnet::IpNet = text
        .trim()
        .parse()
        .map_err(|_| StoreError::invalid(format!("not a CIDR block: {:?}", truncate(text))))?;
    let lo = ip_to_v6(net.network());
    let hi = ip_to_v6(net.broadcast());
    Ok((lo, hi))
}

/// Resolves a projection: `None` gives every selectable event column.
pub(crate) fn resolve_columns(cols: Option<&Vec<String>>) -> StoreResult<Vec<ColumnRef>> {
    match cols {
        None => Ok(ColumnRef::event_columns().collect()),
        Some(list) => {
            if list.len() > ColumnRef::all().count() {
                return Err(StoreError::invalid("too many columns"));
            }
            let mut out: Vec<ColumnRef> = Vec::with_capacity(list.len());
            for name in list {
                let col = column(name)?;
                if !col.info().selectable {
                    return Err(StoreError::invalid(format!(
                        "{} cannot be selected",
                        col.name()
                    )));
                }
                if !out.contains(&col) {
                    out.push(col);
                }
            }
            out.sort();
            Ok(out)
        }
    }
}

/// Validated aggregation.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum RAggregation {
    Count,
    CountDistinct(ColumnRef),
    TopN(ColumnRef, u32),
    Histogram {
        step_ms: i64,
        split: Option<ColumnRef>,
    },
}

pub(crate) fn validate_aggregation(
    q: &AggregateQuery,
    limits: &QueryLimits,
) -> StoreResult<RAggregation> {
    let groupable = |name: &str| -> StoreResult<ColumnRef> {
        let col = column(name)?;
        if col.ty() == ColumnType::Json {
            return Err(StoreError::invalid("event_json cannot be grouped"));
        }
        Ok(col)
    };
    Ok(match &q.aggregation {
        Aggregation::Count => RAggregation::Count,
        Aggregation::CountDistinct { column } => RAggregation::CountDistinct(groupable(column)?),
        Aggregation::TopN { column, limit } => {
            if *limit == 0 || u64::from(*limit) > limits.max_result_rows {
                return Err(StoreError::LimitExceeded {
                    what: "top-n limit",
                    limit: limits.max_result_rows,
                });
            }
            RAggregation::TopN(groupable(column)?, *limit)
        }
        Aggregation::Histogram {
            interval_seconds,
            split_by,
        } => {
            if *interval_seconds == 0 || *interval_seconds > 366 * 86_400 {
                return Err(StoreError::invalid(
                    "histogram interval must be 1 s .. 366 days",
                ));
            }
            let span = q
                .range
                .to
                .duration_since(q.range.from)
                .unwrap_or_default()
                .as_secs();
            if span / interval_seconds > limits.max_buckets {
                return Err(StoreError::LimitExceeded {
                    what: "histogram buckets",
                    limit: limits.max_buckets,
                });
            }
            let step_ms = i64::try_from(interval_seconds.saturating_mul(1000))
                .map_err(|_| StoreError::invalid("histogram interval too large"))?;
            RAggregation::Histogram {
                step_ms,
                split: split_by.as_deref().map(groupable).transpose()?,
            }
        }
    })
}

/// Canonical form of a row value for comparisons in the in-memory evaluator.
pub(crate) fn ip_of(v: &FlatValue) -> Option<Ipv6Addr> {
    match v {
        FlatValue::String(s) => s.parse::<IpAddr>().ok().map(ip_to_v6),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> QueryLimits {
        QueryLimits::default()
    }

    #[test]
    fn filter_serde_round_trip() {
        let f = Filter::and([
            Filter::eq("source_ip", "203.0.113.5"),
            Filter::negate(Filter::is_in(
                "event_dataset",
                ["rshoney.http", "rshoney.tls"],
            )),
            Filter::text("wget http"),
            Filter::Gt {
                column: "rshoney_novelty".into(),
                value: 0.8.into(),
            },
        ]);
        let json = serde_json::to_string(&f).unwrap();
        let back: Filter = serde_json::from_str(&json).unwrap();
        assert_eq!(back, f);
        assert!(json.contains(r#""op":"and""#));
        validate_filter(&f, &lim()).unwrap();
    }

    #[test]
    fn rejects_unknown_columns_and_type_mismatches() {
        for f in [
            Filter::eq("nope", "x"),
            Filter::eq("source_port", "eighty"),
            Filter::eq("source_port", 70_000u64),
            Filter::eq("source_ip", "not an ip"),
            Filter::eq("timestamp", "yesterday"),
            Filter::eq("related_ip", "203.0.113.5"),
            Filter::eq("store_text", "x"),
            Filter::Has {
                column: "user_name".into(),
                value: "x".into(),
            },
            Filter::IsNull {
                column: "timestamp".into(),
            },
            Filter::In {
                column: "user_name".into(),
                values: vec![],
            },
            Filter::Cidr {
                column: "source_ip".into(),
                value: "203.0.113.0/33".into(),
            },
        ] {
            assert!(validate_filter(&f, &lim()).is_err(), "{f:?}");
        }
    }

    #[test]
    fn limits_depth_and_nodes() {
        let mut f = Filter::All;
        for _ in 0..40 {
            f = Filter::negate(f);
        }
        assert!(matches!(
            validate_filter(&f, &lim()),
            Err(StoreError::LimitExceeded { .. })
        ));
        let wide = Filter::or((0..300).map(|i| Filter::eq("user_name", format!("u{i}"))));
        assert!(validate_filter(&wide, &lim()).is_err());
    }

    #[test]
    fn cursor_tokens() {
        let c = Cursor {
            timestamp: Timestamp::parse("2026-12-14T03:12:44.218Z").unwrap(),
            key: "evt\n'x\"".into(),
        };
        let t = c.to_token();
        assert_eq!(Cursor::from_token(&t).unwrap(), c);
        assert!(Cursor::from_token("!!!").is_err());
        assert!(Cursor::from_token(&"A".repeat(5000)).is_err());
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<Cursor>(&json).unwrap(), c);
    }

    #[test]
    fn cidr() {
        let (lo, hi) = cidr_bounds("203.0.113.0/24").unwrap();
        let text = |ip| crate::events::columns::canonical_ip(IpAddr::V6(ip)).to_string();
        assert_eq!(text(lo), "203.0.113.0");
        assert_eq!(text(hi), "203.0.113.255");
        let (lo, hi) = cidr_bounds("2001:db8::/32").unwrap();
        assert_eq!(lo.to_string(), "2001:db8::");
        assert_eq!(hi.to_string(), "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff");
    }

    #[test]
    fn range_validation() {
        let t = Timestamp::parse("2026-12-14T00:00:00Z").unwrap();
        assert!(TimeRange::new(t, t).validate(400).is_err());
        let r = TimeRange::last(t, Duration::from_secs(500 * 86_400));
        assert!(r.validate(400).is_err());
        assert!(
            TimeRange::last(t, Duration::from_secs(3600))
                .validate(400)
                .is_ok()
        );
    }
}
