//! Sorted reads of a table: [`RowQuery`] (a filter tree, sort keys with explicit orderings,
//! keyset pagination) answered by [`StateStore::query_rows`](super::StateStore::query_rows),
//! and [`RowAggregate`] answered by
//! [`StateStore::aggregate_rows`](super::StateStore::aggregate_rows).
//!
//! The semantics are the same on every backend (the conformance suite checks them on the
//! in-memory double and on PostgreSQL):
//!
//! * **Two-valued filters.** A null column never satisfies a [`Cond`] or a text test; `Not`
//!   turns that into a match. `And([])` matches every row, `Or([])` none.
//! * **Text tests ignore case**: the value (each element of a text array: any element
//!   matches) and the needle are compared after Unicode full lower-casing — Rust's
//!   `str::to_lowercase`, PostgreSQL's `lower()` under the built-in `pg_unicode_fast` collation
//!   (PostgreSQL 18; final sigma and `İ` included). [`TextOp::Glob`] matches the whole value,
//!   `*` standing for any run of characters and everything else literal.
//! * **Sort.** Keys in order, each ascending or descending, missing values (null, or an empty
//!   array) last in both directions, then the row `id` in the direction of `id_descending`.
//!   [`SortOrder::Natural`] compares text byte-wise (code-point order, collation `"C"`), a text
//!   array by its first element, addresses as PostgreSQL's `inet` (IPv4 before IPv6);
//!   [`SortOrder::CaseInsensitive`] compares lower-cased text first, then the text byte-wise;
//!   [`SortOrder::Ranked`] orders a text column by position in a list, unlisted values after
//!   listed ones.
//! * **Keyset.** [`RowQuery::after`] returns the rows strictly after the cursor in that order;
//!   [`SortedPage::next`] is the cursor of the last row when more rows may follow.
//!
//! Nothing of a query becomes SQL text: column names resolve against the table specification
//! and every value is a bound parameter.

use serde::Serialize;
use uuid::Uuid;

use super::api::{Cond, RCond, StateLimits, validate_conditions};
use super::table::{META_COLUMNS, StoredRow, TableSpec};
use super::value::{SqlType, SqlValue};
use crate::error::{StoreError, StoreResult};

/// Most nodes in a filter tree.
pub const MAX_FILTER_NODES: usize = 512;
/// Deepest filter tree.
pub const MAX_FILTER_DEPTH: usize = 40;
/// Most sort keys.
pub const MAX_SORT_KEYS: usize = 4;
/// Longest text needle or cursor text, bytes.
pub const MAX_TEXT_BYTES: usize = 4096;
/// Most values of a ranked order.
pub const MAX_RANKS: usize = 64;
/// Most groups returned by [`RowAggregate::Top`].
pub const MAX_TOP: u32 = 1_000;

/// A text test (case ignored, see the module).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum TextOp {
    /// Equal.
    Equals,
    /// Contains the needle.
    Contains,
    /// Starts with the needle.
    Prefix,
    /// Matches the whole pattern, `*` standing for any run of characters.
    Glob,
}

/// A filter tree over a table's columns (entity and metadata columns).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub enum RowFilter {
    /// Every row.
    #[default]
    All,
    /// Every child holds.
    And(Vec<RowFilter>),
    /// At least one child holds.
    Or(Vec<RowFilter>),
    /// The child does not hold.
    Not(Box<RowFilter>),
    /// An exact condition.
    Cond(Cond),
    /// A text test on a text or text-array column, case ignored.
    Text {
        /// Column.
        column: String,
        /// Test.
        op: TextOp,
        /// Needle or pattern.
        value: String,
    },
}

impl RowFilter {
    /// Conjunction, flattening `All`.
    pub fn and(filters: impl IntoIterator<Item = RowFilter>) -> Self {
        let mut kept: Vec<RowFilter> = filters
            .into_iter()
            .filter(|f| *f != RowFilter::All)
            .collect();
        match kept.len() {
            0 => RowFilter::All,
            1 => kept.pop().unwrap_or(RowFilter::All),
            _ => RowFilter::And(kept),
        }
    }

    /// A text test.
    pub fn text(column: &str, op: TextOp, value: impl Into<String>) -> Self {
        RowFilter::Text {
            column: column.to_owned(),
            op,
            value: value.into(),
        }
    }
}

/// How a sort key compares values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub enum SortOrder {
    /// The type's order (text byte-wise).
    #[default]
    Natural,
    /// Lower-cased text, then the text byte-wise.
    CaseInsensitive,
    /// Position in the list (text columns); unlisted values after listed ones.
    Ranked(Vec<String>),
}

/// One sort key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RowSort {
    /// Column.
    pub column: String,
    /// Descending.
    pub descending: bool,
    /// Comparison.
    pub order: SortOrder,
}

impl RowSort {
    /// A key in natural order.
    pub fn new(column: &str, descending: bool) -> Self {
        Self {
            column: column.to_owned(),
            descending,
            order: SortOrder::Natural,
        }
    }
}

/// A keyset position: the sort values of a row (the column's value; a text array's first
/// element as text; `Null` when missing) and its identifier.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RowCursor {
    /// One value per sort key.
    pub values: Vec<SqlValue>,
    /// Row identifier.
    pub id: Uuid,
}

/// A sorted, filtered page request.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RowQuery {
    /// Filter.
    pub filter: RowFilter,
    /// Sort keys, most significant first.
    pub sort: Vec<RowSort>,
    /// Direction of the final `id` tie-break.
    pub id_descending: bool,
    /// Rows strictly after this position.
    pub after: Option<RowCursor>,
    /// Include soft-deleted rows.
    pub include_deleted: bool,
    /// Most rows (1 ..= the store's list limit).
    pub limit: u32,
}

impl RowQuery {
    /// Every live row by `id` ascending.
    pub fn new(limit: u32) -> Self {
        Self {
            filter: RowFilter::All,
            sort: Vec::new(),
            id_descending: false,
            after: None,
            include_deleted: false,
            limit,
        }
    }
}

/// A page of sorted rows.
#[derive(Clone, Debug, PartialEq)]
pub struct SortedPage {
    /// Rows, in order.
    pub rows: Vec<StoredRow>,
    /// Position of the last row, when more rows may follow.
    pub next: Option<RowCursor>,
}

/// An aggregate over the rows matching a filter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RowAggregate {
    /// Rows.
    Count,
    /// Distinct non-null values (text arrays: distinct elements).
    CountDistinct(String),
    /// Smallest non-null value (natural order).
    Min(String),
    /// Largest non-null value (natural order).
    Max(String),
    /// The most frequent non-null values (text arrays: elements, each occurrence counted),
    /// most frequent first, ties by value in natural order.
    Top {
        /// Column.
        column: String,
        /// Most groups (1 ..= [`MAX_TOP`]).
        limit: u32,
    },
}

/// Result of a [`RowAggregate`].
#[derive(Clone, Debug, PartialEq)]
pub enum AggregateValue {
    /// A count.
    Count(u64),
    /// A value (`Null` when no row has one).
    Value(SqlValue),
    /// Groups.
    Top(Vec<(SqlValue, u64)>),
}

// ---------------------------------------------------------------------------------------------
// Resolved forms (shared by the backends)
// ---------------------------------------------------------------------------------------------

/// A validated filter.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum QFilter {
    True,
    And(Vec<QFilter>),
    Or(Vec<QFilter>),
    Not(Box<QFilter>),
    Cond(RCond),
    Text {
        col: &'static str,
        array: bool,
        op: TextOp,
        /// Lower-cased needle (or pattern).
        needle: String,
    },
}

/// A validated sort key.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct QSort {
    pub(crate) col: &'static str,
    pub(crate) ty: SqlType,
    pub(crate) desc: bool,
    pub(crate) order: QOrder,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum QOrder {
    Natural,
    Ci,
    Ranked(Vec<String>),
}

/// A validated query.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Resolved {
    pub(crate) filter: QFilter,
    pub(crate) sort: Vec<QSort>,
    pub(crate) id_desc: bool,
    pub(crate) after: Option<(Vec<SqlValue>, Uuid)>,
    pub(crate) include_deleted: bool,
    pub(crate) limit: u32,
}

/// A row's flattened sort key and identifier.
pub(crate) type FlatKey = (Vec<Option<KeyPart>>, Uuid);

/// A part of a flattened sort key, as compared.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum KeyPart {
    Text(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Ts(rsh_core::Timestamp),
    Uuid(Uuid),
    Inet(ipnet::IpNet),
}

fn column_of(table: &'static TableSpec, name: &str) -> StoreResult<(&'static str, SqlType)> {
    if let Some((n, t)) = META_COLUMNS.iter().find(|(n, _)| *n == name) {
        return Ok((n, *t));
    }
    table
        .columns
        .iter()
        .find(|c| c.name == name)
        .map(|c| (c.name, c.ty))
        .ok_or_else(|| {
            StoreError::invalid(format!(
                "{} has no column {:?}",
                table.name,
                name.chars().take(64).collect::<String>()
            ))
        })
}

fn check_text(what: &str, s: &str) -> StoreResult<()> {
    if s.contains('\0') {
        return Err(StoreError::invalid(format!("{what}: NUL in value")));
    }
    if s.len() > MAX_TEXT_BYTES {
        return Err(StoreError::LimitExceeded {
            what: "text value bytes",
            limit: MAX_TEXT_BYTES as u64,
        });
    }
    Ok(())
}

struct Budget<'a> {
    nodes: usize,
    table: &'static TableSpec,
    limits: &'a StateLimits,
}

fn resolve_filter(f: &RowFilter, depth: usize, b: &mut Budget<'_>) -> StoreResult<QFilter> {
    b.nodes = b.nodes.saturating_add(1);
    if b.nodes > MAX_FILTER_NODES {
        return Err(StoreError::LimitExceeded {
            what: "filter nodes",
            limit: MAX_FILTER_NODES as u64,
        });
    }
    if depth > MAX_FILTER_DEPTH {
        return Err(StoreError::LimitExceeded {
            what: "filter depth",
            limit: MAX_FILTER_DEPTH as u64,
        });
    }
    Ok(match f {
        RowFilter::All => QFilter::True,
        RowFilter::And(v) => QFilter::And(
            v.iter()
                .map(|x| resolve_filter(x, depth + 1, b))
                .collect::<StoreResult<_>>()?,
        ),
        RowFilter::Or(v) => QFilter::Or(
            v.iter()
                .map(|x| resolve_filter(x, depth + 1, b))
                .collect::<StoreResult<_>>()?,
        ),
        RowFilter::Not(x) => QFilter::Not(Box::new(resolve_filter(x, depth + 1, b)?)),
        RowFilter::Cond(c) => {
            let mut v = validate_conditions(b.table, std::slice::from_ref(c), b.limits)?;
            match v.pop() {
                Some(rc) => QFilter::Cond(rc),
                None => QFilter::True,
            }
        }
        RowFilter::Text { column, op, value } => {
            let (col, ty) = column_of(b.table, column)?;
            let array = match ty {
                SqlType::Text => false,
                SqlType::TextArray => true,
                _ => return Err(StoreError::invalid(format!("{col} is not a text column"))),
            };
            check_text(col, value)?;
            QFilter::Text {
                col,
                array,
                op: *op,
                needle: value.to_lowercase(),
            }
        }
    })
}

/// Checks a filter against a table.
pub(crate) fn validate_filter(
    table: &'static TableSpec,
    f: &RowFilter,
    limits: &StateLimits,
) -> StoreResult<QFilter> {
    let mut b = Budget {
        nodes: 0,
        table,
        limits,
    };
    resolve_filter(f, 0, &mut b)
}

fn sortable(ty: SqlType) -> bool {
    !matches!(ty, SqlType::Json | SqlType::Bytes)
}

/// The type a cursor value of a sort key has (arrays: their element, text).
fn cursor_type(ty: SqlType) -> SqlType {
    if ty == SqlType::TextArray {
        SqlType::Text
    } else {
        ty
    }
}

/// Checks a query against a table.
pub(crate) fn validate_query(
    table: &'static TableSpec,
    q: &RowQuery,
    limits: &StateLimits,
) -> StoreResult<Resolved> {
    if q.limit == 0 || q.limit > limits.max_list_rows {
        return Err(StoreError::LimitExceeded {
            what: "list rows",
            limit: u64::from(limits.max_list_rows),
        });
    }
    if q.sort.len() > MAX_SORT_KEYS {
        return Err(StoreError::LimitExceeded {
            what: "sort keys",
            limit: MAX_SORT_KEYS as u64,
        });
    }
    let filter = validate_filter(table, &q.filter, limits)?;
    let mut sort = Vec::with_capacity(q.sort.len());
    for s in &q.sort {
        let (col, ty) = column_of(table, &s.column)?;
        if !sortable(ty) {
            return Err(StoreError::invalid(format!("{col} cannot be sorted")));
        }
        let order = match &s.order {
            SortOrder::Natural => QOrder::Natural,
            SortOrder::CaseInsensitive => {
                if !matches!(ty, SqlType::Text | SqlType::TextArray) {
                    return Err(StoreError::invalid(format!("{col} is not a text column")));
                }
                QOrder::Ci
            }
            SortOrder::Ranked(values) => {
                if ty != SqlType::Text {
                    return Err(StoreError::invalid(format!("{col} is not a text column")));
                }
                if values.is_empty() || values.len() > MAX_RANKS {
                    return Err(StoreError::invalid(format!(
                        "{col}: a ranked order lists 1 ..= {MAX_RANKS} values"
                    )));
                }
                for v in values {
                    check_text(col, v)?;
                }
                QOrder::Ranked(values.clone())
            }
        };
        sort.push(QSort {
            col,
            ty,
            desc: s.descending,
            order,
        });
    }
    let after = match &q.after {
        None => None,
        Some(c) => {
            if c.values.len() != sort.len() {
                return Err(StoreError::invalid("cursor does not match the sort keys"));
            }
            let mut values = Vec::with_capacity(c.values.len());
            for (v, s) in c.values.iter().zip(&sort) {
                let want = cursor_type(s.ty);
                if !v.is_null() && !v.matches(want) {
                    return Err(StoreError::invalid(format!(
                        "cursor value of {} has the wrong type",
                        s.col
                    )));
                }
                if let SqlValue::Text(t) = v {
                    check_text(s.col, t)?;
                }
                if let Some(p) = v.problem() {
                    return Err(StoreError::invalid(format!("cursor value: {p}")));
                }
                values.push(v.clone().normalised());
            }
            Some((values, c.id))
        }
    };
    Ok(Resolved {
        filter,
        sort,
        id_desc: q.id_descending,
        after,
        include_deleted: q.include_deleted,
        limit: q.limit,
    })
}

/// A validated aggregate.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum QAggregate {
    Count,
    Distinct(&'static str, SqlType),
    Min(&'static str, SqlType),
    Max(&'static str, SqlType),
    Top(&'static str, SqlType, u32),
}

/// Checks an aggregate against a table.
pub(crate) fn validate_aggregate(
    table: &'static TableSpec,
    a: &RowAggregate,
) -> StoreResult<QAggregate> {
    let groupable = |name: &str| -> StoreResult<(&'static str, SqlType)> {
        let (col, ty) = column_of(table, name)?;
        if matches!(ty, SqlType::Json | SqlType::Bytes) {
            return Err(StoreError::invalid(format!("{col} cannot be grouped")));
        }
        Ok((col, ty))
    };
    Ok(match a {
        RowAggregate::Count => QAggregate::Count,
        RowAggregate::CountDistinct(c) => {
            let (col, ty) = groupable(c)?;
            QAggregate::Distinct(col, ty)
        }
        RowAggregate::Min(c) | RowAggregate::Max(c) => {
            let (col, ty) = groupable(c)?;
            if matches!(ty, SqlType::TextArray | SqlType::Bool | SqlType::Uuid) {
                return Err(StoreError::invalid(format!("{col} has no extent")));
            }
            if matches!(a, RowAggregate::Min(_)) {
                QAggregate::Min(col, ty)
            } else {
                QAggregate::Max(col, ty)
            }
        }
        RowAggregate::Top { column, limit } => {
            let (col, ty) = groupable(column)?;
            if *limit == 0 || *limit > MAX_TOP {
                return Err(StoreError::LimitExceeded {
                    what: "top groups",
                    limit: u64::from(MAX_TOP),
                });
            }
            QAggregate::Top(col, ty, *limit)
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------------

/// Glob (`*` wildcard, everything else literal) matching of `text`, both already lower-cased.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match (p.get(pi), t.get(ti)) {
            (Some('*'), _) => {
                star = Some((pi, ti));
                pi += 1;
            }
            (Some(a), Some(b)) if a == b => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p.get(pi..)
        .is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

/// A glob as a `LIKE` pattern (backslash escapes `%`, `_` and itself).
pub(crate) fn glob_to_like(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 4);
    for c in pattern.chars() {
        match c {
            '*' => out.push('%'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

/// Whether `value` passes a text test (needle lower-cased).
pub(crate) fn text_matches(op: TextOp, needle: &str, value: &str) -> bool {
    let v = value.to_lowercase();
    match op {
        TextOp::Equals => v == needle,
        TextOp::Contains => v.contains(needle),
        TextOp::Prefix => v.starts_with(needle),
        TextOp::Glob => glob_match(needle, &v),
    }
}

/// The rank of `v` in a ranked order: 1-based position, `len + 1` when unlisted.
pub(crate) fn rank_of(values: &[String], v: &str) -> i64 {
    let pos = values.iter().position(|x| x == v).unwrap_or(values.len());
    i64::try_from(pos).unwrap_or(i64::MAX - 1).saturating_add(1)
}

/// The cursor value of a sort key from a column value (arrays: first element as text).
pub(crate) fn sort_value(ty: SqlType, v: &SqlValue) -> SqlValue {
    match (ty, v) {
        (SqlType::TextArray, SqlValue::TextArray(a)) => a
            .first()
            .map_or(SqlValue::Null, |s| SqlValue::Text(s.clone())),
        (SqlType::TextArray, _) => SqlValue::Null,
        (_, other) => other.clone(),
    }
}

/// A column's value in a stored row (metadata columns included; `Null` when unknown).
pub(crate) fn row_value(table: &TableSpec, row: &StoredRow, name: &str) -> SqlValue {
    match name {
        "id" => SqlValue::Uuid(row.id),
        "revision" => SqlValue::BigInt(row.meta.revision),
        "created_at" => SqlValue::Timestamp(row.meta.created_at),
        "updated_at" => SqlValue::Timestamp(row.meta.updated_at),
        "deleted_at" => row
            .meta
            .deleted_at
            .map_or(SqlValue::Null, SqlValue::Timestamp),
        _ => table
            .column_index(name)
            .and_then(|i| row.values.get(i).cloned())
            .unwrap_or(SqlValue::Null),
    }
}

/// The cursor of a row under the query's sort keys.
pub(crate) fn cursor_of(table: &TableSpec, row: &StoredRow, sort: &[QSort]) -> RowCursor {
    RowCursor {
        values: sort
            .iter()
            .map(|s| sort_value(s.ty, &row_value(table, row, s.col)))
            .collect(),
        id: row.id,
    }
}

/// The compared parts of a sort key for a cursor value (`None` when missing).
pub(crate) fn key_parts(s: &QSort, v: &SqlValue) -> Vec<Option<KeyPart>> {
    let base = match v {
        SqlValue::Null => None,
        SqlValue::Text(t) => Some(KeyPart::Text(t.clone())),
        SqlValue::BigInt(n) => Some(KeyPart::Int(*n)),
        SqlValue::Double(f) => Some(KeyPart::Float(*f)),
        SqlValue::Bool(b) => Some(KeyPart::Bool(*b)),
        SqlValue::Timestamp(t) => Some(KeyPart::Ts(*t)),
        SqlValue::Uuid(u) => Some(KeyPart::Uuid(*u)),
        SqlValue::Inet(n) => Some(KeyPart::Inet(*n)),
        SqlValue::TextArray(a) => a.first().map(|s| KeyPart::Text(s.clone())),
        SqlValue::Json(_) | SqlValue::Bytes(_) => None,
    };
    match &s.order {
        QOrder::Natural => vec![base],
        QOrder::Ci => match base {
            Some(KeyPart::Text(t)) => vec![
                Some(KeyPart::Text(t.to_lowercase())),
                Some(KeyPart::Text(t)),
            ],
            _ => vec![None, None],
        },
        QOrder::Ranked(values) => match base {
            Some(KeyPart::Text(t)) => vec![Some(KeyPart::Int(rank_of(values, &t)))],
            _ => vec![None],
        },
    }
}

/// PostgreSQL's `inet` order: family (IPv4 first), the common prefix bits, the prefix length,
/// then every address bit.
pub(crate) fn inet_cmp(a: &ipnet::IpNet, b: &ipnet::IpNet) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let bits = |n: &ipnet::IpNet| -> (u8, u128, u8) {
        match n {
            ipnet::IpNet::V4(v) => (0, u128::from(u32::from(v.addr())) << 96, v.prefix_len()),
            ipnet::IpNet::V6(v) => (1, u128::from(v.addr()), v.prefix_len()),
        }
    };
    let (fa, xa, la) = bits(a);
    let (fb, xb, lb) = bits(b);
    if fa != fb {
        return fa.cmp(&fb);
    }
    let common = u32::from(la.min(lb));
    let mask = if common == 0 {
        0
    } else {
        u128::MAX.checked_shl(128 - common).unwrap_or(0)
    };
    match (xa & mask).cmp(&(xb & mask)) {
        Ordering::Equal => {}
        o => return o,
    }
    match la.cmp(&lb) {
        Ordering::Equal => xa.cmp(&xb),
        o => o,
    }
}

/// Order of two present key parts of the same kind.
pub(crate) fn part_cmp(a: &KeyPart, b: &KeyPart) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (KeyPart::Text(x), KeyPart::Text(y)) => x.as_bytes().cmp(y.as_bytes()),
        (KeyPart::Int(x), KeyPart::Int(y)) => x.cmp(y),
        (KeyPart::Float(x), KeyPart::Float(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (KeyPart::Bool(x), KeyPart::Bool(y)) => x.cmp(y),
        (KeyPart::Ts(x), KeyPart::Ts(y)) => x.cmp(y),
        (KeyPart::Uuid(x), KeyPart::Uuid(y)) => x.cmp(y),
        (KeyPart::Inet(x), KeyPart::Inet(y)) => inet_cmp(x, y),
        _ => Ordering::Equal,
    }
}

/// Order of two flattened keys under the query's directions (missing last both ways), then
/// the identifiers.
pub(crate) fn compare_keys(
    sort: &[QSort],
    id_desc: bool,
    a: &(Vec<Option<KeyPart>>, Uuid),
    b: &(Vec<Option<KeyPart>>, Uuid),
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut i = 0usize;
    for s in sort {
        let width = match s.order {
            QOrder::Ci => 2,
            _ => 1,
        };
        for _ in 0..width {
            let (x, y) = (a.0.get(i).cloned().flatten(), b.0.get(i).cloned().flatten());
            i += 1;
            let o = match (x, y) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(x), Some(y)) => {
                    let o = part_cmp(&x, &y);
                    if s.desc { o.reverse() } else { o }
                }
            };
            if o != Ordering::Equal {
                return o;
            }
        }
    }
    let o = a.1.cmp(&b.1);
    if id_desc { o.reverse() } else { o }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("a*c", "abbbc"));
        assert!(glob_match("*", ""));
        assert!(glob_match("é*", "école"));
        assert!(!glob_match("a*c", "abd"));
        assert!(glob_match("a%_\\", "a%_\\"));
        assert_eq!(glob_to_like("a*%_\\"), "a%\\%\\_\\\\");
    }

    #[test]
    fn inet_order_matches_postgres() {
        let n = |s: &str| s.parse::<ipnet::IpNet>().unwrap();
        use std::cmp::Ordering::*;
        assert_eq!(inet_cmp(&n("10.0.0.1/32"), &n("2001:db8::1/128")), Less);
        assert_eq!(inet_cmp(&n("10.0.0.1/32"), &n("10.0.0.2/32")), Less);
        assert_eq!(inet_cmp(&n("10.0.0.0/8"), &n("10.0.0.0/32")), Less);
        assert_eq!(inet_cmp(&n("10.0.0.0/8"), &n("9.255.255.255/32")), Greater);
    }

    #[test]
    fn ranks() {
        let v = vec!["low".to_owned(), "high".to_owned()];
        assert_eq!(rank_of(&v, "low"), 1);
        assert_eq!(rank_of(&v, "high"), 2);
        assert_eq!(rank_of(&v, "other"), 3);
    }
}
