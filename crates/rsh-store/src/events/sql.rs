//! Compiles validated queries into parameterised ClickHouse SQL.
//!
//! Invariants, property-tested in `tests/sql_injection.rs` and against a real server:
//!
//! * every value travels as a typed query parameter (`{p3:String}`), sent separately from the
//!   SQL text (`param_p3=` on the HTTP interface) and never spliced into it;
//! * every identifier comes from the column registry or a roll-up specification (plain
//!   `[a-z_][a-z0-9_]*` names, back-quoted anyway);
//! * integers that do appear in the text (`LIMIT`) are formatted from typed Rust integers.

use rsh_core::Timestamp;
use rsh_core::event::ColumnType;

use crate::events::columns::{ColumnRef, INSERTED_AT_COLUMN, KEY_COLUMN, TEXT_COLUMN, ip_to_v6};
use crate::events::query::{
    Cursor, Order, RAggregation, RFilter, TailCursor, TimeRange, TypedValue,
};
use crate::events::rollup::{DimType, MetricKind, RRollupQuery, SessionOrder};
use crate::events::session_list::{RSessionList, SessionKey};

/// SQL text plus its parameters (`name`, value in ClickHouse's escaped text format).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sql {
    /// Statement text.
    pub text: String,
    /// Parameters, sent as `param_<name>`.
    pub params: Vec<(String, String)>,
}

/// Escapes a value for a ClickHouse query parameter: parameters are parsed in the `Escaped`
/// (TSV) format, where backslash sequences are interpreted.
pub fn escape_param(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c => out.push(c),
        }
    }
    out
}

/// Escapes `%`, `_` and `\` for a `LIKE` pattern.
pub fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Back-quoted identifier. Callers pass registry names only; anything else is replaced by a
/// harmless name so that a programming error cannot become an injection.
pub fn ident(name: &str) -> String {
    if crate::config::is_identifier(name) {
        format!("`{name}`")
    } else {
        "`__invalid_identifier__`".into()
    }
}

/// Accumulates SQL text and parameters.
#[derive(Debug, Default)]
pub(crate) struct Builder {
    params: Vec<(String, String)>,
}

impl Builder {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Registers a parameter and returns its placeholder.
    pub(crate) fn param(&mut self, ty: &'static str, value: String) -> String {
        let name = format!("p{}", self.params.len());
        let placeholder = format!("{{{name}:{ty}}}");
        self.params.push((name, value));
        placeholder
    }

    pub(crate) fn string(&mut self, s: &str) -> String {
        self.param("String", escape_param(s))
    }

    pub(crate) fn i64(&mut self, v: i64) -> String {
        self.param("Int64", v.to_string())
    }

    pub(crate) fn ts(&mut self, t: rsh_core::Timestamp) -> String {
        // Validated ranges keep timestamps inside Int64 nanoseconds.
        let nanos = i64::try_from(t.unix_nanos()).unwrap_or(i64::MAX);
        format!("fromUnixTimestamp64Nano({})", self.i64(nanos))
    }

    pub(crate) fn value(&mut self, v: &TypedValue) -> String {
        match v {
            TypedValue::Str(s) => self.string(s),
            TypedValue::UInt(u) => self.param("UInt64", u.to_string()),
            TypedValue::Int(i) => self.i64(*i),
            TypedValue::Float(f) => self.param("Float64", format!("{f:?}")),
            TypedValue::Bool(b) => self.param("Bool", b.to_string()),
            TypedValue::Ts(t) => self.ts(*t),
            TypedValue::Ip(ip) => self.param("IPv6", ip.to_string()),
        }
    }

    pub(crate) fn finish(self, text: String) -> Sql {
        Sql {
            text,
            params: self.params,
        }
    }
}

fn col(c: ColumnRef) -> String {
    ident(c.name())
}

fn guard(c: ColumnRef, expr: String) -> String {
    if c.info().nullable {
        format!("(isNotNull({}) AND {expr})", col(c))
    } else {
        format!("({expr})")
    }
}

/// Boolean expression for a validated filter (two-valued: never NULL).
pub(crate) fn filter_expr(b: &mut Builder, f: &RFilter) -> String {
    match f {
        RFilter::True => "1".into(),
        RFilter::And(v) if v.is_empty() => "1".into(),
        RFilter::Or(v) if v.is_empty() => "0".into(),
        RFilter::And(v) => format!(
            "({})",
            v.iter()
                .map(|x| filter_expr(b, x))
                .collect::<Vec<_>>()
                .join(" AND ")
        ),
        RFilter::Or(v) => format!(
            "({})",
            v.iter()
                .map(|x| filter_expr(b, x))
                .collect::<Vec<_>>()
                .join(" OR ")
        ),
        RFilter::Not(x) => format!("(NOT {})", filter_expr(b, x)),
        RFilter::Cmp(c, op, v) => {
            let p = b.value(v);
            guard(*c, format!("{} {} {p}", col(*c), op.sql()))
        }
        RFilter::In(c, vs) => {
            let list = vs.iter().map(|v| b.value(v)).collect::<Vec<_>>().join(", ");
            guard(*c, format!("{} IN ({list})", col(*c)))
        }
        RFilter::IsNull(c) => format!("isNull({})", col(*c)),
        RFilter::NotNull(c) => format!("isNotNull({})", col(*c)),
        RFilter::Contains { col: c, needle, ci } => {
            if *ci {
                // Unicode full lower-casing on both sides: the needle by Rust's
                // `str::to_lowercase` (as the in-memory double), the column by `lowerUTF8`
                // (ICU full case mapping, final sigma included, in ClickHouse 26).
                let p = b.string(&needle.to_lowercase());
                guard(*c, format!("position(lowerUTF8({}), {p}) > 0", col(*c)))
            } else {
                let p = b.string(needle);
                guard(*c, format!("position({}, {p}) > 0", col(*c)))
            }
        }
        RFilter::Prefix(c, prefix) => {
            let p = b.string(prefix);
            guard(*c, format!("startsWith({}, {p})", col(*c)))
        }
        RFilter::Has(c, v) => {
            let p = b.string(v);
            format!("has({}, {p})", col(*c))
        }
        RFilter::HasAny(c, vs) => {
            let list = vs
                .iter()
                .map(|v| b.string(v))
                .collect::<Vec<_>>()
                .join(", ");
            format!("hasAny({}, [{list}])", col(*c))
        }
        RFilter::IpRange(c, lo, hi) => {
            let lo = b.param("IPv6", lo.to_string());
            let hi = b.param("IPv6", hi.to_string());
            guard(*c, format!("{0} >= {lo} AND {0} <= {hi}", col(*c)))
        }
        RFilter::Text(needle) => {
            let p = b.string(&format!("%{}%", escape_like(needle)));
            format!("{} LIKE {p}", ident(TEXT_COLUMN))
        }
    }
}

/// Output expression of a column: timestamps as Int64 nanoseconds (exact), others as stored.
pub(crate) fn output_expr(c: ColumnRef) -> String {
    match c.ty() {
        ColumnType::Timestamp => format!("toUnixTimestamp64Nano({})", col(c)),
        _ => col(c),
    }
}

fn from_clause(table: &str, final_: bool) -> String {
    if final_ {
        format!("{} FINAL", ident(table))
    } else {
        ident(table)
    }
}

fn range_expr(b: &mut Builder, r: &TimeRange) -> String {
    let from = b.ts(r.from);
    let to = b.ts(r.to);
    format!("`timestamp` >= {from} AND `timestamp` < {to}")
}

/// Meta columns selected before the projection: key, inserted-at nanos, timestamp nanos.
fn meta_select() -> String {
    format!(
        "{}, toUnixTimestamp64Nano({}), toUnixTimestamp64Nano(`timestamp`)",
        ident(KEY_COLUMN),
        ident(INSERTED_AT_COLUMN)
    )
}

fn projection(cols: &[ColumnRef]) -> String {
    let mut s = meta_select();
    for c in cols {
        s.push_str(", ");
        s.push_str(&output_expr(*c));
    }
    s
}

/// Search page (fetches `limit + 1` rows to know whether another page exists).
// One parameter per part of the statement; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn search(
    table: &str,
    final_: bool,
    range: &TimeRange,
    filter: &RFilter,
    cols: &[ColumnRef],
    order: Order,
    after: Option<&Cursor>,
    limit: u32,
) -> Sql {
    let mut b = Builder::new();
    let mut wh = vec![range_expr(&mut b, range), filter_expr(&mut b, filter)];
    let (dir, cmp, bound) = match order {
        Order::NewestFirst => ("DESC", "<", "<="),
        Order::OldestFirst => ("ASC", ">", ">="),
    };
    if let Some(c) = after {
        let t1 = b.ts(c.timestamp);
        let t2 = b.ts(c.timestamp);
        let k = b.string(&c.key);
        wh.push(format!(
            "`timestamp` {bound} {t1} AND (`timestamp` {cmp} {t2} OR {} {cmp} {k})",
            ident(KEY_COLUMN)
        ));
    }
    let text = format!(
        "SELECT {} FROM {} WHERE {} ORDER BY `timestamp` {dir}, {} {dir} LIMIT {}",
        projection(cols),
        from_clause(table, final_),
        wh.join(" AND "),
        ident(KEY_COLUMN),
        u64::from(limit) + 1
    );
    b.finish(text)
}

/// Export: every matching row in order, no limit (the caller bounds the stream).
pub(crate) fn export(
    table: &str,
    final_: bool,
    range: &TimeRange,
    filter: &RFilter,
    cols: &[ColumnRef],
    order: Order,
) -> Sql {
    let mut b = Builder::new();
    let wh = [range_expr(&mut b, range), filter_expr(&mut b, filter)];
    let dir = match order {
        Order::NewestFirst => "DESC",
        Order::OldestFirst => "ASC",
    };
    let text = format!(
        "SELECT {} FROM {} WHERE {} ORDER BY `timestamp` {dir}, {} {dir}",
        projection(cols),
        from_clause(table, final_),
        wh.join(" AND "),
        ident(KEY_COLUMN)
    );
    b.finish(text)
}

/// Live feed.
pub(crate) fn tail(
    table: &str,
    final_: bool,
    since: rsh_core::Timestamp,
    filter: &RFilter,
    cols: &[ColumnRef],
    after: Option<&TailCursor>,
    limit: u32,
) -> Sql {
    let mut b = Builder::new();
    let lo = b.ts(since);
    let mut wh = vec![format!("`timestamp` >= {lo}"), filter_expr(&mut b, filter)];
    let ins = ident(INSERTED_AT_COLUMN);
    let key = ident(KEY_COLUMN);
    let dir = if let Some(c) = after {
        let t1 = b.ts(c.inserted_at);
        let t2 = b.ts(c.inserted_at);
        let k = b.string(&c.key);
        wh.push(format!("{ins} >= {t1} AND ({ins} > {t2} OR {key} > {k})"));
        "ASC"
    } else {
        "DESC"
    };
    let text = format!(
        "SELECT {} FROM {} WHERE {} ORDER BY {ins} {dir}, {key} {dir} LIMIT {}",
        projection(cols),
        from_clause(table, final_),
        wh.join(" AND "),
        u64::from(limit)
    );
    b.finish(text)
}

/// Aggregation.
pub(crate) fn aggregate(
    table: &str,
    final_: bool,
    range: &TimeRange,
    filter: &RFilter,
    agg: &RAggregation,
    max_buckets: u64,
) -> Sql {
    let mut b = Builder::new();
    let wh = format!(
        "{} AND {}",
        range_expr(&mut b, range),
        filter_expr(&mut b, filter)
    );
    let from = from_clause(table, final_);
    let key_expr = |c: ColumnRef| -> String {
        if c.ty() == ColumnType::StringArray {
            format!("arrayJoin({})", col(c))
        } else {
            col(c)
        }
    };
    let out_key = |c: ColumnRef| -> &'static str {
        if c.ty() == ColumnType::Timestamp {
            "toUnixTimestamp64Nano(k)"
        } else {
            "k"
        }
    };
    let text = match agg {
        RAggregation::Count => format!("SELECT count() FROM {from} WHERE {wh}"),
        RAggregation::CountDistinct(c) => {
            let f = if c.ty() == ColumnType::StringArray {
                "uniqExactArray"
            } else {
                "uniqExact"
            };
            format!("SELECT {f}({}) FROM {from} WHERE {wh}", col(*c))
        }
        RAggregation::TopN(c, limit) => format!(
            "SELECT {}, c FROM (SELECT {} AS k, count() AS c FROM {from} WHERE {wh} \
             GROUP BY k ORDER BY c DESC, k ASC LIMIT {limit}) ORDER BY c DESC, k ASC",
            out_key(*c),
            key_expr(*c)
        ),
        RAggregation::Histogram { step_ms, split } => {
            let s = b.i64(*step_ms);
            let bucket = format!("intDiv(toUnixTimestamp64Milli(`timestamp`), {s}) * {s}");
            match split {
                None => format!(
                    "SELECT {bucket} AS bk, count() AS c FROM {from} WHERE {wh} \
                     GROUP BY bk ORDER BY bk ASC LIMIT {}",
                    max_buckets.saturating_add(1)
                ),
                Some(c) => format!(
                    "SELECT bk, {}, c FROM (SELECT {bucket} AS bk, {} AS k, count() AS c \
                     FROM {from} WHERE {wh} GROUP BY bk, k ORDER BY bk ASC, k ASC LIMIT {})",
                    out_key(*c),
                    key_expr(*c),
                    max_buckets.saturating_add(1)
                ),
            }
        }
    };
    b.finish(text)
}

/// Count of rows a delete would remove.
pub(crate) fn count_matching(
    table: &str,
    final_: bool,
    range: &TimeRange,
    filter: &RFilter,
) -> Sql {
    aggregate(table, final_, range, filter, &RAggregation::Count, 0)
}

/// `ALTER TABLE … DELETE` (a synchronous mutation when run with `mutations_sync = 2`).
pub(crate) fn delete(table: &str, range: &TimeRange, filter: &RFilter) -> Sql {
    let mut b = Builder::new();
    let wh = format!(
        "{} AND {}",
        range_expr(&mut b, range),
        filter_expr(&mut b, filter)
    );
    let text = format!("ALTER TABLE {} DELETE WHERE {wh}", ident(table));
    b.finish(text)
}

/// Bucket comparison bound for a roll-up table.
pub(crate) fn bucket_bound(b: &mut Builder, day: bool, secs: i64) -> String {
    let p = b.i64(secs);
    if day {
        format!("toDate(toDateTime({p}, 'UTC'))")
    } else {
        format!("toDateTime({p}, 'UTC')")
    }
}

/// The columns and conditions every read of a roll-up shares: dimensions as `d0..`, the
/// metrics of the specification as `m0..`, the range and value filters.
fn rollup_parts(b: &mut Builder, q: &RRollupQuery) -> (Vec<String>, Vec<String>) {
    let spec = q.spec;
    let day = spec.bucket == crate::events::rollup::Bucket::Day;
    let lo = bucket_bound(b, day, q.lo);
    let hi = bucket_bound(b, day, q.hi);
    let mut wh = vec![format!("`bucket` >= {lo} AND `bucket` < {hi}")];
    for (d, values) in &q.filters {
        let list = values
            .iter()
            .map(|v| {
                if d.ty == DimType::Ip {
                    b.param("IPv6", v.clone())
                } else {
                    b.string(v)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        wh.push(format!("{} IN ({list})", ident(d.name)));
    }
    let mut select: Vec<String> = q
        .group_by
        .iter()
        .enumerate()
        .map(|(i, d)| format!("{} AS d{i}", ident(d.name)))
        .collect();
    for (i, m) in spec.metrics.iter().enumerate() {
        let e = match m.kind {
            MetricKind::Count | MetricKind::CountIfDataset(_) | MetricKind::CountIfNotEmpty(_) => {
                format!("sum({})", ident(m.name))
            }
            MetricKind::Uniq(_) => format!("uniqMerge({})", ident(m.name)),
            MetricKind::FirstSeen => format!("toUnixTimestamp64Nano(min({}))", ident(m.name)),
            MetricKind::LastSeen => format!("toUnixTimestamp64Nano(max({}))", ident(m.name)),
            MetricKind::MaxFloat(_) => format!("max({})", ident(m.name)),
        };
        select.push(format!("{e} AS m{i}"));
    }
    (select, wh)
}

fn group_clause(dims: usize) -> String {
    if dims == 0 {
        " HAVING count() > 0".to_string()
    } else {
        format!(
            " GROUP BY {}",
            (0..dims)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Roll-up query.
pub(crate) fn rollup(q: &RRollupQuery, events_table: &str) -> Sql {
    let mut b = Builder::new();
    let spec = q.spec;
    let (select, wh) = rollup_parts(&mut b, q);
    let group = group_clause(q.group_by.len());
    let mut order = vec![format!("m{} DESC", q.order_by)];
    order.extend((0..q.group_by.len()).map(|i| format!("d{i} ASC")));
    let text = format!(
        "SELECT {} FROM {} WHERE {}{group} ORDER BY {} LIMIT {}",
        select.join(", "),
        ident(&spec.table(events_table)),
        wh.join(" AND "),
        order.join(", "),
        q.limit
    );
    b.finish(text)
}

/// One page of sessions ([`crate::events::SessionListQuery`]): the rows of [`rollup`] with the
/// list's conditions on the sums, its order and position, and one row past the limit.
pub(crate) fn session_list(q: &RSessionList, events_table: &str) -> Sql {
    let mut b = Builder::new();
    let rq = &q.rollup;
    let spec = rq.spec;
    let (select, mut wh) = rollup_parts(&mut b, rq);
    let alias = |name: &str| {
        spec.metrics
            .iter()
            .position(|m| m.name == name)
            .map_or_else(|| "0".to_owned(), |i| format!("m{i}"))
    };
    if let Some(net) = q.network {
        let lo = b.param("IPv6", ip_to_v6(net.network()).to_string());
        let hi = b.param("IPv6", ip_to_v6(net.broadcast()).to_string());
        wh.push(format!("`source_ip` >= {lo} AND `source_ip` <= {hi}"));
    }
    let mut having = Vec::new();
    for (name, least) in [
        ("events", q.at_least.events),
        ("credential_attempts", q.at_least.credential_attempts),
        ("commands", q.at_least.commands),
        ("files", q.at_least.files),
        ("exploit_events", q.at_least.exploit_events),
    ] {
        if least > 0 {
            let p = b.param("UInt64", least.to_string());
            having.push(format!("{} >= {p}", alias(name)));
        }
    }
    let last_seen = alias("last_seen");
    if let Some(before) = q.active_before {
        let p = b.param("Int64", nanos(before));
        having.push(format!("{last_seen} < {p}"));
    }
    // A missing score orders below every score.
    let key = match q.order {
        SessionOrder::LastSeen => last_seen,
        SessionOrder::Events => alias("events"),
        SessionOrder::CredentialAttempts => alias("credential_attempts"),
        SessionOrder::Commands => alias("commands"),
        SessionOrder::Novelty => format!("ifNull({}, -inf)", alias("max_novelty")),
    };
    let direction = if q.ascending { "ASC" } else { "DESC" };
    if let Some(c) = &q.after {
        let value = match c.key {
            SessionKey::Time(t) => b.param("Int64", nanos(t)),
            SessionKey::Count(n) => b.param("UInt64", n.to_string()),
            // By its bits: a decimal text need not come back as the same number.
            SessionKey::Score(Some(s)) => {
                let bits = b.param("UInt64", s.to_bits().to_string());
                format!("reinterpretAsFloat64({bits})")
            }
            SessionKey::Score(None) => "-inf".to_owned(),
        };
        let session = b.string(&c.session_id);
        let decoy = b.string(&c.decoy_id);
        let source = b.param("IPv6", c.source_ip.clone());
        let past = if q.ascending { ">" } else { "<" };
        having.push(format!(
            "({key} {past} {value} OR ({key} = {value} AND (d0, d1, d2) > \
             ({session}, {decoy}, {source})))"
        ));
    }
    let having = if having.is_empty() {
        String::new()
    } else {
        format!(" HAVING {}", having.join(" AND "))
    };
    let text = format!(
        "SELECT {} FROM {} WHERE {}{}{having} ORDER BY {key} {direction}, d0 ASC, d1 ASC, d2 ASC \
         LIMIT {}",
        select.join(", "),
        ident(&spec.table(events_table)),
        wh.join(" AND "),
        group_clause(rq.group_by.len()),
        u64::from(q.limit).saturating_add(1)
    );
    b.finish(text)
}

/// Nanoseconds since the epoch, as `Builder::ts` writes them.
fn nanos(t: Timestamp) -> String {
    i64::try_from(t.unix_nanos())
        .unwrap_or(i64::MAX)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::QueryLimits;
    use crate::events::query::{Filter, validate_filter};

    #[test]
    fn escapes() {
        assert_eq!(escape_param("a\\b\tc\nd\0e'f"), "a\\\\b\\tc\\nd\\0e'f");
        assert_eq!(escape_like("50%_a\\"), "50\\%\\_a\\\\");
        assert_eq!(ident("events"), "`events`");
        assert_eq!(ident("x`; DROP"), "`__invalid_identifier__`");
    }

    #[test]
    fn values_never_reach_the_text() {
        let hostile = "x'); DROP TABLE events; --{p0:String}`\\";
        let f = Filter::and([
            Filter::eq("user_name", hostile),
            Filter::text(hostile),
            Filter::Contains {
                column: "url_original".into(),
                value: hostile.into(),
                case_insensitive: true,
            },
        ]);
        let rf = validate_filter(&f, &QueryLimits::default()).unwrap();
        let mut b = Builder::new();
        let e = filter_expr(&mut b, &rf);
        let sql = b.finish(e);
        assert!(!sql.text.contains("DROP"));
        assert!(!sql.text.contains('\''));
        assert_eq!(sql.params.len(), 3);
        assert!(sql.text.contains("{p0:String}"));
    }

    #[test]
    fn nullable_guard() {
        let rf =
            validate_filter(&Filter::eq("source_domain", "x"), &QueryLimits::default()).unwrap();
        let mut b = Builder::new();
        let e = filter_expr(&mut b, &rf);
        assert_eq!(
            e,
            "(isNotNull(`source_domain`) AND `source_domain` = {p0:String})"
        );
    }
}
