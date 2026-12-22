//! ClickHouse DDL, generated from the column registry (itself generated from
//! `rsh_core::event::columns()`) and the roll-up specifications, so the table cannot drift from
//! the event type. `tests/ddl_fresh.rs` fails when `deploy/dev/init/clickhouse/*.sql` differs
//! from what this module generates; `RSH_UPDATE_SQL=1` rewrites it.
//!
//! Design choices (justified in the crate README):
//!
//! * `ReplacingMergeTree` ordered by `(timestamp, store_event_key)`: re-delivered events
//!   collapse on merge and read as one with `FINAL`; the time-first key gives partition and
//!   granule pruning on every query (they are all time-bounded) and read-in-order for "newest
//!   first" pages and the live feed.
//! * Daily partitions: day-granular TTL drops and tier moves; inserts touch one or two
//!   partitions; 13 months is about 400 partitions.
//! * Bloom-filter skip indexes on the identifiers analysts pivot on (session, transaction,
//!   source, decoy, actor, user, hashes, fingerprints), an n-gram index on the full-text
//!   haystack, min-max on severity and novelty.
//! * No projections: queries read with `FINAL`, which cannot use projections.
//! * Roll-ups in `AggregatingMergeTree` tables fed by materialised views.

use std::fmt::Write as _;

use rsh_core::event::ColumnType;
use sha2::{Digest, Sha256};

use crate::events::columns::{ColumnInfo, ColumnOrigin, ColumnRef, KEY_COLUMN, TEXT_COLUMN};
use crate::events::rollup::{
    Bucket, DimSource, DimType, MetricKind, Rollup, RollupSpec, RowFilter,
};
use crate::events::sql::ident;
use crate::retention::RetentionPolicy;

/// Version of the events schema layout (bumped when the generated DDL changes shape in a way
/// that `ADD COLUMN IF NOT EXISTS` cannot apply).
pub const EVENTS_SCHEMA_VERSION: u32 = 1;

/// Name of the table recording the applied schema version.
pub const SCHEMA_VERSION_TABLE: &str = "rsh_schema_version";

/// What the DDL is generated for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventsSchemaOptions {
    /// Events table name.
    pub table: String,
    /// Retention periods.
    pub retention: RetentionPolicy,
    /// Storage policy (needed when `retention.events_cold_volume` is set).
    pub storage_policy: Option<String>,
    /// Most uncompressed bytes per granule (memory of merges and reads scales with it).
    pub index_granularity_bytes: u64,
    /// Parts smaller than this are written in the compact format (one file; far less memory
    /// per insert than one stream per column).
    pub min_bytes_for_wide_part: u64,
    /// Rows per block written by merges.
    pub merge_max_block_size: u64,
    /// Merges of at least this many rows use the vertical algorithm (key columns first, then
    /// one column at a time). A horizontal merge into a wide part opens every column stream at
    /// once (about 200 here, each with its own compression buffers): one merge of 75 000 events
    /// peaked at about 610 MiB and failed in a 1 GB server, the same merge done vertically
    /// peaked at 37 MiB (ClickHouse 26.8, measured by the integration test). Compact parts are
    /// always merged horizontally; this only concerns merges that produce wide parts.
    pub vertical_merge_min_rows: u64,
}

impl Default for EventsSchemaOptions {
    fn default() -> Self {
        Self {
            table: "events".into(),
            retention: RetentionPolicy::default(),
            storage_policy: None,
            index_granularity_bytes: 2 * 1024 * 1024,
            min_bytes_for_wide_part: 128 * 1024 * 1024,
            merge_max_block_size: 2048,
            vertical_merge_min_rows: 0,
        }
    }
}

/// One DDL statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdlStatement {
    /// Short label (`events.table`, `rollup.events_hourly.mv`…).
    pub label: String,
    /// Statement, without a trailing semicolon.
    pub sql: String,
}

fn sql_string(s: &str) -> String {
    // Only ever called with our own constants (descriptions, dataset names); escape anyway.
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// ClickHouse type of a registry column.
pub fn column_type(c: &ColumnInfo) -> String {
    let base = match c.ty {
        ColumnType::String | ColumnType::Json => "String",
        ColumnType::UInt16 => "UInt16",
        ColumnType::UInt32 => "UInt32",
        ColumnType::UInt64 => "UInt64",
        ColumnType::Int64 => "Int64",
        ColumnType::Float64 => "Float64",
        ColumnType::Bool => "Bool",
        ColumnType::Timestamp => "DateTime64(9, 'UTC')",
        ColumnType::Ip => "IPv6",
        ColumnType::StringArray => {
            return if c.low_cardinality {
                "Array(LowCardinality(String))".into()
            } else {
                "Array(String)".into()
            };
        }
    };
    let t = if c.nullable {
        format!("Nullable({base})")
    } else {
        base.to_owned()
    };
    if c.low_cardinality && matches!(c.ty, ColumnType::String) {
        format!("LowCardinality({t})")
    } else {
        t
    }
}

fn codec(c: &ColumnInfo) -> &'static str {
    match (c.ty, c.low_cardinality) {
        (ColumnType::Timestamp, _) => "CODEC(Delta(8), ZSTD(1))",
        (ColumnType::Json, _) => "CODEC(ZSTD(3))",
        (ColumnType::String, true) => "",
        _ => "CODEC(ZSTD(1))",
    }
}

fn column_def(c: &ColumnInfo) -> String {
    let codec = codec(c);
    let mut s = format!("{} {}", ident(c.name), column_type(c));
    if !codec.is_empty() {
        s.push(' ');
        s.push_str(codec);
    }
    let _ = write!(s, " COMMENT {}", sql_string(c.description));
    s
}

/// Skip indexes: `(name, expression, type)`.
pub const SKIP_INDEXES: &[(&str, &str, &str)] = &[
    ("idx_key", KEY_COLUMN, "bloom_filter(0.001)"),
    ("idx_session", "rshoney_session_id", "bloom_filter(0.001)"),
    (
        "idx_transaction",
        "rshoney_transaction_id",
        "bloom_filter(0.001)",
    ),
    ("idx_source_ip", "source_ip", "bloom_filter(0.01)"),
    ("idx_destination_ip", "destination_ip", "bloom_filter(0.01)"),
    ("idx_related_ip", "related_ip", "bloom_filter(0.01)"),
    ("idx_decoy", "rshoney_decoy_id", "bloom_filter(0.01)"),
    ("idx_actor", "rshoney_actor_id", "bloom_filter(0.01)"),
    ("idx_user", "user_name", "bloom_filter(0.01)"),
    ("idx_related_hash", "related_hash", "bloom_filter(0.01)"),
    ("idx_file_sha256", "file_hash_sha256", "bloom_filter(0.01)"),
    ("idx_ja4", "tls_client_ja4", "bloom_filter(0.01)"),
    ("idx_hassh", "rshoney_ssh_hassh", "bloom_filter(0.01)"),
    ("idx_vuln", "rshoney_attribution_vuln", "bloom_filter(0.01)"),
    ("idx_alert", "rshoney_alert_id", "bloom_filter(0.01)"),
    (
        "idx_honeytoken",
        "rshoney_honeytoken_id",
        "bloom_filter(0.01)",
    ),
    ("idx_severity", "event_severity", "minmax"),
    ("idx_novelty", "rshoney_novelty", "minmax"),
    ("idx_text", TEXT_COLUMN, "ngrambf_v1(4, 32768, 3, 0)"),
];

/// What one rule of a table's TTL does once its age is reached.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TtlAction {
    /// The rows are deleted.
    Delete,
    /// The rows move to a volume.
    Move(String),
}

/// One rule of a table's TTL, as generated or as read back from the server.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TtlRule {
    /// Age in days.
    pub days: u32,
    /// What happens.
    pub action: TtlAction,
    /// Restricted to the rows where this column has this value.
    pub only: Option<(String, String)>,
}

impl std::fmt::Display for TtlRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.action {
            TtlAction::Delete => write!(f, "delete after {} days", self.days)?,
            TtlAction::Move(v) => write!(f, "move to volume {v} after {} days", self.days)?,
        }
        if let Some((c, v)) = &self.only {
            write!(f, " where {c} = {v}")?;
        }
        Ok(())
    }
}

/// The events table's TTL rules of `r`. Without `delete_events`, no rule deletes event rows.
pub fn events_ttl_rules(r: &RetentionPolicy, delete_events: bool) -> Vec<TtlRule> {
    let mut rules = Vec::new();
    if delete_events {
        rules.push(TtlRule {
            days: r.credentials_days,
            action: TtlAction::Delete,
            only: Some(("event_dataset".into(), "rshoney.credential".into())),
        });
        if let Some(d) = r.internal_events_days {
            rules.push(TtlRule {
                days: d,
                action: TtlAction::Delete,
                only: Some(("rshoney_decoy_exposure".into(), "internal".into())),
            });
        }
    }
    if let Some(v) = &r.events_cold_volume {
        rules.push(TtlRule {
            days: r.events_hot_days,
            action: TtlAction::Move(v.clone()),
            only: None,
        });
    }
    if delete_events {
        rules.push(TtlRule {
            days: r.events_total_days,
            action: TtlAction::Delete,
            only: None,
        });
    }
    rules
}

fn rule_sql(age_of: &str, rule: &TtlRule) -> String {
    let mut s = format!("{age_of} + INTERVAL {} DAY", rule.days);
    match &rule.action {
        TtlAction::Delete => s.push_str(" DELETE"),
        TtlAction::Move(v) => {
            let _ = write!(s, " TO VOLUME {}", sql_string(v));
        }
    }
    if let Some((column, value)) = &rule.only {
        let _ = write!(s, " WHERE `{column}` = {}", sql_string(value));
    }
    s
}

fn ttl_clause(table_retention: &RetentionPolicy) -> String {
    let rules = events_ttl_rules(table_retention, true);
    let ts = "toDateTime(`timestamp`)";
    let rendered: Vec<String> = rules.iter().map(|r| rule_sql(ts, r)).collect();
    rendered.join(",\n    ")
}

/// The `ALTER TABLE` that puts the events table's TTL of `o` in place, `None` when there is no
/// rule left and the table's TTL is to be removed.
pub(crate) fn events_ttl_statement(
    o: &EventsSchemaOptions,
    delete_events: bool,
) -> Option<DdlStatement> {
    let ts = "toDateTime(`timestamp`)";
    let rules: Vec<String> = events_ttl_rules(&o.retention, delete_events)
        .iter()
        .map(|r| rule_sql(ts, r))
        .collect();
    (!rules.is_empty()).then(|| DdlStatement {
        label: "events.ttl".into(),
        sql: format!(
            "ALTER TABLE {} MODIFY TTL {}",
            ident(&o.table),
            rules.join(", ")
        ),
    })
}

/// The position of `needle` in `s` outside quoted text (`'…'` and `` `…` ``).
fn find_unquoted(s: &str, needle: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if s.get(i..).is_some_and(|rest| rest.starts_with(needle)) {
                    return Some(i);
                }
                if c == '\'' || c == '`' {
                    quote = Some(c);
                }
            }
        }
    }
    None
}

/// Splits at the commas that are outside brackets and quotes.
fn top_level_parts(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut from) = (0u32, 0usize);
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '`' => quote = Some(c),
                '(' => depth = depth.saturating_add(1),
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    parts.push(s.get(from..i).unwrap_or_default());
                    from = i.saturating_add(1);
                }
                _ => {}
            },
        }
    }
    parts.push(s.get(from..).unwrap_or_default());
    parts
}

fn leading_number(s: &str) -> Option<u32> {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The text between the first pair of single quotes of `s`.
fn quoted(s: &str) -> Option<String> {
    let rest = s.split_once('\'')?.1;
    Some(rest.split_once('\'')?.0.to_owned())
}

fn parse_rule(text: &str) -> Option<TtlRule> {
    let days = match text.split_once("toIntervalDay(") {
        Some((_, rest)) => leading_number(rest)?,
        None => {
            let rest = text.split_once("INTERVAL ")?.1;
            let n = leading_number(rest)?;
            if !rest
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .starts_with(" DAY")
            {
                return None;
            }
            n
        }
    };
    let (head, only) = match find_unquoted(text, " WHERE ") {
        Some(i) => {
            let condition = text.get(i.saturating_add(7)..)?;
            let (column, value) = condition.split_once('=')?;
            let column = column.trim_matches(|c: char| c.is_whitespace() || "`()".contains(c));
            (text.get(..i)?, Some((column.to_owned(), quoted(value)?)))
        }
        None => (text, None),
    };
    let action = match find_unquoted(head, " TO VOLUME ") {
        Some(i) => TtlAction::Move(quoted(head.get(i..)?)?),
        None if find_unquoted(head, " TO DISK ").is_some() => return None,
        None => TtlAction::Delete,
    };
    Some(TtlRule { days, action, only })
}

/// The TTL rules of a table's `create_table_query`, as ClickHouse gives it back; empty when the
/// table has none.
pub fn parse_table_ttl(create_query: &str) -> Result<Vec<TtlRule>, String> {
    let flat = create_query.replace(['\n', '\r', '\t'], " ");
    let Some(at) = find_unquoted(&flat, " TTL ") else {
        return Ok(Vec::new());
    };
    let mut section = flat.get(at.saturating_add(5)..).unwrap_or_default();
    for end in [" SETTINGS ", " COMMENT "] {
        if let Some(i) = find_unquoted(section, end) {
            section = section.get(..i).unwrap_or_default();
        }
    }
    top_level_parts(section)
        .into_iter()
        .map(|rule| {
            parse_rule(rule).ok_or_else(|| format!("unreadable TTL rule `{}`", rule.trim()))
        })
        .collect()
}

/// The condition on `system.parts` under which a part is not dated by `rules`, which is not
/// empty. A part records the expiry of its newest row under the unconditional delete rule, and
/// the expressions of the conditional and tier rules it was dated by.
pub(crate) fn stale_part_condition(rules: &[TtlRule]) -> String {
    // The newest row: `max_time` for a `DateTime` key, `max_date` for a `Date` one.
    let newest = "greatest(`max_time`, toDateTime(`max_date`))";
    let unconditional = rules
        .iter()
        .find(|r| r.action == TtlAction::Delete && r.only.is_none());
    let main = match unconditional {
        // An hour of daylight saving between the two computations is no difference.
        Some(rule) => format!(
            "abs(toInt64(toUnixTimestamp(`delete_ttl_info_max`)) \
             - toInt64(toUnixTimestamp({newest} + INTERVAL {} DAY))) > 7200",
            rule.days
        ),
        None => "toUnixTimestamp(`delete_ttl_info_max`) != 0".to_owned(),
    };
    let expected = |of: fn(&TtlRule) -> bool| {
        let mut days: Vec<u32> = rules.iter().filter(|r| of(r)).map(|r| r.days).collect();
        days.sort_unstable();
        days.dedup();
        let list: Vec<String> = days.iter().map(u32::to_string).collect();
        format!("CAST([{}], 'Array(UInt32)')", list.join(", "))
    };
    let recorded = |column: &str| {
        format!(
            "arraySort(arrayDistinct(arrayMap(e -> toUInt32OrZero(\
             extract(e, 'toIntervalDay\\\\(([0-9]+)\\\\)')), `{column}`)))"
        )
    };
    format!(
        "{main} OR {} != {} OR {} != {}",
        recorded("rows_where_ttl_info.expression"),
        expected(|r| r.action == TtlAction::Delete && r.only.is_some()),
        recorded("move_ttl_info.expression"),
        expected(|r| matches!(r.action, TtlAction::Move(_))),
    )
}

/// How `found` differs from `expected`, as sentences about `table`.
pub(crate) fn ttl_differences(table: &str, expected: &[TtlRule], found: &[TtlRule]) -> Vec<String> {
    let mut out = Vec::new();
    for rule in expected.iter().filter(|r| !found.contains(r)) {
        out.push(format!("{table}: the store has no rule to {rule}"));
    }
    for rule in found.iter().filter(|r| !expected.contains(r)) {
        out.push(format!(
            "{table}: the store would {rule}, which the settings do not say"
        ));
    }
    out
}

/// Memory-related table settings that `ALTER TABLE … MODIFY SETTING` can change on an existing
/// table (applied on every [`events_ddl`] run, so tables created by an older build follow).
fn mutable_settings(o: &EventsSchemaOptions) -> Vec<String> {
    vec![
        format!("min_bytes_for_wide_part = {}", o.min_bytes_for_wide_part),
        format!("merge_max_block_size = {}", o.merge_max_block_size),
        format!(
            "vertical_merge_algorithm_min_rows_to_activate = {}",
            o.vertical_merge_min_rows
        ),
    ]
}

fn events_table(o: &EventsSchemaOptions) -> String {
    let mut s = format!("CREATE TABLE IF NOT EXISTS {}\n(\n", ident(&o.table));
    let cols: Vec<String> = ColumnRef::all().map(|c| column_def(c.info())).collect();
    for c in &cols {
        let _ = writeln!(s, "    {c},");
    }
    for (i, (name, expr, ty)) in SKIP_INDEXES.iter().enumerate() {
        let comma = if i + 1 == SKIP_INDEXES.len() { "" } else { "," };
        let _ = writeln!(
            s,
            "    INDEX {name} {} TYPE {ty} GRANULARITY 1{comma}",
            ident(expr)
        );
    }
    s.push_str(")\nENGINE = ReplacingMergeTree\n");
    s.push_str("PARTITION BY toDate(`timestamp`)\n");
    let _ = writeln!(s, "ORDER BY (`timestamp`, {})", ident(KEY_COLUMN));
    let _ = writeln!(s, "TTL {}", ttl_clause(&o.retention));
    let mut settings = vec![
        "index_granularity = 8192".to_string(),
        // Rows are wide (the event document dominates): cap granules by bytes so that a merge
        // reading many parts at once stays within a small memory budget.
        format!("index_granularity_bytes = {}", o.index_granularity_bytes),
    ];
    settings.extend(mutable_settings(o));
    settings.extend([
        "non_replicated_deduplication_window = 1000".to_string(),
        "merge_with_ttl_timeout = 14400".to_string(),
    ]);
    if let Some(p) = &o.storage_policy {
        settings.push(format!("storage_policy = {}", sql_string(p)));
    }
    let _ = write!(s, "SETTINGS {}", settings.join(", "));
    let _ = write!(
        s,
        "\nCOMMENT {}",
        sql_string(
            "RSHoney events: rsh-core flat projection plus store columns (generated by rsh-store)"
        )
    );
    s
}

fn uniq_arg_type(column: &str) -> String {
    ColumnRef::by_name(column).map_or_else(
        || "Nullable(String)".into(),
        |c| {
            let info = c.info();
            // uniq over a LowCardinality column would carry that wrapper into the state type.
            let plain = ColumnInfo {
                low_cardinality: false,
                ..*info
            };
            column_type(&plain)
        },
    )
}

fn metric_type(kind: MetricKind) -> String {
    match kind {
        MetricKind::Count | MetricKind::CountIfDataset(_) | MetricKind::CountIfNotEmpty(_) => {
            "SimpleAggregateFunction(sum, UInt64)".into()
        }
        MetricKind::Uniq(c) => format!("AggregateFunction(uniq, {})", uniq_arg_type(c)),
        MetricKind::FirstSeen => "SimpleAggregateFunction(min, DateTime64(9, 'UTC'))".into(),
        MetricKind::LastSeen => "SimpleAggregateFunction(max, DateTime64(9, 'UTC'))".into(),
        MetricKind::MaxFloat(_) => "SimpleAggregateFunction(max, Nullable(Float64))".into(),
    }
}

fn dim_type(t: DimType) -> &'static str {
    match t {
        DimType::Text => "String",
        DimType::LowCard => "LowCardinality(String)",
        DimType::Ip => "IPv6",
    }
}

fn bucket_type(b: Bucket) -> &'static str {
    match b {
        Bucket::Hour => "DateTime('UTC')",
        Bucket::Day => "Date",
    }
}

fn rollup_table(spec: &RollupSpec, events_table: &str, r: &RetentionPolicy) -> String {
    let mut s = format!(
        "CREATE TABLE IF NOT EXISTS {}\n(\n",
        ident(&spec.table(events_table))
    );
    let _ = writeln!(s, "    `bucket` {},", bucket_type(spec.bucket));
    for d in spec.dims {
        let _ = writeln!(s, "    {} {},", ident(d.name), dim_type(d.ty));
    }
    for (i, m) in spec.metrics.iter().enumerate() {
        let comma = if i + 1 == spec.metrics.len() { "" } else { "," };
        let _ = writeln!(s, "    {} {}{comma}", ident(m.name), metric_type(m.kind));
    }
    s.push_str(")\nENGINE = AggregatingMergeTree\n");
    s.push_str("PARTITION BY toYYYYMM(`bucket`)\n");
    let mut key = vec!["`bucket`".to_string()];
    key.extend(spec.dims.iter().map(|d| ident(d.name)));
    let _ = writeln!(s, "ORDER BY ({})", key.join(", "));
    if let Some(days) = spec.retention.days(r) {
        let _ = writeln!(s, "TTL `bucket` + INTERVAL {days} DAY DELETE");
    }
    s.push_str("SETTINGS index_granularity = 8192, non_replicated_deduplication_window = 1000");
    s
}

fn dim_expr(d: &crate::events::rollup::DimSpec) -> String {
    match (d.source, d.ty) {
        (DimSource::Column(c), DimType::Ip) => format!("ifNull({}, toIPv6('::'))", ident(c)),
        (DimSource::Column(c), _) => format!("ifNull(toString({}), '')", ident(c)),
        (DimSource::ArrayJoin(_), _) => "`__aj`".into(),
    }
}

fn metric_expr(kind: MetricKind) -> String {
    match kind {
        MetricKind::Count => "count()".into(),
        MetricKind::CountIfDataset(d) => {
            format!("countIf(`event_dataset` = {})", sql_string(d))
        }
        MetricKind::CountIfNotEmpty(c) => format!("countIf(notEmpty({}))", ident(c)),
        MetricKind::Uniq(c) => format!("uniqState({})", ident(c)),
        MetricKind::FirstSeen => "min(`timestamp`)".into(),
        MetricKind::LastSeen => "max(`timestamp`)".into(),
        MetricKind::MaxFloat(c) => format!("max({})", ident(c)),
    }
}

/// The `SELECT` that feeds a roll-up from `source` (the events table, optionally with
/// `FINAL`), with an optional extra `WHERE` condition. Used by the materialised view and by
/// the down-sampling job's rebuild.
pub fn rollup_select(spec: &RollupSpec, source: &str, extra_where: Option<&str>) -> String {
    let bucket = match spec.bucket {
        Bucket::Hour => "toDateTime(toStartOfHour(`timestamp`), 'UTC')",
        Bucket::Day => "toDate(`timestamp`)",
    };
    let mut cols = vec![format!("{bucket} AS `bucket`")];
    for d in spec.dims {
        cols.push(format!("{} AS {}", dim_expr(d), ident(d.name)));
    }
    for m in spec.metrics {
        cols.push(format!("{} AS {}", metric_expr(m.kind), ident(m.name)));
    }
    let mut s = format!("SELECT {} FROM {source}", cols.join(", "));
    if let Some(DimSource::ArrayJoin(c)) = spec
        .dims
        .iter()
        .map(|d| d.source)
        .find(|s| matches!(s, DimSource::ArrayJoin(_)))
    {
        let _ = write!(s, " ARRAY JOIN {} AS `__aj`", ident(c));
    }
    let mut wh: Vec<String> = Vec::new();
    match spec.filter {
        RowFilter::All => {}
        RowFilter::Dataset(d) => wh.push(format!("`event_dataset` = {}", sql_string(d))),
        RowFilter::NotNull(c) => wh.push(format!("isNotNull({})", ident(c))),
    }
    if let Some(e) = extra_where {
        wh.push(e.to_owned());
    }
    if !wh.is_empty() {
        let _ = write!(s, " WHERE {}", wh.join(" AND "));
    }
    let mut group = vec!["`bucket`".to_string()];
    group.extend(spec.dims.iter().map(|d| ident(d.name)));
    let _ = write!(s, " GROUP BY {}", group.join(", "));
    s
}

/// Name of a roll-up's materialised view.
pub fn rollup_view(spec: &RollupSpec, events_table: &str) -> String {
    format!("{}_mv", spec.table(events_table))
}

fn rollup_mv(spec: &RollupSpec, events_table: &str) -> String {
    format!(
        "CREATE MATERIALIZED VIEW IF NOT EXISTS {} TO {} AS\n{}",
        ident(&rollup_view(spec, events_table)),
        ident(&spec.table(events_table)),
        rollup_select(spec, &ident(events_table), None)
    )
}

fn version_table() -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {}\n(\n    `component` String,\n    `version` UInt32,\n    \
         `checksum` String,\n    `applied_at` DateTime64(3, 'UTC') DEFAULT now64(3)\n)\n\
         ENGINE = ReplacingMergeTree(`applied_at`)\nORDER BY `component`",
        ident(SCHEMA_VERSION_TABLE)
    )
}

/// The statements that create the schema, in order. Idempotent: `IF NOT EXISTS` everywhere,
/// and every column and index is also added with `ADD … IF NOT EXISTS` so that re-applying the
/// file to an older table brings it up to date (columns are append-only).
pub fn events_ddl(o: &EventsSchemaOptions) -> Vec<DdlStatement> {
    let mut out = vec![
        DdlStatement {
            label: "schema_version.table".into(),
            sql: version_table(),
        },
        DdlStatement {
            label: "events.table".into(),
            sql: events_table(o),
        },
        DdlStatement {
            label: "events.settings".into(),
            sql: format!(
                "ALTER TABLE {} MODIFY SETTING {}",
                ident(&o.table),
                mutable_settings(o).join(", ")
            ),
        },
    ];
    let mut prev: Option<&'static str> = None;
    for c in ColumnRef::all() {
        let info = c.info();
        let after = prev.map_or_else(String::new, |p| format!(" AFTER {}", ident(p)));
        out.push(DdlStatement {
            label: format!("events.column.{}", info.name),
            sql: format!(
                "ALTER TABLE {} ADD COLUMN IF NOT EXISTS {}{after}",
                ident(&o.table),
                column_def(info)
            ),
        });
        prev = Some(info.name);
    }
    for (name, expr, ty) in SKIP_INDEXES {
        out.push(DdlStatement {
            label: format!("events.index.{name}"),
            sql: format!(
                "ALTER TABLE {} ADD INDEX IF NOT EXISTS {name} {} TYPE {ty} GRANULARITY 1",
                ident(&o.table),
                ident(expr)
            ),
        });
    }
    for r in Rollup::ALL {
        let spec = r.spec();
        out.push(DdlStatement {
            label: format!("rollup.{}.table", spec.suffix),
            sql: rollup_table(spec, &o.table, &o.retention),
        });
        out.push(DdlStatement {
            label: format!("rollup.{}.mv", spec.suffix),
            sql: rollup_mv(spec, &o.table),
        });
    }
    out
}

/// Statements that bring TTL clauses of existing tables in line with `retention` (applied by
/// [`crate::events::ClickHouseEventStore::ensure_schema`] with `materialize_ttl_after_modify
/// = 0`, so existing parts are not rewritten at once).
pub fn ttl_statements(o: &EventsSchemaOptions) -> Vec<DdlStatement> {
    let mut out: Vec<DdlStatement> = events_ttl_statement(o, true).into_iter().collect();
    out.extend(rollup_ttl_statements(o));
    out
}

/// The roll-up part of [`ttl_statements`].
pub(crate) fn rollup_ttl_statements(o: &EventsSchemaOptions) -> Vec<DdlStatement> {
    let mut out = Vec::new();
    for r in Rollup::ALL {
        let spec = r.spec();
        let sql = match spec.retention.days(&o.retention) {
            Some(days) => format!(
                "ALTER TABLE {} MODIFY TTL `bucket` + INTERVAL {days} DAY DELETE",
                ident(&spec.table(&o.table))
            ),
            None => format!("ALTER TABLE {} REMOVE TTL", ident(&spec.table(&o.table))),
        };
        out.push(DdlStatement {
            label: rollup_ttl_label(spec),
            sql,
        });
    }
    out
}

fn rollup_ttl_label(spec: &RollupSpec) -> String {
    format!("rollup.{}.ttl", spec.suffix)
}

/// The table of a [`ttl_statements`] entry that removes a TTL, `None` when the entry sets one.
/// Removing the TTL of a table that has none is an error on the server.
pub(crate) fn removed_ttl_table(o: &EventsSchemaOptions, st: &DdlStatement) -> Option<String> {
    Rollup::ALL
        .into_iter()
        .map(Rollup::spec)
        .find(|spec| {
            spec.retention.days(&o.retention).is_none() && rollup_ttl_label(spec) == st.label
        })
        .map(|spec| spec.table(&o.table))
}

/// SHA-256 over the generated statements: identifies the schema in `rsh_schema_version`.
pub fn ddl_checksum(stmts: &[DdlStatement]) -> String {
    let mut h = Sha256::new();
    for s in stmts {
        h.update(s.sql.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}

/// Statement that records the version of the schema built around the events table
/// `component` (idempotent: the table keeps the latest row per component).
pub fn version_insert(component: &str, checksum: &str) -> String {
    format!(
        "INSERT INTO {} (`component`, `version`, `checksum`) VALUES ({}, {EVENTS_SCHEMA_VERSION}, {})",
        ident(SCHEMA_VERSION_TABLE),
        sql_string(component),
        sql_string(checksum)
    )
}

/// The contents of `deploy/dev/init/clickhouse/0001_events.sql`.
pub fn render_init_sql(o: &EventsSchemaOptions) -> String {
    let stmts = events_ddl(o);
    let checksum = ddl_checksum(&stmts);
    let mut s = String::new();
    s.push_str(
        "-- GENERATED by rsh-store (crates/rsh-store/src/events/schema.rs). DO NOT EDIT.\n\
         -- Regenerate: cd crates/rsh-store && RSH_UPDATE_SQL=1 cargo test --test ddl_fresh\n\
         --\n\
         -- RSHoney events store: the events table (rsh-core flat projection plus store columns),\n\
         -- roll-up tables and their materialised views. Idempotent: safe to re-apply\n\
         -- (`just dev-migrate`). Retention (docs/06 §8) as TTL clauses with the default periods.\n",
    );
    let _ = writeln!(
        s,
        "-- Schema version {EVENTS_SCHEMA_VERSION}, checksum {checksum}"
    );
    for st in &stmts {
        let _ = write!(s, "\n-- {}\n{};\n", st.label, st.sql);
    }
    let _ = write!(
        s,
        "\n-- schema_version.record\n{};\n",
        version_insert(&o.table, &checksum)
    );
    s
}

/// Columns of the events table in insert order, with whether the store fills them.
pub fn insert_columns() -> Vec<(&'static str, ColumnOrigin)> {
    ColumnRef::all()
        .map(|c| (c.name(), c.info().origin))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types() {
        let c = |n: &str| *ColumnRef::by_name(n).unwrap().info();
        assert_eq!(column_type(&c("timestamp")), "DateTime64(9, 'UTC')");
        assert_eq!(column_type(&c("source_ip")), "Nullable(IPv6)");
        assert_eq!(column_type(&c("event_dataset")), "LowCardinality(String)");
        assert_eq!(
            column_type(&c("event_action")),
            "LowCardinality(Nullable(String))"
        );
        assert_eq!(
            column_type(&c("event_category")),
            "Array(LowCardinality(String))"
        );
        assert_eq!(column_type(&c("related_ip")), "Array(String)");
        assert_eq!(column_type(&c("source_port")), "Nullable(UInt16)");
        assert_eq!(column_type(&c("event_json")), "String");
        assert_eq!(column_type(&c(KEY_COLUMN)), "String");
    }

    #[test]
    fn ddl_is_deterministic_and_covers_every_column() {
        let o = EventsSchemaOptions::default();
        let a = render_init_sql(&o);
        let b = render_init_sql(&o);
        assert_eq!(a, b);
        for c in ColumnRef::all() {
            assert!(a.contains(&format!("`{}` ", c.name())), "{}", c.name());
        }
        assert!(a.contains("INTERVAL 90 DAY DELETE WHERE `event_dataset` = 'rshoney.credential'"));
        assert!(a.contains("INTERVAL 395 DAY DELETE"));
        assert!(!a.contains("TO VOLUME"));
    }

    #[test]
    fn tiering_and_internal_retention_are_parameters() {
        let o = EventsSchemaOptions {
            retention: RetentionPolicy {
                events_cold_volume: Some("cold".into()),
                internal_events_days: Some(30),
                ..Default::default()
            },
            storage_policy: Some("tiered".into()),
            ..Default::default()
        };
        let sql = render_init_sql(&o);
        assert!(sql.contains("INTERVAL 90 DAY TO VOLUME 'cold'"));
        assert!(sql.contains("INTERVAL 30 DAY DELETE WHERE `rshoney_decoy_exposure` = 'internal'"));
        assert!(sql.contains("storage_policy = 'tiered'"));
    }

    #[test]
    fn a_table_ttl_is_read_as_the_server_writes_it() {
        // The shape ClickHouse 26.8 gives back: intervals as functions, `DELETE` left out,
        // and the word TTL in a column comment (with an escaped quote) before the clause.
        let create = "CREATE TABLE rsh.e (`a` UInt16 COMMENT 'Client SYN: TTL or hop limit, don\\'t.') \
            ENGINE = ReplacingMergeTree ORDER BY a TTL toDateTime(timestamp) + toIntervalDay(60) \
            WHERE event_dataset = 'rshoney.credential', toDateTime(timestamp) + toIntervalDay(90) \
            TO VOLUME 'cold', toDateTime(timestamp) + toIntervalDay(395) SETTINGS index_granularity = 8192";
        let policy = RetentionPolicy {
            credentials_days: 60,
            events_cold_volume: Some("cold".into()),
            ..RetentionPolicy::default()
        };
        let read = parse_table_ttl(create).unwrap();
        assert_eq!(read, events_ttl_rules(&policy, true));
        assert!(ttl_differences("e", &events_ttl_rules(&policy, true), &read).is_empty());
        assert_eq!(
            ttl_differences("e", &events_ttl_rules(&policy, false), &read).len(),
            2,
            "both delete rules are beyond what a hold allows"
        );
        assert!(
            parse_table_ttl("CREATE TABLE t (`a` UInt8 COMMENT ' TTL ') ENGINE = Log")
                .unwrap()
                .is_empty()
        );
        assert!(parse_table_ttl("CREATE TABLE t TTL a + toIntervalMonth(1)").is_err());
        // What this module writes reads back.
        let rendered = format!("x TTL {} SETTINGS y = 1", ttl_clause(&policy));
        assert_eq!(
            parse_table_ttl(&rendered).unwrap(),
            events_ttl_rules(&policy, true)
        );
        for hostile in [
            "",
            " TTL ",
            " TTL ,",
            " TTL '",
            " TTL (((",
            "é TTL é WHERE =",
        ] {
            let _ = parse_table_ttl(hostile);
        }
    }

    #[test]
    fn rollup_select_shapes() {
        let s = rollup_select(Rollup::VulnDaily.spec(), "`events`", None);
        assert!(s.contains("ARRAY JOIN `rshoney_attribution_vuln` AS `__aj`"));
        let s = rollup_select(Rollup::CredentialDaily.spec(), "`events` FINAL", Some("1"));
        assert!(s.contains("WHERE `event_dataset` = 'rshoney.credential' AND 1"));
    }
}
