//! Roll-up tables: pre-aggregated counts for the overview dashboards and for per-source,
//! per-credential, per-user-name and per-vulnerability pages.
//!
//! One [`RollupSpec`] per table drives both the ClickHouse DDL (an `AggregatingMergeTree` fed by
//! a materialised view) and the in-memory double's incremental accumulation, so the two compute
//! the same thing.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::IpAddr;

use rsh_core::Timestamp;
use rsh_core::event::{FlatRow, FlatValue};
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};
use crate::events::columns::{canonical_ip, ip_to_v6};
use crate::events::query::TimeRange;
use crate::retention::RetentionPolicy;

/// The roll-up tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rollup {
    /// Hourly counts by dataset, decoy, profile, protocol, source class, response source and
    /// exposure (overview, fleet health).
    EventsHourly,
    /// Daily activity per source address (address pages, feeds). Personal data: follows the
    /// events' retention and is erased with them.
    SourceDaily,
    /// Daily attempts per service, user name, secret hash and result. Carries the keyed secret
    /// hash, so it follows the credential retention.
    CredentialDaily,
    /// Daily attempts per service, user name, result and honey flag (kept after credentials
    /// expire: "user names kept in aggregate").
    UsernameDaily,
    /// Daily activity per vulnerability, profile and stage (exploit intelligence).
    VulnDaily,
    /// Daily summary of each session: events, credential attempts, commands, exploit
    /// events, highest novelty, first and last event, by session, decoy and source address.
    /// The session lists at scale (one row per session and day, in ClickHouse; see
    /// [`SessionSummary`]). Keyed by address: follows the source roll-up retention and is
    /// erased with the source.
    SessionDaily,
}

impl Rollup {
    /// Every roll-up.
    pub const ALL: [Rollup; 6] = [
        Rollup::EventsHourly,
        Rollup::SourceDaily,
        Rollup::CredentialDaily,
        Rollup::UsernameDaily,
        Rollup::VulnDaily,
        Rollup::SessionDaily,
    ];

    /// The roll-ups keyed by source address (erased with a source).
    pub const BY_SOURCE: [Rollup; 2] = [Rollup::SourceDaily, Rollup::SessionDaily];

    /// Its specification.
    pub fn spec(self) -> &'static RollupSpec {
        match self {
            Rollup::EventsHourly => &EVENTS_HOURLY,
            Rollup::SourceDaily => &SOURCE_DAILY,
            Rollup::CredentialDaily => &CREDENTIAL_DAILY,
            Rollup::UsernameDaily => &USERNAME_DAILY,
            Rollup::VulnDaily => &VULN_DAILY,
            Rollup::SessionDaily => &SESSION_DAILY,
        }
    }
}

/// Bucket width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    /// One hour (`DateTime('UTC')`).
    Hour,
    /// One UTC day (`Date`).
    Day,
}

impl Bucket {
    /// Width in seconds.
    pub fn seconds(self) -> i64 {
        match self {
            Bucket::Hour => 3_600,
            Bucket::Day => 86_400,
        }
    }

    /// Start of the bucket holding `t`, Unix seconds.
    pub fn floor(self, t: Timestamp) -> i64 {
        t.unix_seconds().div_euclid(self.seconds()) * self.seconds()
    }

    /// `[floor(from), ceil(to))` in Unix seconds: whole buckets touched by the range.
    pub fn span(self, r: &TimeRange) -> (i64, i64) {
        let lo = self.floor(r.from);
        let s = self.seconds();
        let to_s = r.to.unix_seconds();
        let exact = r.to.unix_nanos().rem_euclid(1_000_000_000) == 0 && to_s.rem_euclid(s) == 0;
        let hi = if exact {
            to_s
        } else {
            (to_s.div_euclid(s) + 1) * s
        };
        (lo, hi)
    }
}

/// Type of a dimension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DimType {
    /// Text; null becomes `''`.
    Text,
    /// Text with few values (dictionary-encoded); null becomes `''`.
    LowCard,
    /// Address (`IPv6`); null becomes `::`.
    Ip,
}

/// Where a dimension's value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DimSource {
    /// A scalar column of the events table.
    Column(&'static str),
    /// Each element of an array column (one contribution per element).
    ArrayJoin(&'static str),
}

/// One dimension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DimSpec {
    /// Column name in the roll-up table.
    pub name: &'static str,
    /// Source.
    pub source: DimSource,
    /// Type.
    pub ty: DimType,
}

/// How a metric is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricKind {
    /// Rows.
    Count,
    /// Rows of one dataset.
    CountIfDataset(&'static str),
    /// Rows where an array column is not empty.
    CountIfNotEmpty(&'static str),
    /// Distinct non-null values of a column (ClickHouse `uniq`: exact for small sets,
    /// approximate above about 65 000 values).
    Uniq(&'static str),
    /// Earliest `timestamp`.
    FirstSeen,
    /// Latest `timestamp`.
    LastSeen,
    /// Largest non-null value of a float column.
    MaxFloat(&'static str),
}

/// One metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricSpec {
    /// Column name in the roll-up table.
    pub name: &'static str,
    /// Computation.
    pub kind: MetricKind,
}

/// Which rows feed the roll-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowFilter {
    /// Every row.
    All,
    /// Rows of one dataset.
    Dataset(&'static str),
    /// Rows where a column is not null.
    NotNull(&'static str),
}

/// Which retention period applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollupRetention {
    /// `aggregates_days` (no personal data).
    Aggregates,
    /// `credentials_days` (carries secret hashes).
    Credentials,
    /// `source_rollup_days` (keyed by address).
    SourceRollup,
}

impl RollupRetention {
    /// Days, or `None` for "kept".
    pub fn days(self, p: &RetentionPolicy) -> Option<u32> {
        match self {
            RollupRetention::Aggregates => p.aggregates_days,
            RollupRetention::Credentials => Some(p.credentials_days),
            RollupRetention::SourceRollup => Some(p.source_rollup_days),
        }
    }
}

/// A roll-up table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollupSpec {
    /// Which.
    pub rollup: Rollup,
    /// Table name suffix: the table is `<events table>_<suffix>` (so `events_hourly` for the
    /// default events table) and its view `<table>_mv`.
    pub suffix: &'static str,
    /// Bucket width.
    pub bucket: Bucket,
    /// Feeding rows.
    pub filter: RowFilter,
    /// Dimensions, in key order.
    pub dims: &'static [DimSpec],
    /// Metrics.
    pub metrics: &'static [MetricSpec],
    /// Retention.
    pub retention: RollupRetention,
}

const fn dim(name: &'static str, ty: DimType) -> DimSpec {
    DimSpec {
        name,
        source: DimSource::Column(name),
        ty,
    }
}

const fn metric(name: &'static str, kind: MetricKind) -> MetricSpec {
    MetricSpec { name, kind }
}

const FIRST: MetricSpec = metric("first_seen", MetricKind::FirstSeen);
const LAST: MetricSpec = metric("last_seen", MetricKind::LastSeen);

static EVENTS_HOURLY: RollupSpec = RollupSpec {
    rollup: Rollup::EventsHourly,
    suffix: "hourly",
    bucket: Bucket::Hour,
    filter: RowFilter::All,
    dims: &[
        dim("event_dataset", DimType::LowCard),
        dim("rshoney_decoy_id", DimType::Text),
        dim("rshoney_decoy_profile", DimType::LowCard),
        dim("network_protocol", DimType::LowCard),
        dim("rshoney_attribution_source_class", DimType::LowCard),
        dim("rshoney_response_source", DimType::LowCard),
        dim("rshoney_decoy_exposure", DimType::LowCard),
    ],
    metrics: &[
        metric("events", MetricKind::Count),
        metric("sessions", MetricKind::Uniq("rshoney_session_id")),
        metric("sources", MetricKind::Uniq("source_ip")),
        metric("actors", MetricKind::Uniq("rshoney_actor_id")),
        metric("max_novelty", MetricKind::MaxFloat("rshoney_novelty")),
        FIRST,
        LAST,
    ],
    retention: RollupRetention::Aggregates,
};

static SOURCE_DAILY: RollupSpec = RollupSpec {
    rollup: Rollup::SourceDaily,
    suffix: "source_daily",
    bucket: Bucket::Day,
    filter: RowFilter::NotNull("source_ip"),
    dims: &[dim("source_ip", DimType::Ip)],
    metrics: &[
        metric("events", MetricKind::Count),
        metric("sessions", MetricKind::Uniq("rshoney_session_id")),
        metric("decoys", MetricKind::Uniq("rshoney_decoy_id")),
        metric(
            "credential_attempts",
            MetricKind::CountIfDataset("rshoney.credential"),
        ),
        metric(
            "exploit_events",
            MetricKind::CountIfNotEmpty("rshoney_attribution_vuln"),
        ),
        FIRST,
        LAST,
    ],
    retention: RollupRetention::SourceRollup,
};

static CREDENTIAL_DAILY: RollupSpec = RollupSpec {
    rollup: Rollup::CredentialDaily,
    suffix: "credential_daily",
    bucket: Bucket::Day,
    filter: RowFilter::Dataset("rshoney.credential"),
    dims: &[
        dim("rshoney_credential_service", DimType::LowCard),
        dim("user_name", DimType::Text),
        dim("rshoney_credential_secret_hash", DimType::Text),
        dim("rshoney_credential_result", DimType::LowCard),
    ],
    metrics: &[
        metric("attempts", MetricKind::Count),
        metric("sources", MetricKind::Uniq("source_ip")),
        metric("decoys", MetricKind::Uniq("rshoney_decoy_id")),
        FIRST,
        LAST,
    ],
    retention: RollupRetention::Credentials,
};

static USERNAME_DAILY: RollupSpec = RollupSpec {
    rollup: Rollup::UsernameDaily,
    suffix: "username_daily",
    bucket: Bucket::Day,
    filter: RowFilter::Dataset("rshoney.credential"),
    dims: &[
        dim("rshoney_credential_service", DimType::LowCard),
        dim("user_name", DimType::Text),
        dim("rshoney_credential_result", DimType::LowCard),
        dim("rshoney_credential_honey_account", DimType::LowCard),
    ],
    metrics: &[
        metric("attempts", MetricKind::Count),
        metric("sessions", MetricKind::Uniq("rshoney_session_id")),
        metric("decoys", MetricKind::Uniq("rshoney_decoy_id")),
        FIRST,
        LAST,
    ],
    retention: RollupRetention::Aggregates,
};

static VULN_DAILY: RollupSpec = RollupSpec {
    rollup: Rollup::VulnDaily,
    suffix: "vuln_daily",
    bucket: Bucket::Day,
    filter: RowFilter::All,
    dims: &[
        DimSpec {
            name: "vuln",
            source: DimSource::ArrayJoin("rshoney_attribution_vuln"),
            ty: DimType::LowCard,
        },
        dim("rshoney_decoy_profile", DimType::LowCard),
        dim("rshoney_attribution_stage", DimType::LowCard),
    ],
    metrics: &[
        metric("events", MetricKind::Count),
        metric("sources", MetricKind::Uniq("source_ip")),
        metric("sessions", MetricKind::Uniq("rshoney_session_id")),
        FIRST,
        LAST,
    ],
    retention: RollupRetention::Aggregates,
};

static SESSION_DAILY: RollupSpec = RollupSpec {
    rollup: Rollup::SessionDaily,
    suffix: "session_daily",
    bucket: Bucket::Day,
    filter: RowFilter::NotNull("rshoney_session_id"),
    dims: &[
        dim("rshoney_session_id", DimType::Text),
        dim("rshoney_decoy_id", DimType::Text),
        dim("source_ip", DimType::Ip),
    ],
    metrics: &[
        metric("events", MetricKind::Count),
        metric(
            "credential_attempts",
            MetricKind::CountIfDataset("rshoney.credential"),
        ),
        metric("commands", MetricKind::CountIfDataset("rshoney.command")),
        metric("files", MetricKind::CountIfDataset("rshoney.file")),
        metric(
            "exploit_events",
            MetricKind::CountIfNotEmpty("rshoney_attribution_vuln"),
        ),
        metric("max_novelty", MetricKind::MaxFloat("rshoney_novelty")),
        FIRST,
        LAST,
    ],
    retention: RollupRetention::SourceRollup,
};

/// Summary of one session over a time range, read from [`Rollup::SessionDaily`] (ClickHouse
/// at scale; the PostgreSQL session rows stay the detailed record).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SessionSummary {
    /// Session id.
    pub session_id: String,
    /// Decoy.
    pub decoy_id: String,
    /// Source address (canonical text; empty when the events carried none).
    pub source_ip: String,
    /// Events.
    pub events: u64,
    /// Credential attempts.
    pub credential_attempts: u64,
    /// Commands.
    pub commands: u64,
    /// File events.
    pub files: u64,
    /// Events attributed to a vulnerability.
    pub exploit_events: u64,
    /// Highest novelty score.
    pub max_novelty: Option<f64>,
    /// First event.
    pub first_seen: Option<Timestamp>,
    /// Last event.
    pub last_seen: Option<Timestamp>,
}

/// Order of a session summary list (always descending).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionOrder {
    /// Most recent last event first.
    #[default]
    LastSeen,
    /// Most events first.
    Events,
    /// Most credential attempts first.
    CredentialAttempts,
    /// Most commands first.
    Commands,
    /// Highest novelty first.
    Novelty,
}

impl SessionSummary {
    /// The roll-up query listing sessions active in `range` (filters on `rshoney_session_id`,
    /// `rshoney_decoy_id` or `source_ip`), at most `limit`, in `order`.
    pub fn query(
        range: TimeRange,
        filters: Vec<DimFilter>,
        order: SessionOrder,
        limit: u32,
    ) -> RollupQuery {
        let order_by = match order {
            SessionOrder::LastSeen => "last_seen",
            SessionOrder::Events => "events",
            SessionOrder::CredentialAttempts => "credential_attempts",
            SessionOrder::Commands => "commands",
            SessionOrder::Novelty => "max_novelty",
        };
        RollupQuery {
            rollup: Rollup::SessionDaily,
            range,
            filters,
            group_by: SESSION_DAILY
                .dims
                .iter()
                .map(|d| d.name.to_owned())
                .collect(),
            order_by: Some(order_by.to_owned()),
            limit,
        }
    }

    /// A summary from a row of [`SessionSummary::query`]; `None` for rows of other queries.
    pub fn from_row(row: &RollupRow) -> Option<Self> {
        let time = |name: &str| match row.metric(name) {
            Some(MetricValue::Time(t)) => t,
            _ => None,
        };
        Some(Self {
            session_id: row.dim("rshoney_session_id")?.to_owned(),
            decoy_id: row.dim("rshoney_decoy_id")?.to_owned(),
            source_ip: row.dim("source_ip")?.to_owned(),
            events: row.count("events"),
            credential_attempts: row.count("credential_attempts"),
            commands: row.count("commands"),
            files: row.count("files"),
            exploit_events: row.count("exploit_events"),
            max_novelty: match row.metric("max_novelty") {
                Some(MetricValue::Float(f)) => f,
                _ => None,
            },
            first_seen: time("first_seen"),
            last_seen: time("last_seen"),
        })
    }
}

impl RollupSpec {
    /// Table of this roll-up for the events table `events_table`.
    pub fn table(&self, events_table: &str) -> String {
        format!("{events_table}_{}", self.suffix)
    }

    /// The dimension named `name`.
    pub fn dim(&self, name: &str) -> Option<&'static DimSpec> {
        self.dims.iter().find(|d| d.name == name)
    }

    /// The metric named `name`.
    pub fn metric(&self, name: &str) -> Option<&'static MetricSpec> {
        self.metrics.iter().find(|m| m.name == name)
    }
}

// ---------------------------------------------------------------------------------------------
// Query model
// ---------------------------------------------------------------------------------------------

/// Dimension filter: the dimension equals one of the values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DimFilter {
    /// Dimension name.
    pub dim: String,
    /// Accepted values (addresses as text).
    pub values: Vec<String>,
}

/// A roll-up query.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollupQuery {
    /// Table.
    pub rollup: Rollup,
    /// Range, widened to whole buckets.
    pub range: TimeRange,
    /// Dimension filters (all must hold).
    #[serde(default)]
    pub filters: Vec<DimFilter>,
    /// Dimensions to group by; empty for one total row.
    #[serde(default)]
    pub group_by: Vec<String>,
    /// Metric to sort by, descending (default: the first metric); ties by dimensions ascending.
    #[serde(default)]
    pub order_by: Option<String>,
    /// Most rows.
    pub limit: u32,
}

/// A metric value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MetricValue {
    /// A count.
    Count(u64),
    /// A time.
    Time(Option<Timestamp>),
    /// A float.
    Float(Option<f64>),
}

/// One result row.
#[derive(Clone, Debug, PartialEq)]
pub struct RollupRow {
    /// Grouped dimensions, in `group_by` order.
    pub dims: Vec<(&'static str, String)>,
    /// Every metric, in specification order.
    pub metrics: Vec<(&'static str, MetricValue)>,
}

impl RollupRow {
    /// A metric by name.
    pub fn metric(&self, name: &str) -> Option<MetricValue> {
        self.metrics
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| *v)
    }

    /// A count metric by name (0 when absent).
    pub fn count(&self, name: &str) -> u64 {
        match self.metric(name) {
            Some(MetricValue::Count(c)) => c,
            _ => 0,
        }
    }

    /// A dimension by name.
    pub fn dim(&self, name: &str) -> Option<&str> {
        self.dims
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Validated roll-up query.
#[derive(Clone, Debug)]
pub(crate) struct RRollupQuery {
    pub spec: &'static RollupSpec,
    pub lo: i64,
    pub hi: i64,
    pub filters: Vec<(&'static DimSpec, Vec<String>)>,
    pub group_by: Vec<&'static DimSpec>,
    pub order_by: usize,
    pub limit: u32,
}

pub(crate) fn validate_rollup(
    q: &RollupQuery,
    max_rows: u64,
    max_list: usize,
    max_days: u32,
) -> StoreResult<RRollupQuery> {
    let spec = q.rollup.spec();
    q.range.validate(max_days.saturating_mul(20))?;
    if q.limit == 0 || u64::from(q.limit) > max_rows {
        return Err(StoreError::LimitExceeded {
            what: "rollup rows",
            limit: max_rows,
        });
    }
    let find_dim = |name: &str| {
        spec.dim(name).ok_or_else(|| {
            StoreError::invalid(format!(
                "{} has no dimension {:?}",
                spec.suffix,
                name.chars().take(64).collect::<String>()
            ))
        })
    };
    let mut filters = Vec::with_capacity(q.filters.len());
    if q.filters.len() > spec.dims.len() * 4 {
        return Err(StoreError::invalid("too many rollup filters"));
    }
    for f in &q.filters {
        let d = find_dim(&f.dim)?;
        if f.values.is_empty() || f.values.len() > max_list {
            return Err(StoreError::invalid(
                "rollup filter needs 1..=max_list_values values",
            ));
        }
        let mut values = Vec::with_capacity(f.values.len());
        for v in &f.values {
            if v.len() > 4096 {
                return Err(StoreError::invalid("rollup filter value too long"));
            }
            if d.ty == DimType::Ip {
                let ip: IpAddr = v
                    .trim()
                    .parse()
                    .map_err(|_| StoreError::invalid("rollup filter: not an address"))?;
                values.push(canonical_ip(ip).to_string());
            } else {
                values.push(v.clone());
            }
        }
        filters.push((d, values));
    }
    let mut group_by = Vec::with_capacity(q.group_by.len());
    for g in &q.group_by {
        let d = find_dim(g)?;
        if !group_by.contains(&d) {
            group_by.push(d);
        }
    }
    let order_by = match &q.order_by {
        None => 0,
        Some(m) => spec
            .metrics
            .iter()
            .position(|x| x.name == m)
            .ok_or_else(|| StoreError::invalid(format!("{} has no metric {m:?}", spec.suffix)))?,
    };
    let (lo, hi) = spec.bucket.span(&q.range);
    Ok(RRollupQuery {
        spec,
        lo,
        hi,
        filters,
        group_by,
        order_by,
        limit: q.limit,
    })
}

// ---------------------------------------------------------------------------------------------
// Accumulation (the in-memory double's materialised views)
// ---------------------------------------------------------------------------------------------

/// Accumulated value of one metric.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Acc {
    Count(u64),
    Set(BTreeSet<String>),
    Min(Option<Timestamp>),
    Max(Option<Timestamp>),
    MaxF(Option<f64>),
}

impl Acc {
    pub(crate) fn new(kind: MetricKind) -> Self {
        match kind {
            MetricKind::Count | MetricKind::CountIfDataset(_) | MetricKind::CountIfNotEmpty(_) => {
                Acc::Count(0)
            }
            MetricKind::Uniq(_) => Acc::Set(BTreeSet::new()),
            MetricKind::FirstSeen => Acc::Min(None),
            MetricKind::LastSeen => Acc::Max(None),
            MetricKind::MaxFloat(_) => Acc::MaxF(None),
        }
    }

    pub(crate) fn merge(&mut self, other: &Acc) {
        match (self, other) {
            (Acc::Count(a), Acc::Count(b)) => *a = a.saturating_add(*b),
            (Acc::Set(a), Acc::Set(b)) => a.extend(b.iter().cloned()),
            (Acc::Min(a), Acc::Min(b)) => *a = min_opt(*a, *b),
            (Acc::Max(a), Acc::Max(b)) => *a = max_opt(*a, *b),
            (Acc::MaxF(a), Acc::MaxF(b)) => *a = max_f(*a, *b),
            _ => {}
        }
    }

    pub(crate) fn value(&self) -> MetricValue {
        match self {
            Acc::Count(c) => MetricValue::Count(*c),
            Acc::Set(s) => MetricValue::Count(u64::try_from(s.len()).unwrap_or(u64::MAX)),
            Acc::Min(t) | Acc::Max(t) => MetricValue::Time(*t),
            Acc::MaxF(f) => MetricValue::Float(*f),
        }
    }
}

fn min_opt(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

fn max_opt(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

fn max_f(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y > x { y } else { x }),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Text of a scalar flat value as a roll-up dimension stores it.
pub(crate) fn dim_text(v: Option<&FlatValue>, ty: DimType) -> String {
    match (v, ty) {
        (None | Some(FlatValue::Null), DimType::Ip) => "::".into(),
        (None | Some(FlatValue::Null), _) => String::new(),
        (Some(FlatValue::String(s)), DimType::Ip) => s
            .parse::<IpAddr>()
            .map(|ip| canonical_ip(ip).to_string())
            .unwrap_or_default(),
        (Some(FlatValue::String(s)), _) => s.clone(),
        (Some(FlatValue::Bool(b)), _) => b.to_string(),
        (Some(FlatValue::UInt(u)), _) => u.to_string(),
        (Some(FlatValue::Int(i)), _) => i.to_string(),
        (Some(FlatValue::Float(f)), _) => f.to_string(),
        (Some(FlatValue::Timestamp(t)), _) => t.to_string(),
        (Some(FlatValue::StringArray(a)), _) => a.join(","),
    }
}

/// Orders dimension values as ClickHouse does (addresses by their 16 bytes, text by bytes).
pub(crate) fn dim_cmp(ty: DimType, a: &str, b: &str) -> Ordering {
    if ty == DimType::Ip
        && let (Ok(x), Ok(y)) = (a.parse::<IpAddr>(), b.parse::<IpAddr>())
    {
        return ip_to_v6(x).octets().cmp(&ip_to_v6(y).octets());
    }
    a.as_bytes().cmp(b.as_bytes())
}

/// Contributions of one event row to a roll-up: `(bucket start, dims, per-metric deltas)`.
pub(crate) fn contributions(
    spec: &RollupSpec,
    row: &FlatRow,
    ts: Timestamp,
) -> Vec<(i64, Vec<String>, Vec<Acc>)> {
    let passes = match spec.filter {
        RowFilter::All => true,
        RowFilter::Dataset(d) => {
            matches!(row.get("event_dataset"), Some(FlatValue::String(s)) if s == d)
        }
        RowFilter::NotNull(c) => !matches!(row.get(c), None | Some(FlatValue::Null)),
    };
    if !passes {
        return Vec::new();
    }
    let bucket = spec.bucket.floor(ts);
    // Expand array-join dimensions.
    let mut combos: Vec<Vec<String>> = vec![Vec::with_capacity(spec.dims.len())];
    for d in spec.dims {
        match d.source {
            DimSource::Column(c) => {
                let v = dim_text(row.get(c), d.ty);
                for combo in &mut combos {
                    combo.push(v.clone());
                }
            }
            DimSource::ArrayJoin(c) => {
                let elems: Vec<String> = match row.get(c) {
                    Some(FlatValue::StringArray(a)) => a.clone(),
                    _ => Vec::new(),
                };
                let mut next = Vec::with_capacity(combos.len() * elems.len());
                for combo in &combos {
                    for e in &elems {
                        let mut c2 = combo.clone();
                        c2.push(e.clone());
                        next.push(c2);
                    }
                }
                combos = next;
            }
        }
    }
    let deltas: Vec<Acc> = spec
        .metrics
        .iter()
        .map(|m| match m.kind {
            MetricKind::Count => Acc::Count(1),
            MetricKind::CountIfDataset(d) => Acc::Count(u64::from(
                matches!(row.get("event_dataset"), Some(FlatValue::String(s)) if s == d),
            )),
            MetricKind::CountIfNotEmpty(c) => Acc::Count(u64::from(
                matches!(row.get(c), Some(FlatValue::StringArray(a)) if !a.is_empty()),
            )),
            MetricKind::Uniq(c) => {
                let mut s = BTreeSet::new();
                match row.get(c) {
                    None | Some(FlatValue::Null) => {}
                    Some(FlatValue::String(v)) => {
                        let key = v
                            .parse::<IpAddr>()
                            .map(|ip| canonical_ip(ip).to_string())
                            .unwrap_or_else(|_| v.clone());
                        s.insert(key);
                    }
                    Some(other) => {
                        s.insert(dim_text(Some(other), DimType::Text));
                    }
                }
                Acc::Set(s)
            }
            MetricKind::FirstSeen => Acc::Min(Some(ts)),
            MetricKind::LastSeen => Acc::Max(Some(ts)),
            MetricKind::MaxFloat(c) => Acc::MaxF(match row.get(c) {
                Some(FlatValue::Float(f)) => Some(*f),
                _ => None,
            }),
        })
        .collect();
    combos
        .into_iter()
        .map(|dims| (bucket, dims, deltas.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::columns::ColumnRef;

    #[test]
    fn specs_reference_real_columns() {
        for r in Rollup::ALL {
            let spec = r.spec();
            assert_eq!(spec.rollup, r);
            assert!(crate::config::is_identifier(spec.suffix));
            for d in spec.dims {
                assert!(crate::config::is_identifier(d.name));
                let src = match d.source {
                    DimSource::Column(c) | DimSource::ArrayJoin(c) => c,
                };
                assert!(ColumnRef::by_name(src).is_some(), "{src}");
            }
            for m in spec.metrics {
                assert!(crate::config::is_identifier(m.name));
                match m.kind {
                    MetricKind::Uniq(c)
                    | MetricKind::MaxFloat(c)
                    | MetricKind::CountIfNotEmpty(c) => {
                        assert!(ColumnRef::by_name(c).is_some(), "{c}")
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn bucket_span() {
        let r = TimeRange::new(
            Timestamp::parse("2026-12-14T10:30:00Z").unwrap(),
            Timestamp::parse("2026-12-15T00:00:00Z").unwrap(),
        );
        let (lo, hi) = Bucket::Day.span(&r);
        assert_eq!(
            lo,
            Timestamp::parse("2026-12-14T00:00:00Z")
                .unwrap()
                .unix_seconds()
        );
        assert_eq!(hi, r.to.unix_seconds());
        let (_, hi) = Bucket::Hour.span(&TimeRange::new(
            r.from,
            Timestamp::parse("2026-12-14T11:00:00.5Z").unwrap(),
        ));
        assert_eq!(
            hi,
            Timestamp::parse("2026-12-14T12:00:00Z")
                .unwrap()
                .unix_seconds()
        );
    }

    #[test]
    fn array_join_contributions() {
        let row = FlatRow(vec![
            ("event_dataset", FlatValue::String("rshoney.http".into())),
            (
                "rshoney_attribution_vuln",
                FlatValue::StringArray(vec!["CVE-1".into(), "CVE-2".into()]),
            ),
            ("source_ip", FlatValue::String("::ffff:203.0.113.5".into())),
        ]);
        let ts = Timestamp::parse("2026-12-14T10:30:00Z").unwrap();
        let c = contributions(Rollup::VulnDaily.spec(), &row, ts);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0].1,
            vec!["CVE-1".to_string(), String::new(), String::new()]
        );
        match &c[0].2[1] {
            Acc::Set(s) => assert!(s.contains("203.0.113.5")),
            other => panic!("{other:?}"),
        }
        assert!(contributions(Rollup::CredentialDaily.spec(), &row, ts).is_empty());
    }
}
