//! The events store: every event in rsh-core's flat projection, searched and aggregated
//! interactively by the console.
//!
//! * [`EventStore`] is the object-safe API; [`ClickHouseEventStore`] is the real backend and
//!   [`MemoryEventStore`] the double with the same observable behaviour (checked by
//!   [`crate::conformance`]).
//! * [`Ingester`] batches events in the background with back-pressure.
//! * [`query`] holds the typed filter and aggregation model; [`schema`] generates the DDL.

pub mod clickhouse;
pub mod columns;
pub mod expiry;
pub mod ingest;
pub mod memory;
pub mod pivot;
pub mod query;
pub mod rollup;
pub mod schema;
mod session_list;
pub mod sql;

use std::pin::Pin;
use std::time::Duration;

use futures::Stream;
use rsh_base::BoxFuture;
use rsh_core::event::{FlatRow, FlatValue, columns as core_columns};
use rsh_core::{Event, Timestamp};
use sha2::{Digest, Sha256};

use crate::error::{StoreError, StoreResult};
use crate::health::HealthReport;
use crate::retention::RetentionPolicy;

pub use clickhouse::ClickHouseEventStore;
pub use columns::{ColumnInfo, ColumnOrigin, ColumnRef};
pub use expiry::{RefKind, RefMark, RefScope, RefSet, References, Spare};
pub use ingest::{IngestError, IngestFailure, IngestStats, Ingester, Receipt};
pub use memory::MemoryEventStore;
pub use pivot::{SynFingerprint, SynMatch, TtlMatch};
pub use query::{
    AggregateQuery, AggregateResult, Aggregation, Cursor, DeleteRequest, ExportQuery, Filter,
    HistogramBucket, Order, SearchPage, SearchQuery, StoredEvent, TailCursor, TailPage, TailQuery,
    TermBucket, TimeRange, Value,
};
pub use rollup::{
    DimFilter, MetricValue, Rollup, RollupQuery, RollupRow, SessionOrder, SessionSummary,
};
pub use session_list::{SessionCursor, SessionKey, SessionListQuery, SessionMinimums, SessionPage};

/// Longest deduplication key, bytes.
pub const MAX_KEY_BYTES: usize = 512;

/// An event ready to insert: its flat row (normalised), key and full-text haystack.
#[derive(Clone, Debug, PartialEq)]
pub struct PreparedEvent {
    /// Deduplication key.
    pub key: String,
    /// Activity timestamp.
    pub timestamp: Timestamp,
    /// Flat row in `columns()` order, IP columns canonical.
    pub row: FlatRow,
    /// Values of the derived columns, in [`ColumnRef::derived_columns`] order.
    pub derived: Vec<FlatValue>,
    /// Full-text haystack.
    pub text: String,
    /// Length of `event_json`.
    pub json_len: usize,
    /// SHA-256 of `event_json`.
    pub json_sha256: [u8; 32],
}

/// Key of an event: `event.id`, or `h:` plus the SHA-256 of `event_json` when it has none.
pub fn event_key(event_id: Option<&str>, json_sha256: &[u8; 32]) -> String {
    match event_id {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => format!("h:{}", hex::encode(json_sha256)),
    }
}

impl PreparedEvent {
    /// Projects and checks an event. Fails (permanently) when the event cannot be stored:
    /// a value that does not fit its column, a timestamp outside 1970–2262, an oversized
    /// document or key.
    pub fn prepare(event: &Event, max_event_bytes: usize) -> Result<Self, String> {
        Self::from_row(event.to_flat_row(), max_event_bytes)
    }

    /// Checks a flat row (in `columns()` order).
    pub fn from_row(row: FlatRow, max_event_bytes: usize) -> Result<Self, String> {
        if row.0.len() != core_columns().len() {
            return Err("row does not have one value per column".into());
        }
        let mut normalised = Vec::with_capacity(row.0.len());
        for ((name, value), (col_ref, col)) in row
            .0
            .into_iter()
            .zip(ColumnRef::event_columns().zip(core_columns()))
        {
            if name != col.name {
                return Err(format!("column {name} out of order"));
            }
            if !value.fits(col) {
                return Err(format!("value of {name} does not fit {:?}", col.ty));
            }
            if let FlatValue::Timestamp(t) = &value
                && (*t < query::min_timestamp() || *t > query::max_timestamp())
            {
                return Err(format!("{name} outside 1970-01-01 .. 2262-04-11"));
            }
            normalised.push((name, columns::normalise_value(col_ref, value)));
        }
        let row = FlatRow(normalised);
        let timestamp = match row.get("timestamp") {
            Some(FlatValue::Timestamp(t)) => *t,
            _ => return Err("timestamp missing".into()),
        };
        let json = match row.get("event_json") {
            Some(FlatValue::String(s)) => s,
            _ => return Err("event_json missing".into()),
        };
        if json.len() > max_event_bytes {
            return Err(format!(
                "event_json is {} bytes, limit {max_event_bytes}",
                json.len()
            ));
        }
        let json_len = json.len();
        let json_sha256: [u8; 32] = Sha256::digest(json.as_bytes()).into();
        let id = match row.get("event_id") {
            Some(FlatValue::String(s)) => Some(s.as_str()),
            _ => None,
        };
        let key = event_key(id, &json_sha256);
        if key.len() > MAX_KEY_BYTES {
            return Err(format!("event.id longer than {MAX_KEY_BYTES} bytes"));
        }
        let text = columns::text_haystack(&row);
        let derived = columns::derived_values(match row.get("event_json") {
            Some(FlatValue::String(s)) => s,
            _ => "",
        });
        Ok(Self {
            key,
            timestamp,
            row,
            derived,
            text,
            json_len,
            json_sha256,
        })
    }
}

/// What a delete fails with when the set of references it was sent with is not there, or not
/// whole.
pub(crate) const NOT_WHOLE: &str = "rshoney: the set of references is not whole";

/// An event that could not be stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedEvent {
    /// Position in the input.
    pub index: usize,
    /// Why.
    pub reason: String,
}

/// A batch of prepared events with its idempotency token.
#[derive(Clone, Debug, PartialEq)]
pub struct EventBatch {
    rows: Vec<PreparedEvent>,
    token: String,
}

impl EventBatch {
    /// A batch of prepared events. The token is a digest of the keys and documents, so the
    /// same batch retried is recognised and written once.
    pub fn new(rows: Vec<PreparedEvent>) -> Self {
        let mut h = Sha256::new();
        for r in &rows {
            h.update(r.key.as_bytes());
            h.update([0u8]);
            h.update(r.json_sha256);
        }
        Self {
            rows,
            token: hex::encode(h.finalize()),
        }
    }

    /// Prepares events, returning the batch and the events that cannot be stored.
    pub fn from_events(events: &[Event], max_event_bytes: usize) -> (Self, Vec<RejectedEvent>) {
        let mut rows = Vec::with_capacity(events.len());
        let mut rejected = Vec::new();
        for (index, e) in events.iter().enumerate() {
            match PreparedEvent::prepare(e, max_event_bytes) {
                Ok(p) => rows.push(p),
                Err(reason) => rejected.push(RejectedEvent { index, reason }),
            }
        }
        (Self::new(rows), rejected)
    }

    /// The rows.
    pub fn rows(&self) -> &[PreparedEvent] {
        &self.rows
    }

    /// Idempotency token.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Number of rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the batch is empty.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Sum of the `event_json` lengths.
    pub fn bytes(&self) -> usize {
        self.rows.iter().map(|r| r.json_len).sum()
    }

    /// Splits into two halves (to isolate a row the backend refuses).
    pub fn split(self) -> (EventBatch, EventBatch) {
        let mut rows = self.rows;
        let right = rows.split_off(rows.len() / 2);
        (EventBatch::new(rows), EventBatch::new(right))
    }
}

/// What an insert did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InsertReport {
    /// Rows sent.
    pub rows: u64,
}

/// Rows of an export, streamed. The stream ends early with an error when the backend fails or
/// a limit is hit.
pub type EventStream<'a> = Pin<Box<dyn Stream<Item = StoreResult<StoredEvent>> + Send + 'a>>;

/// The events store API.
///
/// All reads count a re-delivered event once (same key and timestamp). Writes are idempotent.
pub trait EventStore: Send + Sync + 'static {
    /// Writes a batch. Re-sending the same batch writes nothing more; re-sending an event in
    /// another batch stores it once for reads (roll-ups may count it twice until
    /// [`EventStore::rebuild_rollups`] runs over its day).
    fn insert<'a>(&'a self, batch: &'a EventBatch) -> BoxFuture<'a, StoreResult<InsertReport>>;

    /// One page of matching rows.
    fn search<'a>(&'a self, q: &'a SearchQuery) -> BoxFuture<'a, StoreResult<SearchPage>>;

    /// An aggregation.
    fn aggregate<'a>(
        &'a self,
        q: &'a AggregateQuery,
    ) -> BoxFuture<'a, StoreResult<AggregateResult>>;

    /// Every matching row, streamed, bounded by the export row limit.
    fn export<'a>(&'a self, q: &'a ExportQuery) -> BoxFuture<'a, StoreResult<EventStream<'a>>>;

    /// The live feed.
    fn tail<'a>(&'a self, q: &'a TailQuery) -> BoxFuture<'a, StoreResult<TailPage>>;

    /// A roll-up query.
    fn rollup<'a>(&'a self, q: &'a RollupQuery) -> BoxFuture<'a, StoreResult<Vec<RollupRow>>>;

    /// One page of the sessions of the daily per-session roll-up ([`Rollup::SessionDaily`]),
    /// filtered and ordered as `q` asks.
    fn session_list<'a>(
        &'a self,
        _q: &'a SessionListQuery,
    ) -> BoxFuture<'a, StoreResult<SessionPage>> {
        Box::pin(async {
            Err(StoreError::invalid(
                "this events store does not list sessions",
            ))
        })
    }

    /// Deletes matching rows (physically, synchronously) and returns how many matched.
    fn delete<'a>(&'a self, req: &'a DeleteRequest) -> BoxFuture<'a, StoreResult<u64>>;

    /// How many rows [`EventStore::delete`] with the same request would remove. Like a delete,
    /// and unlike the reads, it takes a range of any length. A store with no retention of its
    /// own refuses.
    fn count_matching<'a>(&'a self, _req: &'a DeleteRequest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async { no_retention() })
    }

    /// Recomputes every roll-up over `range` (whole UTC days) from the stored events.
    fn rebuild_rollups<'a>(&'a self, range: &'a TimeRange) -> BoxFuture<'a, StoreResult<()>>;

    /// Deletes roll-up rows whose bucket starts before `before` and, when given, whose
    /// dimension matches `filter`.
    fn delete_rollup_rows<'a>(
        &'a self,
        rollup: Rollup,
        before: Option<Timestamp>,
        filter: Option<&'a DimFilter>,
    ) -> BoxFuture<'a, StoreResult<()>>;

    /// Deletes the roll-up rows whose address dimension `dim` lies inside `network` (privacy
    /// erasure of addresses whose events already expired). The default enumerates the
    /// addresses of networks of at most [`MAX_ENUMERATED_ADDRESSES`] and refuses larger ones;
    /// the backends of this crate delete by range, whatever the size.
    fn delete_rollup_network<'a>(
        &'a self,
        rollup: Rollup,
        dim: &'a str,
        network: ipnet::IpNet,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            let addresses =
                enumerate_network(network, MAX_ENUMERATED_ADDRESSES).ok_or_else(|| {
                    crate::error::StoreError::invalid(format!(
                        "{network} has more than {MAX_ENUMERATED_ADDRESSES} addresses"
                    ))
                })?;
            for chunk in addresses.chunks(500) {
                self.delete_rollup_rows(
                    rollup,
                    None,
                    Some(&DimFilter {
                        dim: dim.to_owned(),
                        values: chunk.to_vec(),
                    }),
                )
                .await?;
            }
            Ok(())
        })
    }

    /// Puts the moves between tiers of `policy` on the store (ClickHouse TTL `TO VOLUME`). No
    /// rule of the store deletes: every delete is one the caller sends. A rule that deletes,
    /// found on the store, is removed first. A store with no retention of its own refuses.
    fn apply_retention<'a>(
        &'a self,
        _policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// Reads the rules back and says how they differ from what
    /// [`apply_retention`](Self::apply_retention) would set, a rule that deletes included;
    /// empty when the store holds exactly that. A store with no retention of its own refuses.
    fn retention_drift<'a>(
        &'a self,
        _policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async { no_retention() })
    }

    /// Removes every rule of the store that deletes rows by age (an older version set them;
    /// somebody may set one by hand) and keeps the moves between tiers. Once it returns, no
    /// rule of the store, and no work a removed rule started, can delete a row: it waits for
    /// that at most `limit`, then answers an error. A store with no retention of its own
    /// refuses.
    fn remove_delete_rules<'a>(&'a self, _limit: Duration) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// A mark to take before reading what the cases refer to: what is protected after it is
    /// spared by every delete that carries it.
    fn reference_mark<'a>(&'a self) -> BoxFuture<'a, StoreResult<RefMark>> {
        Box::pin(async { no_retention() })
    }

    /// Replaces the set `scope` by `references`. A delete that spares a scope takes nothing
    /// unless the set written last for it is whole when the delete runs.
    fn set_references<'a>(
        &'a self,
        _scope: &'a RefScope,
        _references: &'a References,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// Starts a set of `scope` that is written in parts, for one too large to hold in
    /// memory. No delete reads it before [`Self::seal_references`] says it is whole; the set
    /// written before stays the one deletes read until then.
    fn open_references<'a>(&'a self, _scope: &'a RefScope) -> BoxFuture<'a, StoreResult<RefSet>> {
        Box::pin(async { no_retention() })
    }

    /// Adds `references` to the set `set` of `scope`.
    fn append_references<'a>(
        &'a self,
        _scope: &'a RefScope,
        _set: RefSet,
        _references: &'a References,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// Makes `set` the set of `scope`, as [`Self::set_references`] would: `count` is the sum
    /// of the lengths of the parts appended to it, and a delete takes nothing unless all of
    /// them are there when it runs.
    fn seal_references<'a>(
        &'a self,
        _scope: &'a RefScope,
        _set: RefSet,
        _count: u64,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// Protects `references`: every delete whose mark is older than this call spares them.
    fn add_protected<'a>(&'a self, _references: &'a References) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// Which of `values` the set of `scope` names as `kind`. An error unless that set is whole
    /// when it answers: a value that went missing must not read as one nobody names.
    fn referenced<'a>(
        &'a self,
        _scope: &'a RefScope,
        _kind: RefKind,
        _values: &'a [String],
    ) -> BoxFuture<'a, StoreResult<std::collections::BTreeSet<String>>> {
        Box::pin(async { no_retention() })
    }

    /// The different values that the set of `scope` names as `kind`, in byte order, those
    /// after `after` (`None`: from the first), at most `limit`. A page shorter than `limit` is
    /// the last. An error as for [`Self::referenced`].
    fn referenced_page<'a>(
        &'a self,
        _scope: &'a RefScope,
        _kind: RefKind,
        _after: Option<&'a str>,
        _limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async { no_retention() })
    }

    /// Forgets the set `scope`.
    fn drop_references<'a>(&'a self, _scope: &'a RefScope) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// How many rows of `req` a delete sparing `spare` would take.
    fn count_sparing<'a>(
        &'a self,
        _req: &'a DeleteRequest,
        _spare: &'a Spare,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async { no_retention() })
    }

    /// The days (their first instant, oldest first, at most `max`) that hold rows of `req` a
    /// delete sparing `spare` would take.
    fn days_sparing<'a>(
        &'a self,
        _req: &'a DeleteRequest,
        _spare: &'a Spare,
        _max: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<Timestamp>>> {
        Box::pin(async { no_retention() })
    }

    /// Sends the delete of the rows of `req` that lie in the day starting at `day`, sparing
    /// `spare`, and returns without waiting for it: [`pending_deletes`](Self::pending_deletes)
    /// says when it is finished.
    fn start_delete<'a>(
        &'a self,
        _req: &'a DeleteRequest,
        _spare: &'a Spare,
        _day: Timestamp,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// Deletes the rows of `req` but those `spare` names, waiting for it; how many matched.
    fn delete_sparing<'a>(
        &'a self,
        _req: &'a DeleteRequest,
        _spare: &'a Spare,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async { no_retention() })
    }

    /// Why a delete under way removes nothing and never will: the set of references it was sent
    /// with is gone or not whole. `None` when no delete is in that state.
    fn delete_refusal<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<String>>> {
        Box::pin(async { no_retention() })
    }

    /// Fails, saying why, on a store that could not tell when its deletes are over: nothing
    /// may delete by age there.
    fn delete_preconditions<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// How many deletes of event rows can still remove a row, whoever sent them: the
    /// statements the server still works on, the unfinished ones, and the work of stopped ones
    /// that still runs. Zero means that no delete the server has received removes anything any
    /// more.
    fn pending_deletes<'a>(&'a self) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async { no_retention() })
    }

    /// Stops every unfinished delete of event rows, whoever sent it. Rows already removed stay
    /// removed.
    fn cancel_deletes<'a>(&'a self) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async { no_retention() })
    }

    /// The distinct sessions of the rows of `range` matching `filter`, at most `max`, and
    /// whether there are more.
    fn sessions_matching<'a>(
        &'a self,
        range: &'a TimeRange,
        filter: &'a Filter,
        max: usize,
    ) -> BoxFuture<'a, StoreResult<(Vec<String>, bool)>> {
        Box::pin(async move {
            let limit = u32::try_from(max.saturating_add(2)).unwrap_or(u32::MAX);
            let found = self
                .aggregate(&AggregateQuery {
                    range: *range,
                    filter: filter.clone(),
                    aggregation: Aggregation::TopN {
                        column: "rshoney_session_id".into(),
                        limit,
                    },
                })
                .await?;
            let AggregateResult::Terms(terms) = found else {
                return Err(StoreError::invalid("unexpected aggregation result"));
            };
            let mut sessions: Vec<String> = terms
                .into_iter()
                .filter_map(|t| match t.key {
                    FlatValue::String(s) => Some(s),
                    _ => None,
                })
                .collect();
            let more = sessions.len() > max;
            sessions.truncate(max);
            Ok((sessions, more))
        })
    }

    /// Reachability and schema version.
    fn health(&self) -> BoxFuture<'_, HealthReport>;
}

fn no_retention<T>() -> StoreResult<T> {
    Err(StoreError::invalid(
        "this events store applies no retention",
    ))
}

/// Largest network whose addresses [`EventStore::delete_rollup_network`]'s default body
/// enumerates.
pub const MAX_ENUMERATED_ADDRESSES: u64 = 4_096;

/// Every address of `network` as text, when it has at most `max` addresses.
pub fn enumerate_network(network: ipnet::IpNet, max: u64) -> Option<Vec<String>> {
    let net = network.trunc();
    let host_bits = u32::from(net.max_prefix_len().saturating_sub(net.prefix_len()));
    if host_bits >= 64 || (1u64 << host_bits) > max {
        return None;
    }
    let count = 1u64 << host_bits;
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    match net {
        ipnet::IpNet::V4(v4) => {
            let base = u32::from(v4.network());
            for i in 0..count {
                let Ok(i) = u32::try_from(i) else { break };
                out.push(std::net::Ipv4Addr::from(base.saturating_add(i)).to_string());
            }
        }
        ipnet::IpNet::V6(v6) => {
            let base = u128::from(v6.network());
            for i in 0..count {
                out.push(std::net::Ipv6Addr::from(base.saturating_add(u128::from(i))).to_string());
            }
        }
    }
    Some(out)
}

/// Checks that a range covers whole UTC days.
pub(crate) fn require_whole_days(range: &TimeRange) -> StoreResult<()> {
    let aligned = |t: Timestamp| t.unix_nanos().rem_euclid(86_400 * 1_000_000_000) == 0;
    if aligned(range.from) && aligned(range.to) && range.from < range.to {
        Ok(())
    } else {
        Err(crate::error::StoreError::invalid(
            "range must cover whole UTC days",
        ))
    }
}
