//! Misses: requests a decoy's profile could not answer exactly (docs/03 §9), one record per
//! profile version and request shape. rsh-workers writes them from farm events; rsh-api reads
//! them as its `Miss` records.
//!
//! **Two records per miss**, both rows of the `settings` table in the API's generic layout
//! ([`super::records`]), under the miss identifier:
//!
//! * [`MISS_COLLECTION`]: the record ([`MissDoc`], the JSON of the API's `Miss`). Written
//!   when the shape is first seen, and again only when a better example or a worse answer is
//!   seen, or when the bytes of its example have expired. Analysts and the lab write their
//!   decisions on it.
//! * [`MISS_TALLY_COLLECTION`]: the counters ([`MissTally`]), rewritten with every batch that
//!   holds sightings. The API lays them over the record. Counting therefore never changes the
//!   record's revision, so it does not defeat an analyst's `If-Match`.
//!
//! **One event counts once.** Each counted sighting leaves a mark keyed by the event, written
//! in the same transaction as the counters, so a redelivery or a second worker process adds
//! nothing. Marks older than the retention are removed by [`purge_miss_marks`].
//!
//! **Examples expire.** The request of an example is in the object store for the captures'
//! retention. One older than [`MissLimits::example_retention_days`] gives way to the next
//! sighting's, so that no replay is offered for bytes that are gone.
//!
//! **Bounds** ([`MissLimits`]). A new shape is left out when its profile version already has
//! too many open misses, when its source already made too many new ones this hour, or when the
//! collection is full. What is left out is counted on one record per profile version and limit
//! (reason `left_out_*`), which holds no request and cannot be replayed. A shape that has a
//! record is counted without limit.
//!
//! A closed record that is seen again is counted and stays closed: closing is a person's
//! decision about one profile version, and a fix is a later version with records of its own.
//! An overflow record is not such a decision's object: it is opened again when it counts
//! again, so that what is left out does not hide behind a closed row.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use rsh_core::ids::Id;
use rsh_core::{DecoyId, ProfileRef, SessionId, Sha256Digest, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::api::{ChangeSet, Cond, ListQuery, Op, StateStore};
use super::entity::{Entity, kinds};
use super::model::Setting;
use super::records::{ApiRecord, api_collection_range, api_record_id, api_record_row, api_records};
use super::table::StoredRow;
use super::value::SqlValue;
use crate::RetentionPolicy;
use crate::error::{StoreError, StoreResult};

/// The records the API serves.
pub const MISS_COLLECTION: &str = "miss";
/// The counters of each record.
pub const MISS_TALLY_COLLECTION: &str = "miss_tally";
/// Open records per profile version (the workers' own).
const OPEN_COLLECTION: &str = "miss_open";
/// Prefix of the collections of marks of counted events, one per day.
const SEEN_PREFIX: &str = "miss_seen.d";
/// Prefix of the collections of new records per source, one per hour.
const SOURCE_PREFIX: &str = "miss_source.h";

/// Most decoys and most sessions kept on a record.
pub const MAX_MISS_EXAMPLES: usize = 32;

/// Most sightings written in one transaction, when the store's limit on operations allows.
const CHUNK: usize = 150;
/// Attempts at one transaction before the contention is reported.
const ATTEMPTS: usize = 16;
/// Seconds before the open records of a profile at its limit are counted again.
const RECOUNT_SECS: i64 = 30;
/// Days of marks older than the retention that one purge looks for.
const PURGE_DAYS: i64 = 30;
/// Hours of source counters that one purge looks for.
const PURGE_HOURS: i64 = 48;
const ACTOR: &str = "system:rsh-workers";

mod kind {
    use super::kinds;

    kinds! {
        /// A miss (the API's `mis_` identifiers).
        MissKey => "mis",
    }
}

/// What answered a missed request, from the least to the most noticeable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissBasis {
    /// A twin (real answer).
    Twin,
    /// The nearest class rule (the attacker may have noticed).
    Degraded,
    /// Nothing: the connection was closed.
    None,
}

/// The request of a miss (the API's `MissRequest`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MissRequest {
    /// Protocol.
    pub protocol: String,
    /// Method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Target, with its values hidden (rsh-workers hides every one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Printable excerpt.
    #[serde(default)]
    pub excerpt: String,
    /// The whole request as received, in the object store. Set only for bytes that can be
    /// replayed (complete, and not rebuilt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sha256: Option<Sha256Digest>,
    /// `credential` when those bytes hold a credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
}

impl MissRequest {
    /// How good an example this is: replayable without a credential, replayable, or neither.
    fn rank(&self) -> u8 {
        match (&self.request_sha256, &self.access) {
            (Some(_), None) => 2,
            (Some(_), Some(_)) => 1,
            (None, _) => 0,
        }
    }
}

/// One missed request, as derived from one event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MissSighting {
    /// Identifies the event: it is counted once.
    pub event: [u8; 32],
    /// When the request was received.
    pub at: Timestamp,
    /// Profile version that missed.
    pub profile: ProfileRef,
    /// Identifies the request's shape within the profile version.
    pub shape: [u8; 32],
    /// Why the profile missed.
    pub reason: String,
    /// Nearest route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_route: Option<String>,
    /// What answered.
    pub basis: MissBasis,
    /// The request.
    pub request: MissRequest,
    /// Decoy that received it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<DecoyId>,
    /// Session that sent it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
    /// Source address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
}

/// Counters of a miss.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MissTally {
    /// Sightings.
    pub count: u64,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// The first decoys that saw it.
    #[serde(default)]
    pub decoys: Vec<DecoyId>,
    /// The latest sessions that sent it, newest last.
    #[serde(default)]
    pub sessions: Vec<SessionId>,
    /// When the record's example request was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example_at: Option<Timestamp>,
}

impl MissTally {
    fn new(at: Timestamp) -> Self {
        Self {
            count: 0,
            first_seen: at,
            last_seen: at,
            decoys: Vec::new(),
            sessions: Vec::new(),
            example_at: None,
        }
    }

    fn add(&mut self, s: &MissSighting) {
        self.count = self.count.saturating_add(1);
        self.first_seen = self.first_seen.min(s.at);
        self.last_seen = self.last_seen.max(s.at);
        if let Some(d) = s.decoy
            && self.decoys.len() < MAX_MISS_EXAMPLES
            && !self.decoys.contains(&d)
        {
            self.decoys.push(d);
        }
        if let Some(id) = s.session {
            self.sessions.retain(|x| *x != id);
            self.sessions.push(id);
            let excess = self.sessions.len().saturating_sub(MAX_MISS_EXAMPLES);
            self.sessions.drain(..excess);
        }
    }
}

/// The record as first written: the JSON of the API's `Miss`. It is never read back through
/// this type (analysts and the lab add members to it).
#[derive(Clone, Debug, Serialize)]
pub struct MissDoc {
    /// Identifier.
    pub id: String,
    /// Profile version that missed.
    pub profile: ProfileRef,
    /// Why.
    pub reason: String,
    /// What answered.
    pub basis: MissBasis,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Last sighting.
    pub last_seen: Timestamp,
    /// Sightings.
    pub count: u64,
    /// Decoys.
    pub decoys: Vec<DecoyId>,
    /// Sessions.
    pub sessions: Vec<SessionId>,
    /// The request.
    pub request: MissRequest,
    /// Nearest route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub near_route: Option<String>,
    /// `open`.
    pub status: &'static str,
    /// Lab replays.
    pub replays: Vec<Value>,
}

/// Bounds on the records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MissLimits {
    /// Most records that are not closed per profile version.
    pub max_open_per_profile: u32,
    /// Most new records one client makes in a clock hour: an IPv4 address, or an IPv6 /64.
    pub max_new_per_source_per_hour: u32,
    /// Most records in all, closed ones included (the API lists the collection whole).
    pub max_records: u32,
    /// Days a counted event is remembered. A message is redelivered within minutes
    /// (`ack_wait` times `max_deliveries`); the rest is for workers stopped with counted,
    /// unacknowledged messages, over a weekend. After a longer stop at most `max_ack_pending`
    /// messages count twice.
    pub seen_retention_days: u32,
    /// Days the bytes of an example request are expected to be kept: the captures' retention.
    pub example_retention_days: u32,
}

impl Default for MissLimits {
    fn default() -> Self {
        Self {
            max_open_per_profile: 500,
            max_new_per_source_per_hour: 30,
            max_records: 20_000,
            seen_retention_days: 3,
            example_retention_days: RetentionPolicy::default().captures_days,
        }
    }
}

impl MissLimits {
    /// Checks the values.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_records == 0 || self.max_records > 50_000 {
            return Err("misses.max_records: 1 to 50000 (the API reads them all)".into());
        }
        if self.seen_retention_days == 0 || self.seen_retention_days > 365 {
            return Err("misses.seen_retention_days: 1 to 365".into());
        }
        if self.example_retention_days == 0 || self.example_retention_days > 3650 {
            return Err("misses.example_retention_days: 1 to 3650".into());
        }
        Ok(())
    }
}

/// Which limit left a new shape out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LeftOut {
    Profile,
    Source,
    Records,
}

impl LeftOut {
    fn reason(self) -> &'static str {
        match self {
            LeftOut::Profile => "left_out_profile_limit",
            LeftOut::Source => "left_out_source_limit",
            LeftOut::Records => "left_out_record_limit",
        }
    }

    fn why(self) -> &'static str {
        match self {
            LeftOut::Profile => "this profile version has too many open misses",
            LeftOut::Source => "their source made too many new ones within an hour",
            LeftOut::Records => "there are too many miss records",
        }
    }
}

/// What [`record_misses`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MissReport {
    /// Sightings counted (on their own record or on an overflow record).
    pub counted: u64,
    /// Sightings of events already counted.
    pub duplicates: u64,
    /// New records.
    pub created: u64,
    /// Sightings counted only on an overflow record: profile limit.
    pub left_out_profile: u64,
    /// The same, source limit.
    pub left_out_source: u64,
    /// The same, record limit.
    pub left_out_records: u64,
}

impl MissReport {
    fn add(&mut self, o: MissReport) {
        self.counted = self.counted.saturating_add(o.counted);
        self.duplicates = self.duplicates.saturating_add(o.duplicates);
        self.created = self.created.saturating_add(o.created);
        self.left_out_profile = self.left_out_profile.saturating_add(o.left_out_profile);
        self.left_out_source = self.left_out_source.saturating_add(o.left_out_source);
        self.left_out_records = self.left_out_records.saturating_add(o.left_out_records);
    }
}

/// The identifier of the record of `shape` under `profile`: the same in every process.
pub fn miss_key(profile: &ProfileRef, shape: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"rshoney/miss/1\0");
    h.update(profile.to_string().as_bytes());
    h.update([0u8]);
    h.update(shape);
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(d.get(..16).unwrap_or(&[0; 16]));
    // A version-7 layout over the digest: the identifier carries no time.
    let v = u128::from_be_bytes(b) & !((0xF_u128 << 76) | (0b11_u128 << 62));
    let v = v | (7_u128 << 76) | (0b10_u128 << 62);
    match Id::<kind::MissKey>::from_uuid(Uuid::from_u128(v)) {
        Ok(id) => id.to_string(),
        // Unreachable: the version and variant bits were just set.
        Err(_) => format!("mis_invalid_{}", hex::encode(b)),
    }
}

fn seen_collection(at: Timestamp) -> String {
    format!("{SEEN_PREFIX}{}", at.unix_millis().div_euclid(86_400_000))
}

fn source_collection(at: Timestamp) -> String {
    format!("{SOURCE_PREFIX}{}", at.unix_millis().div_euclid(3_600_000))
}

fn row_of(row: &StoredRow) -> Option<(&str, &Value)> {
    match (row.values.first(), row.values.get(1)) {
        (Some(SqlValue::Text(k)), Some(SqlValue::Json(v))) => Some((k.as_str(), v)),
        _ => None,
    }
}

/// The rows among `ids`, by identifier.
async fn rows_by_id(
    state: &dyn StateStore,
    ids: Vec<Uuid>,
) -> StoreResult<HashMap<Uuid, StoredRow>> {
    let limits = state.limits();
    let page = usize::try_from(limits.max_list_rows)
        .unwrap_or(usize::MAX)
        .min(limits.max_in_values)
        .max(1);
    let mut out = HashMap::with_capacity(ids.len());
    for part in ids.chunks(page) {
        let mut q = ListQuery::new(u32::try_from(part.len()).unwrap_or(1));
        q.conditions = vec![Cond::In(
            "id".into(),
            part.iter().map(|i| SqlValue::Uuid(*i)).collect(),
        )];
        for row in state.list_rows(Setting::TABLE, &q).await?.rows {
            out.insert(row.id, row);
        }
    }
    Ok(out)
}

/// The insert or update of the record `key` of `collection`, over `row` when there is one.
fn put(collection: &str, key: &str, value: Value, row: Option<&StoredRow>) -> StoreResult<Op> {
    let id = api_record_id(collection, key);
    let values = api_record_row(collection, key, value)?;
    Ok(match row {
        None => Op::Insert {
            table: Setting::TABLE,
            id,
            values,
        },
        Some(r) => Op::Update {
            table: Setting::TABLE,
            id,
            expected_revision: r.meta.revision,
            values,
        },
    })
}

/// The order in which every transaction here takes its rows. Two writers that hold the same
/// rows then wait for each other: in the order of arrival, they deadlocked.
fn lock_order(op: &Op) -> (&'static str, Uuid) {
    match op {
        Op::Insert { table, id, .. }
        | Op::Update { table, id, .. }
        | Op::Delete { table, id, .. }
        | Op::Restore { table, id, .. }
        | Op::Purge { table, id }
        | Op::RewriteHistory { table, id, .. } => (table.name, *id),
    }
}

fn to_json<T: Serialize>(v: &T) -> StoreResult<Value> {
    serde_json::to_value(v).map_err(|e| StoreError::invalid(format!("miss record: {e}")))
}

/// The client a source address stands for, as the farm counts clients: an IPv4 address (an
/// IPv4-mapped one included), or the /64 of an IPv6 address, which one client has whole.
fn client_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

/// Counts `sightings`: creates the records of new shapes within `limits` and raises the
/// counters. Safe to call again with the same sightings, from any number of processes.
pub async fn record_misses(
    state: &dyn StateStore,
    sightings: &[MissSighting],
    limits: &MissLimits,
) -> StoreResult<MissReport> {
    let mut report = MissReport::default();
    let mut events = HashSet::with_capacity(sightings.len());
    let unique: Vec<&MissSighting> = sightings
        .iter()
        .filter(|s| events.insert(s.event))
        .collect();
    report.duplicates = u64::try_from(sightings.len().saturating_sub(unique.len())).unwrap_or(0);
    // A sighting needs at most five operations: a mark, a record, its counters and two
    // limit counters.
    let chunk_size = CHUNK.min(state.limits().max_ops / 5).max(1);
    for chunk in unique.chunks(chunk_size) {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match write_chunk(state, chunk, limits).await {
                Ok(r) => {
                    report.add(r);
                    break;
                }
                // Another writer got there first: read again.
                Err(
                    StoreError::Conflict { .. }
                    | StoreError::Constraint(_)
                    | StoreError::NotFound { .. },
                ) if attempt < ATTEMPTS => {}
                Err(
                    e @ (StoreError::Conflict { .. }
                    | StoreError::Constraint(_)
                    | StoreError::NotFound { .. }),
                ) => {
                    return Err(StoreError::Unavailable(format!(
                        "miss records kept changing: {e}"
                    )));
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(report)
}

/// The counter of new records of one source in one hour, or of open records of a profile.
struct Counter {
    collection: String,
    key: String,
    row: Option<StoredRow>,
    value: u64,
    counted_at: i64,
    changed: bool,
}

impl Counter {
    async fn load(state: &dyn StateStore, collection: String, key: String) -> StoreResult<Self> {
        let row = state
            .get_row(Setting::TABLE, api_record_id(&collection, &key))
            .await?;
        let body = row.as_ref().and_then(row_of).map(|(_, v)| v);
        let value = body.and_then(|v| v.get("n")).and_then(Value::as_u64);
        let counted_at = body.and_then(|v| v.get("at")).and_then(Value::as_i64);
        Ok(Self {
            collection,
            key,
            value: value.unwrap_or(0),
            counted_at: counted_at.unwrap_or(i64::MIN),
            row,
            changed: false,
        })
    }

    fn op(&self) -> StoreResult<Op> {
        put(
            &self.collection,
            &self.key,
            json!({ "n": self.value, "at": self.counted_at }),
            self.row.as_ref(),
        )
    }
}

/// The records of `profile` among `records` that are not closed (overflow records aside).
fn count_open(records: &[ApiRecord], profile: &str) -> u64 {
    let open = records
        .iter()
        .filter(|r| {
            r.value.get("profile").and_then(Value::as_str) == Some(profile)
                && r.value.get("status").and_then(Value::as_str) != Some("closed")
                && !r
                    .value
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|x| x.starts_with("left_out_"))
        })
        .count();
    u64::try_from(open).unwrap_or(u64::MAX)
}

/// Admits one new shape of `profile` sent by `source`, or says which limit refuses it.
struct Admission<'a> {
    state: &'a dyn StateStore,
    limits: &'a MissLimits,
    open: BTreeMap<String, Counter>,
    sources: BTreeMap<(String, String), Counter>,
    records: Option<u64>,
    /// The records, read at most once in a transaction.
    read: Option<Vec<ApiRecord>>,
}

impl Admission<'_> {
    async fn count_open(&mut self, profile: &str) -> StoreResult<u64> {
        if self.read.is_none() {
            let max = usize::try_from(self.limits.max_records)
                .unwrap_or(usize::MAX)
                .saturating_add(1_000);
            self.read = Some(api_records(self.state, MISS_COLLECTION, max).await?);
        }
        Ok(count_open(
            self.read.as_deref().unwrap_or_default(),
            profile,
        ))
    }

    /// Whether `profile` has room for one more open record.
    async fn has_room(&mut self, profile: &str) -> StoreResult<bool> {
        let now = self.state.now().unix_millis() / 1_000;
        let max_open = u64::from(self.limits.max_open_per_profile);
        if !self.open.contains_key(profile) {
            let mut c =
                Counter::load(self.state, OPEN_COLLECTION.to_owned(), profile.to_owned()).await?;
            if c.row.is_none() {
                c.value = self.count_open(profile).await?;
                c.counted_at = now;
                c.changed = true;
            }
            self.open.insert(profile.to_owned(), c);
        }
        // Analysts close misses without telling: count them again, now and then.
        let stale = self.open.get(profile).is_some_and(|c| {
            c.value >= max_open && now.saturating_sub(c.counted_at) >= RECOUNT_SECS
        });
        if stale {
            let value = self.count_open(profile).await?;
            if let Some(c) = self.open.get_mut(profile) {
                c.value = value;
                c.counted_at = now;
                c.changed = true;
            }
        }
        Ok(self.open.get(profile).is_some_and(|c| c.value < max_open))
    }

    async fn admit(&mut self, s: &MissSighting) -> StoreResult<Result<(), LeftOut>> {
        let records = match self.records {
            Some(n) => n,
            None => {
                let (low, high) = api_collection_range(MISS_COLLECTION);
                let range = [
                    Cond::Ge("id".into(), SqlValue::Uuid(low)),
                    Cond::Le("id".into(), SqlValue::Uuid(high)),
                ];
                self.state.count_rows(Setting::TABLE, &range, false).await?
            }
        };
        self.records = Some(records);
        if records >= u64::from(self.limits.max_records) {
            return Ok(Err(LeftOut::Records));
        }
        // The profile before the source: a full queue costs no read per source.
        let profile = s.profile.to_string();
        if !self.has_room(&profile).await? {
            return Ok(Err(LeftOut::Profile));
        }
        let source = s
            .source
            .map_or_else(|| "unknown".to_owned(), |ip| client_of(ip).to_string());
        let source = (
            source_collection(s.at),
            Sha256Digest::of(source.as_bytes()).to_hex(),
        );
        let made = match self.sources.get(&source) {
            Some(c) => c.value,
            None => {
                let c = Counter::load(self.state, source.0.clone(), source.1.clone()).await?;
                let n = c.value;
                self.sources.insert(source.clone(), c);
                n
            }
        };
        if made >= u64::from(self.limits.max_new_per_source_per_hour) {
            return Ok(Err(LeftOut::Source));
        }
        if let Some(c) = self.open.get_mut(&profile) {
            c.value += 1;
            c.changed = true;
        }
        if let Some(c) = self.sources.get_mut(&source) {
            c.value += 1;
            c.changed = true;
        }
        self.records = Some(records.saturating_add(1));
        Ok(Ok(()))
    }

    fn ops(&self) -> StoreResult<Vec<Op>> {
        self.open
            .values()
            .chain(self.sources.values())
            .filter(|c| c.changed)
            .map(Counter::op)
            .collect()
    }
}

/// The sightings of one record within a transaction.
struct Group<'a> {
    key: String,
    reason: String,
    near_route: Option<String>,
    sightings: Vec<&'a MissSighting>,
    /// Set for an overflow record.
    left_out: Option<LeftOut>,
}

impl<'a> Group<'a> {
    /// The first of the best examples among the sightings `wanted`.
    fn best(&self, wanted: impl Fn(&MissSighting) -> bool) -> Option<&'a MissSighting> {
        self.sightings
            .iter()
            .copied()
            .filter(|s| wanted(s))
            .rev()
            .max_by_key(|s| s.request.rank())
    }

    /// The record to create, and the note of its example's time in `tally`.
    fn doc(&self, tally: &mut MissTally) -> Option<MissDoc> {
        let first = self.sightings.first()?;
        let request = match self.left_out {
            Some(l) => MissRequest {
                protocol: first.request.protocol.clone(),
                excerpt: format!(
                    "New request shapes that have no record of their own: {}. They are only \
                     counted here.",
                    l.why()
                ),
                ..MissRequest::default()
            },
            None => {
                let example = self.best(|_| true)?;
                tally.example_at = Some(example.at);
                example.request.clone()
            }
        };
        Some(MissDoc {
            id: self.key.clone(),
            profile: first.profile.clone(),
            reason: self.reason.clone(),
            basis: self.sightings.iter().map(|s| s.basis).max()?,
            first_seen: tally.first_seen,
            last_seen: tally.last_seen,
            count: tally.count,
            decoys: tally.decoys.clone(),
            sessions: tally.sessions.clone(),
            request,
            near_route: self.near_route.clone(),
            status: "open",
            replays: Vec::new(),
        })
    }

    /// The change an existing record needs: an overflow record that counts again is open; a
    /// record takes a worse answer, a better example, or a newer one once the bytes of its
    /// own are no longer kept (`kept_since`: unix milliseconds).
    fn improve(
        &self,
        record: &Value,
        tally: &mut MissTally,
        kept_since: i64,
    ) -> StoreResult<Option<Value>> {
        let mut next = record.clone();
        let Some(o) = next.as_object_mut() else {
            return Ok(None);
        };
        if self.left_out.is_some() {
            if o.get("status").and_then(Value::as_str) != Some("closed") {
                return Ok(None);
            }
            o.insert("status".into(), "open".into());
            o.remove("closure");
            return Ok(Some(next));
        }
        let mut changed = false;
        let was: MissBasis = record
            .get("basis")
            .and_then(|b| serde_json::from_value(b.clone()).ok())
            .unwrap_or(MissBasis::None);
        if let Some(worst) = self.sightings.iter().map(|s| s.basis).max()
            && worst > was
        {
            o.insert("basis".into(), to_json(&worst)?);
            changed = true;
        }
        let rank = record
            .get("request")
            .and_then(|r| serde_json::from_value::<MissRequest>(r.clone()).ok())
            .map_or(0, |r| r.rank());
        let taken = tally.example_at.unwrap_or(tally.first_seen).unix_millis();
        let gone = rank > 0 && taken < kept_since;
        let example = self
            .best(|s| !gone || s.at.unix_millis() >= kept_since)
            .filter(|s| gone || s.request.rank() > rank);
        if let Some(example) = example {
            o.insert("request".into(), to_json(&example.request)?);
            tally.example_at = Some(example.at);
            changed = true;
        }
        Ok(changed.then_some(next))
    }
}

async fn write_chunk(
    state: &dyn StateStore,
    chunk: &[&MissSighting],
    limits: &MissLimits,
) -> StoreResult<MissReport> {
    let mut report = MissReport::default();
    // Which events are already counted.
    let marks: Vec<(String, String, Uuid)> = chunk
        .iter()
        .map(|s| {
            let collection = seen_collection(s.at);
            let key = hex::encode(s.event);
            let id = api_record_id(&collection, &key);
            (collection, key, id)
        })
        .collect();
    let counted = rows_by_id(state, marks.iter().map(|m| m.2).collect()).await?;
    let mut ops = Vec::new();
    let mut groups: Vec<Group<'_>> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    for (s, (collection, key, id)) in chunk.iter().zip(&marks) {
        if counted.contains_key(id) {
            report.duplicates += 1;
            continue;
        }
        ops.push(put(collection, key, json!({}), None)?);
        let miss = miss_key(&s.profile, &s.shape);
        match by_key.get(&miss).and_then(|&i| groups.get_mut(i)) {
            Some(g) => g.sightings.push(s),
            None => {
                by_key.insert(miss.clone(), groups.len());
                groups.push(Group {
                    key: miss,
                    reason: s.reason.clone(),
                    near_route: s.near_route.clone(),
                    sightings: vec![s],
                    left_out: None,
                });
            }
        }
    }
    if groups.is_empty() {
        return Ok(report);
    }
    let ids = groups
        .iter()
        .flat_map(|g| {
            [
                api_record_id(MISS_COLLECTION, &g.key),
                api_record_id(MISS_TALLY_COLLECTION, &g.key),
            ]
        })
        .collect();
    let mut rows = rows_by_id(state, ids).await?;

    // New shapes pass the limits, or join their profile's overflow group.
    let mut admission = Admission {
        state,
        limits,
        open: BTreeMap::new(),
        sources: BTreeMap::new(),
        records: None,
        read: None,
    };
    let mut admitted: Vec<Group<'_>> = Vec::with_capacity(groups.len());
    let mut over: BTreeMap<(String, LeftOut), Vec<&MissSighting>> = BTreeMap::new();
    for g in groups {
        if rows.contains_key(&api_record_id(MISS_COLLECTION, &g.key)) {
            admitted.push(g);
            continue;
        }
        let mut refused = LeftOut::Source;
        let mut ok = false;
        for s in &g.sightings {
            match admission.admit(s).await? {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(l) => refused = l,
            }
            // Another source may still have room; the other limits hold for all.
            if refused != LeftOut::Source {
                break;
            }
        }
        if ok {
            report.created += 1;
            admitted.push(g);
        } else {
            for s in g.sightings {
                over.entry((s.profile.to_string(), refused))
                    .or_default()
                    .push(s);
            }
        }
    }
    for ((_, left_out), sightings) in over {
        let n = u64::try_from(sightings.len()).unwrap_or(u64::MAX);
        match left_out {
            LeftOut::Profile => report.left_out_profile += n,
            LeftOut::Source => report.left_out_source += n,
            LeftOut::Records => report.left_out_records += n,
        }
        let Some(first) = sightings.first() else {
            continue;
        };
        let shape = Sha256Digest::of(left_out.reason().as_bytes()).0;
        let key = miss_key(&first.profile, &shape);
        for id in [
            api_record_id(MISS_COLLECTION, &key),
            api_record_id(MISS_TALLY_COLLECTION, &key),
        ] {
            if let Some(row) = state.get_row(Setting::TABLE, id).await? {
                rows.insert(id, row);
            }
        }
        admitted.push(Group {
            key,
            reason: left_out.reason().to_owned(),
            near_route: None,
            sightings,
            left_out: Some(left_out),
        });
    }

    let kept_since = state
        .now()
        .unix_millis()
        .saturating_sub(i64::from(limits.example_retention_days).saturating_mul(86_400_000));
    for g in &admitted {
        let record = rows.get(&api_record_id(MISS_COLLECTION, &g.key));
        let tally_row = rows.get(&api_record_id(MISS_TALLY_COLLECTION, &g.key));
        let stored: Option<MissTally> = tally_row
            .and_then(row_of)
            .and_then(|(_, v)| serde_json::from_value(v.clone()).ok());
        let Some(first) = g.sightings.first() else {
            continue;
        };
        let mut tally = stored.unwrap_or_else(|| MissTally::new(first.at));
        for s in &g.sightings {
            tally.add(s);
        }
        report.counted += u64::try_from(g.sightings.len()).unwrap_or(u64::MAX);
        match record {
            None => {
                if let Some(doc) = g.doc(&mut tally) {
                    ops.push(put(MISS_COLLECTION, &g.key, to_json(&doc)?, None)?);
                }
            }
            Some(row) => {
                if let Some((_, value)) = row_of(row)
                    && let Some(next) = g.improve(value, &mut tally, kept_since)?
                {
                    ops.push(put(MISS_COLLECTION, &g.key, next, Some(row))?);
                }
            }
        }
        ops.push(put(
            MISS_TALLY_COLLECTION,
            &g.key,
            to_json(&tally)?,
            tally_row,
        )?);
    }
    ops.extend(admission.ops()?);
    ops.sort_by_key(lock_order);
    let changes = ChangeSet {
        actor: ACTOR.into(),
        ops,
        ..ChangeSet::default()
    };
    state.apply(&changes).await?;
    Ok(report)
}

/// Removes up to `max` rows: old source counters first, then marks of counted events older
/// than the retention. Returns how many were removed; `max` of them means there may be more.
pub async fn purge_miss_marks(
    state: &dyn StateStore,
    limits: &MissLimits,
    max: usize,
) -> StoreResult<u64> {
    let now = state.now().unix_millis();
    let day = now.div_euclid(86_400_000);
    let hour = now.div_euclid(3_600_000);
    let keep = i64::from(limits.seen_retention_days);
    let old_days = (keep + 1..=keep + PURGE_DAYS).map(|d| format!("{SEEN_PREFIX}{}", day - d));
    let old_hours = (2..=PURGE_HOURS).map(|h| format!("{SOURCE_PREFIX}{}", hour - h));
    let store = state.limits();
    let page = store.max_list_rows.clamp(1, 500);
    let page = page.min(u32::try_from(store.max_ops.max(1)).unwrap_or(page));
    let mut removed = 0_u64;
    let mut left = max;
    // The hour counters first: few rows, which a backlog of marks must not put off.
    for collection in old_hours.chain(old_days) {
        let (low, high) = api_collection_range(&collection);
        while left > 0 {
            let mut q = ListQuery::new(page.min(u32::try_from(left).unwrap_or(page)));
            q.conditions = vec![
                Cond::Ge("id".into(), SqlValue::Uuid(low)),
                Cond::Le("id".into(), SqlValue::Uuid(high)),
            ];
            let rows = state.list_rows(Setting::TABLE, &q).await?.rows;
            if rows.is_empty() {
                break;
            }
            let mut ops: Vec<Op> = rows
                .iter()
                .map(|r| Op::Purge {
                    table: Setting::TABLE,
                    id: r.id,
                })
                .collect();
            ops.sort_by_key(lock_order);
            let changes = ChangeSet {
                actor: ACTOR.into(),
                ops,
                ..ChangeSet::default()
            };
            state.apply(&changes).await?;
            left = left.saturating_sub(rows.len());
            removed = removed.saturating_add(u64::try_from(rows.len()).unwrap_or(0));
        }
    }
    Ok(removed)
}
