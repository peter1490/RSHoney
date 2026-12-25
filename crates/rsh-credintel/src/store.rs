//! Aggregates of attempts: top user names and top secrets (by keyed hash) per decoy,
//! product, source and time bucket, with first and last seen and counts.
//!
//! # Memory bounds and eviction (in-memory implementation)
//!
//! * Top lists use the **Space-Saving** algorithm with `top_k_capacity` counters: a new
//!   value replaces the counter with the smallest count and inherits that count as its error
//!   bound. Each list holds at most `top_k_capacity` entries whatever the input; reported
//!   counts are upper bounds whose over-estimate is at most the reported `error`.
//! * Per bucket and dimension type (decoy, product, source), at most
//!   `max_values_per_bucket` distinct values get their own aggregate; further values are
//!   counted in an `(other)` aggregate for that type.
//! * At most `max_buckets` time buckets are kept, and at most `max_aggregates` aggregates in
//!   total. When either is exceeded, the **oldest bucket** is dropped whole. The newest
//!   bucket is never dropped; when it alone reaches `max_aggregates`, new values go to
//!   `(other)`.
//! * User names are stored in display form, truncated to `max_key_bytes`. Secrets are
//!   stored only as keyed hashes.
//! * **Pepper rotation.** A record of the dual-hash period carries the hash of its secret
//!   under both peppers. The store remembers which hashes name the same secret, and lists
//!   every secret once, under the pepper of the newest record. At most `max_hash_links`
//!   such pairs are kept (oldest first); a secret never seen during the period stays listed
//!   under the old pepper until its buckets age out.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::keys::{KeyId, KeyedHash};
use crate::observation::CredentialRecord;
use crate::timestamp::Timestamp;

/// What an aggregate is grouped by.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "dimension", content = "value", rename_all = "snake_case")]
pub enum Dimension {
    /// Every attempt.
    All,
    /// One decoy.
    Decoy(String),
    /// One product profile.
    Product(String),
    /// One source address.
    Source(IpAddr),
    /// Values of a dimension type beyond the per-bucket cap: `decoy`, `product`, `source`.
    Other(String),
}

/// One entry of a top list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopEntry<T> {
    /// Value.
    pub value: T,
    /// Count (an upper bound; exact when `error` is 0).
    pub count: u64,
    /// Maximum over-estimate of `count`.
    pub error: u64,
}

/// A read-only view of one aggregate or a merge of several.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateView {
    /// Grouping.
    pub dimension: Dimension,
    /// First bucket covered.
    pub from: Timestamp,
    /// End of the last bucket covered (exclusive).
    pub to: Timestamp,
    /// Attempts counted.
    pub attempts: u64,
    /// First attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Timestamp>,
    /// Last attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Timestamp>,
    /// Top user names.
    pub top_usernames: Vec<TopEntry<String>>,
    /// Top secrets by keyed hash.
    pub top_secrets: Vec<TopEntry<KeyedHash>>,
}

/// Store failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("credential store failure: {0}")]
pub struct StoreError(pub String);

/// Health counters of a store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStats {
    /// Buckets held.
    pub buckets: usize,
    /// Aggregates held.
    pub aggregates: usize,
    /// Buckets dropped by eviction.
    pub evicted_buckets: u64,
    /// Attempts counted in an `(other)` aggregate.
    pub overflowed: u64,
    /// Late attempts older than every bucket held, not counted.
    pub dropped_late: u64,
}

/// Storage of attempt aggregates. Implementations that persist should buffer and flush
/// asynchronously; `ingest` is on the intake path.
pub trait CredStore: Send + Sync + 'static {
    /// Counts one record.
    fn ingest(&self, record: &CredentialRecord) -> Result<(), StoreError>;
    /// Aggregate of `dimension` over the buckets that start in `[from, to)`, with top lists
    /// truncated to `n`.
    fn query(
        &self,
        dimension: &Dimension,
        from: Timestamp,
        to: Timestamp,
        n: usize,
    ) -> Option<AggregateView>;
    /// Start times of the buckets held.
    fn buckets(&self) -> Vec<Timestamp>;
    /// Drops buckets that end before `before` (retention). Returns how many.
    fn purge_before(&self, before: Timestamp) -> usize;
    /// Health counters.
    fn stats(&self) -> StoreStats;
    /// A serialisable copy of every aggregate and counter, for checkpointing. Stores that
    /// persist on their own return `None` (the default).
    fn snapshot(&self) -> Option<StoreSnapshot> {
        None
    }
    /// Replaces the store's content with `snapshot` (taken by [`CredStore::snapshot`] of a
    /// store with the same bucket length). The default refuses.
    fn restore(&self, snapshot: &StoreSnapshot) -> Result<StoreRestoreReport, StoreError> {
        let _ = snapshot;
        Err(StoreError("this store does not restore snapshots".into()))
    }
}

/// Current [`StoreSnapshot::version`].
pub const STORE_SNAPSHOT_VERSION: u32 = 1;

/// One aggregate of a [`StoreSnapshot`]. User names in display form, secrets as keyed
/// hashes only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateSnapshot {
    /// Grouping.
    pub dimension: Dimension,
    /// Attempts counted.
    pub attempts: u64,
    /// First attempt, Unix milliseconds.
    pub first_ms: u64,
    /// Last attempt, Unix milliseconds.
    pub last_ms: u64,
    /// Space-Saving counters of user names (count and error bound).
    #[serde(default)]
    pub usernames: Vec<TopEntry<String>>,
    /// Space-Saving counters of secrets by keyed hash.
    #[serde(default)]
    pub secrets: Vec<TopEntry<KeyedHash>>,
}

/// One time bucket of a [`StoreSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketSnapshot {
    /// Bucket start, Unix milliseconds.
    pub start_ms: u64,
    /// Aggregates of the bucket, ordered by dimension.
    pub aggregates: Vec<AggregateSnapshot>,
}

/// Serialisable content of an [`InMemoryCredStore`]. Holds no clear secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSnapshot {
    /// Format version ([`STORE_SNAPSHOT_VERSION`]).
    pub version: u32,
    /// Bucket length of the store that took it.
    pub bucket_secs: u64,
    /// Buckets, oldest first.
    pub buckets: Vec<BucketSnapshot>,
    /// Buckets dropped by eviction.
    #[serde(default)]
    pub evicted_buckets: u64,
    /// Attempts counted in an `(other)` aggregate.
    #[serde(default)]
    pub overflowed: u64,
    /// Late attempts not counted.
    #[serde(default)]
    pub dropped_late: u64,
    /// Pepper of the newest record that carried a secret hash, and that record's time in
    /// Unix milliseconds. Written only once a rotation has linked hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_pepper: Option<(KeyId, u64)>,
    /// Hashes of one secret under two peppers, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hash_links: Vec<(KeyedHash, KeyedHash)>,
}

/// What a restore kept and what the restoring store's limits made it drop.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreRestoreReport {
    /// Buckets restored.
    pub buckets: usize,
    /// Aggregates restored.
    pub aggregates: usize,
    /// Buckets dropped (over `max_buckets`, misaligned or empty).
    pub dropped_buckets: usize,
    /// Aggregates dropped (over `max_values_per_bucket` or `max_aggregates`).
    pub dropped_aggregates: usize,
    /// Top-list counters dropped (over `top_k_capacity`).
    pub dropped_counters: usize,
}

/// Limits of [`InMemoryCredStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreLimits {
    /// Bucket length.
    pub bucket_secs: u64,
    /// Buckets kept.
    pub max_buckets: usize,
    /// Aggregates kept in total.
    pub max_aggregates: usize,
    /// Distinct values per dimension type per bucket.
    pub max_values_per_bucket: usize,
    /// Counters per top list.
    pub top_k_capacity: usize,
    /// Bytes kept of a user name.
    pub max_key_bytes: usize,
    /// Pairs of hashes of one secret under two peppers, kept during a rotation.
    pub max_hash_links: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            bucket_secs: 3600,
            max_buckets: 24 * 14,
            max_aggregates: 20_000,
            max_values_per_bucket: 1024,
            top_k_capacity: 32,
            max_key_bytes: 128,
            max_hash_links: 100_000,
        }
    }
}

/// Which hashes name the same secret under two peppers.
#[derive(Debug, Default)]
struct HashLinks {
    /// Pepper of the newest record, and that record's time.
    current: Option<(KeyId, u64)>,
    /// Peppers that links mention.
    peppers: Vec<KeyId>,
    /// (hash, pepper asked for) to the hash of the same secret under that pepper.
    other: HashMap<(KeyedHash, KeyId), KeyedHash>,
    /// The pairs held, oldest first.
    order: VecDeque<(KeyedHash, KeyedHash)>,
}

/// Peppers remembered: a rotation involves two.
const MAX_PEPPERS: usize = 8;

impl HashLinks {
    fn note_pepper(&mut self, pepper: &KeyId, t: u64) {
        match &mut self.current {
            Some((_, since)) if t < *since => {}
            Some((current, since)) => {
                if current != pepper {
                    current.clone_from(pepper);
                }
                *since = t;
            }
            None => self.current = Some((pepper.clone(), t)),
        }
    }

    /// Remembers that `a` and `b` name the same secret.
    fn link(&mut self, a: &KeyedHash, b: &KeyedHash, cap: usize) {
        if a.key_id == b.key_id || self.other.contains_key(&(a.clone(), b.key_id.clone())) {
            return;
        }
        while self.order.len() >= cap.max(1) {
            if let Some((x, y)) = self.order.pop_front() {
                self.other.remove(&(x.clone(), y.key_id.clone()));
                self.other.remove(&(y, x.key_id));
            }
        }
        for h in [a, b] {
            if !self.peppers.contains(&h.key_id) && self.peppers.len() < MAX_PEPPERS {
                self.peppers.push(h.key_id.clone());
            }
        }
        self.other.insert((a.clone(), b.key_id.clone()), b.clone());
        self.other.insert((b.clone(), a.key_id.clone()), a.clone());
        self.order.push_back((a.clone(), b.clone()));
    }

    /// The hash of the secret of `h` under the current pepper, when a link says so; `h`
    /// otherwise. Two rotations are followed through the pepper between them.
    fn current<'a>(&'a self, h: &'a KeyedHash) -> &'a KeyedHash {
        let Some((current, _)) = &self.current else {
            return h;
        };
        if h.key_id == *current || self.order.is_empty() {
            return h;
        }
        let to = |from: &KeyedHash, pepper: &KeyId| self.other.get(&(from.clone(), pepper.clone()));
        to(h, current)
            .or_else(|| {
                self.peppers
                    .iter()
                    .filter_map(|p| to(h, p))
                    .find_map(|between| to(between, current))
            })
            .unwrap_or(h)
    }
}

/// Space-Saving top-k counter.
#[derive(Clone, Debug)]
struct SpaceSaving<T: Hash + Eq + Clone> {
    cap: usize,
    counts: HashMap<T, (u64, u64)>,
}

impl<T: Hash + Eq + Clone + Ord> SpaceSaving<T> {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            counts: HashMap::new(),
        }
    }

    fn add(&mut self, item: T) {
        if let Some(e) = self.counts.get_mut(&item) {
            e.0 = e.0.saturating_add(1);
            return;
        }
        if self.counts.len() < self.cap {
            self.counts.insert(item, (1, 0));
            return;
        }
        let victim = self
            .counts
            .iter()
            .min_by(|a, b| (a.1.0, a.0).cmp(&(b.1.0, b.0)))
            .map(|(k, v)| (k.clone(), v.0));
        if let Some((k, min)) = victim {
            self.counts.remove(&k);
            self.counts.insert(item, (min.saturating_add(1), min));
        }
    }

    /// Counters ordered by value (deterministic snapshots).
    fn entries(&self) -> Vec<TopEntry<T>> {
        let mut v: Vec<TopEntry<T>> = self
            .counts
            .iter()
            .map(|(k, (c, e))| TopEntry {
                value: k.clone(),
                count: *c,
                error: *e,
            })
            .collect();
        v.sort_by(|a, b| a.value.cmp(&b.value));
        v
    }

    /// Restores counters, keeping the `cap` largest; returns how many were dropped.
    fn restore(&mut self, entries: impl IntoIterator<Item = TopEntry<T>>) -> usize {
        for e in entries {
            let slot = self.counts.entry(e.value).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(e.count);
            slot.1 = slot.1.saturating_add(e.error.min(e.count));
        }
        if self.counts.len() <= self.cap {
            return 0;
        }
        let mut all: Vec<(T, (u64, u64))> = self.counts.drain().collect();
        all.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
        let dropped = all.len().saturating_sub(self.cap);
        self.counts = all.into_iter().take(self.cap).collect();
        dropped
    }

    /// Counts what is held under `from` as `to`.
    fn rename(&mut self, from: &T, to: &T) {
        if let Some((count, error)) = self.counts.remove(from) {
            let slot = self.counts.entry(to.clone()).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(count);
            slot.1 = slot.1.saturating_add(error);
        }
    }

    fn merge_into(&self, acc: &mut HashMap<T, (u64, u64)>, name: impl Fn(&T) -> T) {
        for (k, (c, e)) in &self.counts {
            let a = acc.entry(name(k)).or_insert((0, 0));
            a.0 = a.0.saturating_add(*c);
            a.1 = a.1.saturating_add(*e);
        }
    }
}

fn top<T: Clone + Ord>(acc: HashMap<T, (u64, u64)>, n: usize) -> Vec<TopEntry<T>> {
    let mut v: Vec<TopEntry<T>> = acc
        .into_iter()
        .map(|(value, (count, error))| TopEntry {
            value,
            count,
            error,
        })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    v.truncate(n);
    v
}

#[derive(Clone, Debug)]
struct Aggregate {
    attempts: u64,
    first: u64,
    last: u64,
    users: SpaceSaving<String>,
    secrets: SpaceSaving<KeyedHash>,
}

impl Aggregate {
    fn new(k: usize) -> Self {
        Self {
            attempts: 0,
            first: u64::MAX,
            last: 0,
            users: SpaceSaving::new(k),
            secrets: SpaceSaving::new(k),
        }
    }

    fn add(&mut self, t: u64, user: Option<&str>, secret: Option<&KeyedHash>) {
        self.attempts = self.attempts.saturating_add(1);
        self.first = self.first.min(t);
        self.last = self.last.max(t);
        if let Some(u) = user {
            self.users.add(u.to_owned());
        }
        if let Some(s) = secret {
            self.secrets.add(s.clone());
        }
    }
}

#[derive(Debug, Default)]
struct Bucket {
    aggs: HashMap<Dimension, Aggregate>,
    per_type: HashMap<&'static str, usize>,
}

#[derive(Debug, Default)]
struct StoreState {
    buckets: BTreeMap<u64, Bucket>,
    aggregates: usize,
    evicted_buckets: u64,
    overflowed: u64,
    dropped_late: u64,
    links: HashLinks,
}

/// In-memory [`CredStore`] with the bounds described in the module documentation.
#[derive(Debug)]
pub struct InMemoryCredStore {
    limits: StoreLimits,
    state: Mutex<StoreState>,
}

impl Default for InMemoryCredStore {
    fn default() -> Self {
        Self::new(StoreLimits::default())
    }
}

fn type_name(d: &Dimension) -> &'static str {
    match d {
        Dimension::All => "all",
        Dimension::Decoy(_) => "decoy",
        Dimension::Product(_) => "product",
        Dimension::Source(_) => "source",
        Dimension::Other(_) => "other",
    }
}

fn clip(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_owned();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}

impl InMemoryCredStore {
    /// A store with `limits`.
    pub fn new(limits: StoreLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(StoreState::default()),
        }
    }

    fn bucket_ms(&self) -> u64 {
        self.limits.bucket_secs.max(1).saturating_mul(1000)
    }

    /// A serialisable copy of the content (also available through [`CredStore::snapshot`]).
    pub fn to_snapshot(&self) -> StoreSnapshot {
        let st = self.state.lock();
        let buckets = st
            .buckets
            .iter()
            .map(|(&start_ms, b)| {
                let mut aggregates: Vec<AggregateSnapshot> = b
                    .aggs
                    .iter()
                    .map(|(d, a)| AggregateSnapshot {
                        dimension: d.clone(),
                        attempts: a.attempts,
                        first_ms: a.first,
                        last_ms: a.last,
                        usernames: a.users.entries(),
                        secrets: a.secrets.entries(),
                    })
                    .collect();
                aggregates.sort_by(|x, y| x.dimension.cmp(&y.dimension));
                BucketSnapshot {
                    start_ms,
                    aggregates,
                }
            })
            .collect();
        StoreSnapshot {
            version: STORE_SNAPSHOT_VERSION,
            bucket_secs: self.limits.bucket_secs.max(1),
            buckets,
            evicted_buckets: st.evicted_buckets,
            overflowed: st.overflowed,
            dropped_late: st.dropped_late,
            current_pepper: st
                .links
                .current
                .clone()
                .filter(|_| !st.links.order.is_empty()),
            hash_links: st.links.order.iter().cloned().collect(),
        }
    }

    /// Replaces the content with `snap` under this store's limits (also available through
    /// [`CredStore::restore`]). The newest buckets are kept; within a bucket the
    /// aggregates with the most attempts are kept; dimension values and user names are
    /// clipped to `max_key_bytes` (values that collide after clipping are summed). Refuses a
    /// snapshot of another version or bucket length.
    pub fn restore_snapshot(&self, snap: &StoreSnapshot) -> Result<StoreRestoreReport, StoreError> {
        if snap.version != STORE_SNAPSHOT_VERSION {
            return Err(StoreError(format!(
                "store snapshot version {} is not supported (expected {STORE_SNAPSHOT_VERSION})",
                snap.version
            )));
        }
        if snap.bucket_secs != self.limits.bucket_secs.max(1) {
            return Err(StoreError(format!(
                "store snapshot bucket length {} s differs from this store's {} s",
                snap.bucket_secs,
                self.limits.bucket_secs.max(1)
            )));
        }
        let bms = self.bucket_ms();
        let lim = &self.limits;
        let k = lim.top_k_capacity;
        let mut report = StoreRestoreReport::default();
        let mut st = StoreState {
            evicted_buckets: snap.evicted_buckets,
            overflowed: snap.overflowed,
            dropped_late: snap.dropped_late,
            ..StoreState::default()
        };
        // Oldest first, so that a smaller cap keeps the newest pairs.
        for (a, b) in &snap.hash_links {
            st.links.link(a, b, lim.max_hash_links);
        }
        st.links.current.clone_from(&snap.current_pepper);
        // Newest first, so the bucket and aggregate caps keep recent data.
        let mut order: Vec<&BucketSnapshot> = snap.buckets.iter().collect();
        order.sort_by_key(|b| std::cmp::Reverse(b.start_ms));
        let max_buckets = lim.max_buckets.max(1);
        let max_aggs = lim.max_aggregates.max(1);
        for bs in order {
            if st.buckets.len() >= max_buckets
                || bs.start_ms.checked_rem(bms) != Some(0)
                || st.buckets.contains_key(&bs.start_ms)
                || st.aggregates >= max_aggs
            {
                report.dropped_buckets = report.dropped_buckets.saturating_add(1);
                report.dropped_aggregates = report
                    .dropped_aggregates
                    .saturating_add(bs.aggregates.len());
                continue;
            }
            let mut ranked: Vec<&AggregateSnapshot> = bs.aggregates.iter().collect();
            // `All` first, then by attempts, then by dimension.
            ranked.sort_by(|a, b| {
                let all_a = a.dimension != Dimension::All;
                let all_b = b.dimension != Dimension::All;
                all_a
                    .cmp(&all_b)
                    .then_with(|| b.attempts.cmp(&a.attempts))
                    .then_with(|| a.dimension.cmp(&b.dimension))
            });
            let mut bucket = Bucket::default();
            for a in ranked {
                let dim = match &a.dimension {
                    Dimension::All => Dimension::All,
                    Dimension::Decoy(v) => Dimension::Decoy(clip(v, lim.max_key_bytes)),
                    Dimension::Product(v) => Dimension::Product(clip(v, lim.max_key_bytes)),
                    Dimension::Source(ip) => Dimension::Source(*ip),
                    Dimension::Other(v) => match v.as_str() {
                        "decoy" | "product" | "source" => Dimension::Other(v.clone()),
                        _ => {
                            report.dropped_aggregates = report.dropped_aggregates.saturating_add(1);
                            continue;
                        }
                    },
                };
                let ty = type_name(&dim);
                let exists = bucket.aggs.contains_key(&dim);
                if !exists && ty != "all" {
                    let type_count = bucket.per_type.get(ty).copied().unwrap_or(0);
                    let over_type = ty != "other" && type_count >= lim.max_values_per_bucket;
                    if over_type || st.aggregates >= max_aggs {
                        report.dropped_aggregates = report.dropped_aggregates.saturating_add(1);
                        continue;
                    }
                }
                let agg = bucket.aggs.entry(dim.clone()).or_insert_with(|| {
                    let e = bucket.per_type.entry(ty).or_insert(0);
                    *e = e.saturating_add(1);
                    st.aggregates = st.aggregates.saturating_add(1);
                    Aggregate::new(k)
                });
                agg.attempts = agg.attempts.saturating_add(a.attempts);
                if a.attempts > 0 {
                    agg.first = agg.first.min(a.first_ms);
                    agg.last = agg.last.max(a.last_ms);
                }
                let users = a.usernames.iter().map(|e| TopEntry {
                    value: clip(&e.value, lim.max_key_bytes),
                    count: e.count,
                    error: e.error,
                });
                let d1 = agg.users.restore(users);
                let d2 = agg.secrets.restore(a.secrets.iter().cloned());
                report.dropped_counters = report
                    .dropped_counters
                    .saturating_add(d1)
                    .saturating_add(d2);
            }
            if bucket.aggs.is_empty() {
                report.dropped_buckets = report.dropped_buckets.saturating_add(1);
                continue;
            }
            st.buckets.insert(bs.start_ms, bucket);
        }
        report.buckets = st.buckets.len();
        report.aggregates = st.aggregates;
        *self.state.lock() = st;
        Ok(report)
    }

    fn evict_oldest(st: &mut StoreState, keep: u64) -> bool {
        let Some((&oldest, _)) = st.buckets.iter().next() else {
            return false;
        };
        if oldest == keep {
            return false;
        }
        if let Some(b) = st.buckets.remove(&oldest) {
            st.aggregates = st.aggregates.saturating_sub(b.aggs.len());
            st.evicted_buckets = st.evicted_buckets.saturating_add(1);
        }
        true
    }
}

impl CredStore for InMemoryCredStore {
    fn ingest(&self, record: &CredentialRecord) -> Result<(), StoreError> {
        let t = record.context.observed_at.unix_millis();
        let bms = self.bucket_ms();
        let start = t.checked_div(bms).unwrap_or(0).saturating_mul(bms);
        let user = record
            .username
            .as_ref()
            .map(|u| clip(&u.to_lossy(), self.limits.max_key_bytes));
        let secret = record.secret.secret_hash.as_ref();
        let dims = [
            Dimension::All,
            Dimension::Decoy(clip(&record.context.decoy_id, self.limits.max_key_bytes)),
            Dimension::Source(record.context.source_ip),
        ]
        .into_iter()
        .chain(
            record
                .context
                .product
                .as_ref()
                .map(|p| Dimension::Product(clip(p, self.limits.max_key_bytes))),
        );
        let k = self.limits.top_k_capacity;
        let mut st = self.state.lock();
        // Hashes of the same secret under the other peppers of a rotation.
        let mut previous: Vec<KeyedHash> = Vec::new();
        if let Some(current) = secret {
            st.links.note_pepper(&current.key_id, t);
            for other in record
                .alt_hashes
                .iter()
                .filter_map(|a| a.secret_hash.as_ref())
            {
                st.links.link(current, other, self.limits.max_hash_links);
                previous.push(other.clone());
            }
        }
        if !st.buckets.contains_key(&start) {
            let cap = self.limits.max_buckets.max(1);
            if st.buckets.len() >= cap {
                // A late record older than every bucket held is not kept: making room for it
                // would drop newer data.
                if st
                    .buckets
                    .keys()
                    .next()
                    .is_some_and(|&oldest| start < oldest)
                {
                    st.dropped_late = st.dropped_late.saturating_add(1);
                    return Ok(());
                }
                while st.buckets.len() >= cap {
                    if !Self::evict_oldest(&mut st, start) {
                        break;
                    }
                }
            }
            st.buckets.insert(start, Bucket::default());
        }
        for dim in dims {
            let ty = type_name(&dim);
            let (exists, type_count) = st
                .buckets
                .get(&start)
                .map(|b| {
                    (
                        b.aggs.contains_key(&dim),
                        b.per_type.get(ty).copied().unwrap_or(0),
                    )
                })
                .unwrap_or((false, 0));
            let mut dim = dim;
            if !exists && ty != "all" {
                // Make room globally by dropping older buckets.
                while st.aggregates >= self.limits.max_aggregates.max(1) {
                    if !Self::evict_oldest(&mut st, start) {
                        break;
                    }
                }
                if type_count >= self.limits.max_values_per_bucket
                    || st.aggregates >= self.limits.max_aggregates.max(1)
                {
                    dim = Dimension::Other(ty.to_owned());
                    st.overflowed = st.overflowed.saturating_add(1);
                }
            }
            let Some(bucket) = st.buckets.get_mut(&start) else {
                break;
            };
            let mut created = false;
            let agg = bucket.aggs.entry(dim.clone()).or_insert_with(|| {
                created = true;
                Aggregate::new(k)
            });
            // What this aggregate counted under another pepper is the same secret.
            if let Some(current) = secret {
                for other in &previous {
                    agg.secrets.rename(other, current);
                }
            }
            agg.add(t, user.as_deref(), secret);
            if created {
                let ty_now = type_name(&dim);
                let e = bucket.per_type.entry(ty_now).or_insert(0);
                *e = e.saturating_add(1);
                st.aggregates = st.aggregates.saturating_add(1);
            }
        }
        Ok(())
    }

    fn query(
        &self,
        dimension: &Dimension,
        from: Timestamp,
        to: Timestamp,
        n: usize,
    ) -> Option<AggregateView> {
        let st = self.state.lock();
        let mut attempts = 0u64;
        let mut first = u64::MAX;
        let mut last = 0u64;
        let mut users = HashMap::new();
        let mut secrets = HashMap::new();
        let mut found = false;
        for (_, b) in st.buckets.range(from.unix_millis()..to.unix_millis()) {
            if let Some(a) = b.aggs.get(dimension) {
                found = true;
                attempts = attempts.saturating_add(a.attempts);
                first = first.min(a.first);
                last = last.max(a.last);
                a.users.merge_into(&mut users, Clone::clone);
                a.secrets
                    .merge_into(&mut secrets, |h| st.links.current(h).clone());
            }
        }
        if !found {
            return None;
        }
        Some(AggregateView {
            dimension: dimension.clone(),
            from,
            to,
            attempts,
            first_seen: (first != u64::MAX).then(|| Timestamp::from_unix_millis(first)),
            last_seen: (attempts > 0).then(|| Timestamp::from_unix_millis(last)),
            top_usernames: top(users, n),
            top_secrets: top(secrets, n),
        })
    }

    fn buckets(&self) -> Vec<Timestamp> {
        self.state
            .lock()
            .buckets
            .keys()
            .map(|&k| Timestamp::from_unix_millis(k))
            .collect()
    }

    fn purge_before(&self, before: Timestamp) -> usize {
        let bms = self.bucket_ms();
        let mut st = self.state.lock();
        let doomed: Vec<u64> = st
            .buckets
            .keys()
            .copied()
            .filter(|&s| s.saturating_add(bms) <= before.unix_millis())
            .collect();
        for s in &doomed {
            if let Some(b) = st.buckets.remove(s) {
                st.aggregates = st.aggregates.saturating_sub(b.aggs.len());
            }
        }
        doomed.len()
    }

    fn stats(&self) -> StoreStats {
        let st = self.state.lock();
        StoreStats {
            buckets: st.buckets.len(),
            aggregates: st.aggregates,
            evicted_buckets: st.evicted_buckets,
            overflowed: st.overflowed,
            dropped_late: st.dropped_late,
        }
    }

    fn snapshot(&self) -> Option<StoreSnapshot> {
        Some(self.to_snapshot())
    }

    fn restore(&self, snapshot: &StoreSnapshot) -> Result<StoreRestoreReport, StoreError> {
        self.restore_snapshot(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_saving_keeps_heavy_hitters() {
        let mut s: SpaceSaving<String> = SpaceSaving::new(4);
        for i in 0..1000 {
            s.add("heavy".into());
            s.add(format!("noise{i}"));
        }
        assert!(s.counts.len() <= 4);
        let mut acc = HashMap::new();
        s.merge_into(&mut acc, Clone::clone);
        let t = top(acc, 1);
        assert_eq!(t.first().map(|e| e.value.as_str()), Some("heavy"));
        assert!(t.first().is_some_and(|e| e.count >= 1000));
    }
}
