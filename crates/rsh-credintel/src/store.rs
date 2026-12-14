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

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::IpAddr;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::keys::KeyedHash;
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
        }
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

    fn merge_into(&self, acc: &mut HashMap<T, (u64, u64)>) {
        for (k, (c, e)) in &self.counts {
            let a = acc.entry(k.clone()).or_insert((0, 0));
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
                a.users.merge_into(&mut users);
                a.secrets.merge_into(&mut secrets);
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
        s.merge_into(&mut acc);
        let t = top(acc, 1);
        assert_eq!(t.first().map(|e| e.value.as_str()), Some("heavy"));
        assert!(t.first().is_some_and(|e| e.count >= 1000));
    }
}
