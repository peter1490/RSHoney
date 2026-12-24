//! The decoy's data: an immutable seeded dataset and, per principal, a bounded overlay of that
//! principal's writes. One principal's writes are visible to that principal on every later
//! connection and to nobody else; the seed is never altered.
//!
//! # Seed descriptor
//!
//! ```yaml
//! note: "where the data comes from"
//! databases:
//!   - db: 0
//!     keys:
//!       - { key: "user:1001", string: "alice" }
//!       - { key: "blob", string_hex: "00ff10" }
//!       - { key: "settings", hash: [["theme", "dark"], ["lang", "en"]] }
//!       - { key: "jobs", list: ["a", "b"] }
//!       - { key: "tags", set: ["x", "y"] }
//!       - { key: "session:9", string: "…", ttl_secs: 3600 }   # TTL re-arms: never expires
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::hash_value::HashValue;
use crate::state::MemoryState;
use crate::stream_data::{Group, NodeLimits};
pub use crate::values::StreamId;
use crate::values::{Score, Stream, ZSet};
use crate::waiting::Waiting;

/// A stored value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    /// String.
    Str(Bytes),
    /// Hash, fields in insertion order.
    Hash(Vec<(Bytes, Bytes)>),
    /// List.
    List(VecDeque<Bytes>),
    /// Set, members in insertion order.
    Set(Vec<Bytes>),
}

impl Data {
    /// `TYPE` name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Data::Str(_) => "string",
            Data::Hash(_) => "hash",
            Data::List(_) => "list",
            Data::Set(_) => "set",
        }
    }

    /// Approximate size in bytes.
    pub fn size(&self) -> usize {
        match self {
            Data::Str(b) => b.len(),
            Data::Hash(kv) => kv.iter().map(|(k, v)| k.len() + v.len() + 16).sum(),
            Data::List(v) => v.iter().map(|x| x.len() + 8).sum(),
            Data::Set(v) => v.iter().map(|x| x.len() + 8).sum(),
        }
    }
}

/// A key's value and expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Value.
    pub data: Data,
    /// Absolute expiry, Unix milliseconds.
    pub expire_at_ms: Option<u64>,
}

/// A stream with everything the engine keeps of it: [`View::export`] gives it, and
/// [`View::import`] takes it back exactly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamData {
    /// Entries in identifier order: identifier, then fields and values as sent.
    pub entries: Vec<(StreamId, Vec<(Bytes, Bytes)>)>,
    /// The last identifier given out; it outlives the entries.
    pub last_id: StreamId,
    /// Entries added since the stream was created.
    pub entries_added: u64,
    /// The largest identifier ever removed.
    pub max_deleted: StreamId,
    /// Consumer groups: name and last delivered identifier. A group's consumers, pending
    /// entries and read counter are not carried: an imported group has none.
    pub groups: Vec<(Bytes, StreamId)>,
}

/// A sorted set or a stream: the types kept beside [`Data`], which callers match
/// exhaustively.
#[derive(Clone, Debug, PartialEq)]
pub enum Collection {
    /// Members and scores, lowest first, ties by member.
    SortedSet(Vec<(Bytes, f64)>),
    /// A stream, which may hold no entry.
    Stream(StreamData),
}

/// A [`Collection`] and its expiry.
#[derive(Clone, Debug, PartialEq)]
pub struct CollectionEntry {
    /// Value.
    pub value: Collection,
    /// Absolute expiry, Unix milliseconds.
    pub expire_at_ms: Option<u64>,
}

/// A value over the bound given to [`View::export`]: it holds `bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLarge {
    /// Its size, as [`StoreLimits::max_bytes`] counts it.
    pub bytes: usize,
}

/// Why [`View::import`] did not write a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    /// The overlay cannot hold it.
    #[error("the overlay is full")]
    Full,
    /// Not a value the engine can hold: an empty sorted set, a score that is not a number,
    /// a member or a group twice, identifiers out of order or after the last one.
    #[error("not a value the engine can hold")]
    Invalid,
}

impl Collection {
    /// The value the engine keeps for it.
    fn into_stored(self) -> Result<Stored, ImportError> {
        match self {
            Collection::SortedSet(members) => {
                let mut z = ZSet::default();
                for (member, score) in members {
                    let score = Score::new(score).ok_or(ImportError::Invalid)?;
                    if !z.insert(member, score) {
                        return Err(ImportError::Invalid);
                    }
                }
                if z.is_empty() {
                    return Err(ImportError::Invalid);
                }
                Ok(Stored::ZSet(z))
            }
            Collection::Stream(data) => {
                let mut s = Stream {
                    last_id: data.last_id,
                    entries_added: data.entries_added,
                    max_deleted: data.max_deleted,
                    ..Stream::default()
                };
                let mut previous = StreamId::MIN;
                for (id, fields) in data.entries {
                    if id <= previous || id > data.last_id || fields.is_empty() {
                        return Err(ImportError::Invalid);
                    }
                    previous = id;
                    s.append(id, fields, NodeLimits::default());
                }
                let mut names = std::collections::HashSet::new();
                if !data.groups.iter().all(|(name, _)| names.insert(name)) {
                    return Err(ImportError::Invalid);
                }
                s.groups = data
                    .groups
                    .into_iter()
                    .map(|(name, last)| Group::new(name, last, None))
                    .collect();
                Ok(Stored::Stream(s))
            }
        }
    }
}

/// A value of any type the engine keeps: the [`Data`] types, sorted sets and streams. The
/// last two are kept beside [`Data`], which callers match exhaustively.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Stored {
    Str(Bytes),
    Hash(HashValue),
    List(VecDeque<Bytes>),
    Set(Vec<Bytes>),
    ZSet(ZSet),
    Stream(Stream),
}

impl Stored {
    /// `TYPE` name.
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Stored::Str(_) => "string",
            Stored::Hash(_) => "hash",
            Stored::List(_) => "list",
            Stored::Set(_) => "set",
            Stored::ZSet(_) => "zset",
            Stored::Stream(_) => "stream",
        }
    }

    /// What one look at or rewrite of the value costs, in bytes, without walking it: the
    /// length of a string, a fixed share for each element of a collection.
    pub(crate) fn weight(&self) -> usize {
        const ELEMENT: usize = 32;
        match self {
            Stored::Str(b) => b.len(),
            Stored::Hash(kv) => kv.len().saturating_mul(ELEMENT),
            Stored::List(v) => v.len().saturating_mul(ELEMENT),
            Stored::Set(v) => v.len().saturating_mul(ELEMENT),
            Stored::ZSet(z) => z.len().saturating_mul(ELEMENT),
            Stored::Stream(s) => s.len().saturating_mul(ELEMENT),
        }
    }

    /// Approximate size in bytes.
    pub(crate) fn size(&self) -> usize {
        match self {
            Stored::Str(b) => b.len(),
            Stored::Hash(kv) => kv.size(),
            Stored::List(v) => v.iter().map(|x| x.len() + 8).sum(),
            Stored::Set(v) => v.iter().map(|x| x.len() + 8).sum(),
            Stored::ZSet(z) => z.size(),
            Stored::Stream(s) => s.size(),
        }
    }

    fn into_data(self) -> Option<Data> {
        Some(match self {
            Stored::Str(b) => Data::Str(b),
            Stored::Hash(h) => Data::Hash(h.into_fields()),
            Stored::List(l) => Data::List(l),
            Stored::Set(m) => Data::Set(m),
            Stored::ZSet(_) | Stored::Stream(_) => return None,
        })
    }
}

impl From<Data> for Stored {
    fn from(d: Data) -> Self {
        match d {
            Data::Str(b) => Stored::Str(b),
            Data::Hash(h) => Stored::Hash(h.into()),
            Data::List(l) => Stored::List(l),
            Data::Set(m) => Stored::Set(m),
        }
    }
}

/// A key's value of any type and its expiry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Slot {
    pub(crate) data: Stored,
    pub(crate) expire_at_ms: Option<u64>,
}

impl Slot {
    fn into_entry(self) -> Option<Entry> {
        Some(Entry {
            data: self.data.into_data()?,
            expire_at_ms: self.expire_at_ms,
        })
    }
}

impl From<Entry> for Slot {
    fn from(e: Entry) -> Self {
        Slot {
            data: e.data.into(),
            expire_at_ms: e.expire_at_ms,
        }
    }
}

/// What `WATCH` remembers of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    version: u64,
    existed: bool,
}

#[derive(Debug)]
struct Watched {
    refs: u32,
    version: u64,
}

/// A seeded value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedValue {
    /// UTF-8 string.
    String(String),
    /// Binary string, hexadecimal.
    StringHex(String),
    /// Hash fields in order.
    Hash(Vec<(String, String)>),
    /// List.
    List(Vec<String>),
    /// Set members in order.
    Set(Vec<String>),
}

/// A seeded key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedKey {
    /// Key.
    pub key: String,
    /// Value.
    #[serde(flatten)]
    pub value: SeedValue,
    /// Re-arming TTL in seconds: the key shows a countdown but never expires.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Seeded keys of one database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedDb {
    /// Database index.
    pub db: u32,
    /// Keys.
    pub keys: Vec<SeedKey>,
}

/// The seed descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedDescriptor {
    /// Provenance note.
    pub note: String,
    /// Databases.
    pub databases: Vec<SeedDb>,
}

/// A seed descriptor that fails to load.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid keyspace seed: {0}")]
pub struct SeedError(pub String);

/// Bounds of the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreLimits {
    /// Principals with an overlay; the least recently used is dropped beyond this.
    pub max_principals: usize,
    /// Overlay entries (writes and deletions) per principal.
    pub max_keys: usize,
    /// Overlay bytes per principal.
    pub max_bytes: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_principals: 10_000,
            max_keys: 10_000,
            max_bytes: 8 << 20,
        }
    }
}

#[derive(Clone, Debug)]
struct SeedEntry {
    data: Data,
    ttl_ms: Option<u64>,
}

#[derive(Debug, Default)]
struct Overlay {
    entries: HashMap<(u32, Bytes), Option<Slot>>,
    flushed: BTreeSet<u32>,
    bytes: usize,
    last_used_ms: u64,
    /// Keys some connection watches; a change of one moves its version.
    watched: HashMap<(u32, Bytes), Watched>,
    /// Last access of a key (`OBJECT IDLETIME`), at most `max_keys` of them.
    access: HashMap<(u32, Bytes), u64>,
    /// Strings modified in place since they were written; a subset of `entries`. The value
    /// is the bytes allocated for one that was given room to grow, 0 otherwise.
    raw: HashMap<(u32, Bytes), u64>,
    /// How keys are counted while an LFU policy is in force.
    lfu: Option<Lfu>,
    /// Access frequency of a key, as the server's 8-bit counter, and when it last decayed;
    /// at most `max_keys` of them.
    frequency: HashMap<(u32, Bytes), (u8, u64)>,
    /// Commands blocked on keys of this view.
    waiting: Waiting,
    /// No entry expires before this: a full overlay is not searched for expired entries
    /// again until one can have expired. `None`: no entry expires.
    next_expiry_ms: Option<u64>,
    /// No hash field expires before this. `None`: no field expires.
    next_field_ms: Option<u64>,
}

/// The parameters of the server's access counter.
#[derive(Clone, Copy, Debug)]
struct Lfu {
    /// `lfu-log-factor`.
    factor: u64,
    /// `lfu-decay-time`, minutes.
    decay_minutes: u64,
    /// State of the generator that decides whether an access counts.
    random: u64,
}

/// The counter of a key as it is created.
const LFU_NEW: u8 = 5;

impl Overlay {
    /// Counts one access of `k` under an LFU policy: the more a key was counted, the less
    /// likely the next access counts. `written`: a write of a key without a counter makes it.
    fn count_access(&mut self, k: &(u32, Bytes), now_ms: u64, written: bool, max_keys: usize) {
        let Some(lfu) = self.lfu.as_mut() else {
            return;
        };
        let Some((counter, at)) = self.frequency.get_mut(k) else {
            if self.frequency.len() < max_keys {
                // A key written before the policy was chosen counts from nothing.
                let first = if written { LFU_NEW } else { 1 };
                self.frequency.insert(k.clone(), (first, now_ms));
            }
            return;
        };
        *counter = decayed(*counter, *at, now_ms, lfu.decay_minutes);
        *at = now_ms;
        // xorshift64.
        lfu.random ^= lfu.random << 13;
        lfu.random ^= lfu.random >> 7;
        lfu.random ^= lfu.random << 17;
        let base = u64::from(counter.saturating_sub(LFU_NEW));
        let odds = base.saturating_mul(lfu.factor).saturating_add(1);
        if lfu.random % odds == 0 {
            *counter = counter.saturating_add(1);
        }
    }

    /// Records that an entry now expires at `at`.
    fn expires(&mut self, at: Option<u64>) {
        if let Some(at) = at {
            self.next_expiry_ms = Some(self.next_expiry_ms.map_or(at, |n| n.min(at)));
        }
    }

    /// Records the expiries of a hash's fields that a written value holds.
    fn fields_expire(&mut self, e: Option<&Slot>) {
        if let Some(Stored::Hash(h)) = e.map(|e| &e.data)
            && let Some(at) = h.next_expiry()
        {
            self.next_field_ms = Some(self.next_field_ms.map_or(at, |n| n.min(at)));
        }
    }
}

fn entry_size(key: &Bytes, e: &Option<Slot>) -> usize {
    key.len() + 32 + e.as_ref().map_or(0, |e| e.data.size())
}

/// Counters behind `INFO`.
#[derive(Debug, Default)]
pub struct Counters {
    /// Commands processed.
    pub commands: AtomicU64,
    /// Connections received.
    pub connections: AtomicU64,
    /// Connections open now.
    pub clients: AtomicU64,
    /// Key lookups that found a key.
    pub hits: AtomicU64,
    /// Key lookups that found nothing.
    pub misses: AtomicU64,
}

/// Calls of one command since the store started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommandStat {
    /// Calls executed.
    pub calls: u64,
    /// Modelled microseconds spent.
    pub usec: u64,
    /// Calls refused before execution.
    pub rejected: u64,
    /// Executed calls that answered an error.
    pub failed: u64,
}

/// Per-command and per-error statistics, bounded by the caller's limits.
#[derive(Debug, Default)]
pub struct Stats {
    inner: Mutex<StatsInner>,
}

#[derive(Debug, Default)]
struct StatsInner {
    commands: HashMap<String, CommandStat>,
    errors: BTreeMap<String, u64>,
    error_total: u64,
}

impl Stats {
    /// Updates `name`'s statistics; a new name is added only below `max_names`.
    pub fn command(&self, name: &str, max_names: usize, f: impl FnOnce(&mut CommandStat)) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = g.commands.get_mut(name) {
            f(c);
        } else if g.commands.len() < max_names {
            let mut c = CommandStat::default();
            f(&mut c);
            g.commands.insert(name.to_owned(), c);
        }
    }

    /// Counts one error reply with `code`; a new code is tracked only below `max_codes`.
    pub fn error(&self, code: &str, max_codes: usize) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.error_total = g.error_total.saturating_add(1);
        if let Some(n) = g.errors.get_mut(code) {
            *n = n.saturating_add(1);
        } else if g.errors.len() < max_codes {
            g.errors.insert(code.to_owned(), 1);
        }
    }

    /// Statistics of `name`.
    pub fn command_stat(&self, name: &str) -> Option<CommandStat> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.commands.get(name).copied()
    }

    /// Error counts by code, and the total of error replies.
    pub fn errors(&self) -> (BTreeMap<String, u64>, u64) {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (g.errors.clone(), g.error_total)
    }
}

/// Seed, overlays and counters shared by every connection to one decoy.
#[derive(Debug)]
pub struct Store {
    seed: Vec<BTreeMap<Bytes, SeedEntry>>,
    overlays: Mutex<HashMap<String, Overlay>>,
    limits: StoreLimits,
    started_ms: u64,
    stats: Stats,
    /// Server-wide state of the connections that bring no [`crate::state::SharedState`] of
    /// their own.
    state: MemoryState,
    /// Held while commands waiting on keys are queued, served or taken out again.
    serving: Mutex<()>,
    next_waiter: AtomicU64,
    /// `INFO` counters.
    pub counters: Counters,
}

/// Commands kept for a slow replica by the store's default replication stream.
const FEED_CAPACITY: usize = 1024;

/// The overlay is full: the write is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// Unix milliseconds of `t`.
pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

impl Store {
    /// A store over `seed`, created at `now`.
    pub fn new(
        seed: &SeedDescriptor,
        limits: StoreLimits,
        now: SystemTime,
    ) -> Result<Self, SeedError> {
        let mut dbs: Vec<BTreeMap<Bytes, SeedEntry>> = Vec::new();
        for d in &seed.databases {
            let idx = usize::try_from(d.db).map_err(|_| SeedError("db index".into()))?;
            if idx >= 1024 {
                return Err(SeedError(format!("db {} out of range", d.db)));
            }
            if dbs.len() <= idx {
                dbs.resize_with(idx + 1, BTreeMap::new);
            }
            for k in &d.keys {
                let data = match &k.value {
                    SeedValue::String(s) => Data::Str(Bytes::from(s.clone())),
                    SeedValue::StringHex(h) => Data::Str(Bytes::from(
                        crate::parse_hex(h)
                            .map_err(|e| SeedError(format!("key {}: {e}", k.key)))?,
                    )),
                    SeedValue::Hash(kv) => Data::Hash(
                        kv.iter()
                            .map(|(f, v)| (Bytes::from(f.clone()), Bytes::from(v.clone())))
                            .collect(),
                    ),
                    SeedValue::List(v) => {
                        Data::List(v.iter().map(|x| Bytes::from(x.clone())).collect())
                    }
                    SeedValue::Set(v) => {
                        let mut out: Vec<Bytes> = Vec::new();
                        for x in v {
                            let b = Bytes::from(x.clone());
                            if !out.contains(&b) {
                                out.push(b);
                            }
                        }
                        Data::Set(out)
                    }
                };
                let ttl_ms = match k.ttl_secs {
                    Some(0) => {
                        return Err(SeedError(format!("key {}: ttl_secs must be > 0", k.key)));
                    }
                    Some(s) => Some(s.saturating_mul(1000)),
                    None => None,
                };
                if let Some(db) = dbs.get_mut(idx) {
                    db.insert(Bytes::from(k.key.clone()), SeedEntry { data, ttl_ms });
                }
            }
        }
        Ok(Self {
            seed: dbs,
            overlays: Mutex::new(HashMap::new()),
            limits,
            started_ms: unix_ms(now),
            stats: Stats::default(),
            state: MemoryState::new(limits.max_principals, FEED_CAPACITY),
            serving: Mutex::new(()),
            next_waiter: AtomicU64::new(0),
            counters: Counters::default(),
        })
    }

    /// A store from a YAML seed descriptor.
    pub fn from_yaml(text: &str, limits: StoreLimits, now: SystemTime) -> Result<Self, SeedError> {
        let d: SeedDescriptor =
            crate::yaml::from_str(text).map_err(|e| SeedError(e.to_string()))?;
        Self::new(&d, limits, now)
    }

    /// An empty store.
    pub fn empty(limits: StoreLimits, now: SystemTime) -> Self {
        Self {
            seed: Vec::new(),
            overlays: Mutex::new(HashMap::new()),
            limits,
            started_ms: unix_ms(now),
            stats: Stats::default(),
            state: MemoryState::new(limits.max_principals, FEED_CAPACITY),
            serving: Mutex::new(()),
            next_waiter: AtomicU64::new(0),
            counters: Counters::default(),
        }
    }

    /// Bytes one overlay holds at most.
    pub(crate) fn max_bytes(&self) -> usize {
        self.limits.max_bytes
    }

    /// Creation time, Unix milliseconds.
    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }

    /// Command and error statistics.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The store's own server-wide state (one per scope, at most `max_principals` scopes): the
    /// default [`crate::RedisHandler::shared_state`].
    pub fn shared_state(&self) -> &MemoryState {
        &self.state
    }

    /// Runs `f` on `principal`'s view at `now_ms`.
    pub fn with_view<R>(
        &self,
        principal: &str,
        now_ms: u64,
        f: impl FnOnce(&mut View<'_>) -> R,
    ) -> R {
        let mut g = self.overlays.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.contains_key(principal)
            && g.len() >= self.limits.max_principals
            && let Some(oldest) = g
                .iter()
                .min_by_key(|(_, o)| o.last_used_ms)
                .map(|(k, _)| k.clone())
        {
            g.remove(&oldest);
        }
        let ov = g.entry(principal.to_owned()).or_default();
        ov.last_used_ms = now_ms;
        let mut v = View {
            seed: &self.seed,
            ov,
            limits: self.limits,
            now_ms,
            started_ms: self.started_ms,
            worked: 0,
        };
        v.expire_fields();
        f(&mut v)
    }

    /// One connection at a time queues and serves blocked commands. Taken before the view,
    /// never while holding it.
    pub(crate) fn serving(&self) -> MutexGuard<'_, ()> {
        self.serving.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn waiter_id(&self) -> u64 {
        self.next_waiter.fetch_add(1, Ordering::Relaxed)
    }

    /// A key that `principal`'s blocked commands wait on was written. No use of the view.
    pub(crate) fn has_ready(&self, principal: &str) -> bool {
        self.overlays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(principal)
            .is_some_and(|o| o.waiting.has_ready())
    }

    /// Runs `f` on `principal`'s view if it still has one. No use of the view: when it was last
    /// used, which decides who makes room for a new principal, stays as it is.
    pub(crate) fn release(&self, principal: &str, f: impl FnOnce(&mut View<'_>)) {
        let mut g = self.overlays.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ov) = g.get_mut(principal) {
            let now_ms = ov.last_used_ms;
            f(&mut View {
                seed: &self.seed,
                ov,
                limits: self.limits,
                now_ms,
                started_ms: self.started_ms,
                worked: 0,
            });
        }
    }

    /// Principals with an overlay.
    pub fn principals(&self) -> usize {
        self.overlays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// One principal's view: overlay over seed.
pub struct View<'a> {
    seed: &'a [BTreeMap<Bytes, SeedEntry>],
    ov: &'a mut Overlay,
    limits: StoreLimits,
    now_ms: u64,
    started_ms: u64,
    /// Bytes of values looked at or written through this view (see [`Stored::weight`]).
    pub(crate) worked: usize,
}

/// `counter` after the minutes since `at`, one less for every `period` of them.
fn decayed(counter: u8, at: u64, now_ms: u64, period: u64) -> u8 {
    let periods = (now_ms.saturating_sub(at) / 60_000)
        .checked_div(period)
        .unwrap_or(0);
    counter.saturating_sub(u8::try_from(periods).unwrap_or(u8::MAX))
}

impl View<'_> {
    /// Marks the string at `key` as modified in place (held `raw` by the server). The next
    /// write of the key ends the mark.
    pub(crate) fn mark_raw(&mut self, db: u32, key: &[u8]) {
        let k = (db, Bytes::copy_from_slice(key));
        if self.ov.entries.contains_key(&k) {
            self.ov.raw.entry(k).or_insert(0);
        }
    }

    /// `key` was modified in place since it was last written.
    pub(crate) fn is_raw(&self, db: u32, key: &[u8]) -> bool {
        self.ov.raw.contains_key(&(db, Bytes::copy_from_slice(key)))
    }

    /// Bytes allocated for the string at `key`, when it was given room to grow.
    pub(crate) fn grown(&self, db: u32, key: &[u8]) -> Option<u64> {
        self.ov
            .raw
            .get(&(db, Bytes::copy_from_slice(key)))
            .copied()
            .filter(|&n| n > 0)
    }

    /// Records the allocation of the raw string at `key`.
    pub(crate) fn set_grown(&mut self, db: u32, key: &[u8], bytes: u64) {
        if let Some(n) = self.ov.raw.get_mut(&(db, Bytes::copy_from_slice(key))) {
            *n = bytes;
        }
    }

    /// Starts or ends the access counting of an LFU policy: `factor`, decay minutes and the
    /// seed of the counter's chance. Counters are dropped when it ends.
    pub(crate) fn set_lfu(&mut self, parameters: Option<(u64, u64, u64)>) {
        match parameters {
            Some((factor, decay_minutes, seed)) => {
                let random = self.ov.lfu.map_or(seed.max(1), |l| l.random);
                self.ov.lfu = Some(Lfu {
                    factor,
                    decay_minutes,
                    random,
                });
            }
            None => {
                self.ov.lfu = None;
                self.ov.frequency.clear();
            }
        }
    }

    /// `OBJECT FREQ` of a key; 0 for one not counted since the policy was chosen.
    pub(crate) fn frequency(&self, db: u32, key: &[u8]) -> u8 {
        let Some(lfu) = self.ov.lfu else {
            return 0;
        };
        self.ov
            .frequency
            .get(&(db, Bytes::copy_from_slice(key)))
            .map_or(0, |&(counter, at)| {
                decayed(counter, at, self.now_ms, lfu.decay_minutes)
            })
    }
}

impl View<'_> {
    fn seed_entry(&self, db: u32, key: &[u8]) -> Option<Slot> {
        if self.ov.flushed.contains(&db) {
            return None;
        }
        let s = self.seed.get(usize::try_from(db).ok()?)?.get(key)?;
        let expire_at_ms = s.ttl_ms.map(|ttl| {
            let elapsed = self.now_ms.saturating_sub(self.started_ms);
            self.now_ms.saturating_add(ttl - elapsed % ttl)
        });
        Some(Slot {
            data: s.data.clone().into(),
            expire_at_ms,
        })
    }

    fn live(&self, e: &Slot) -> bool {
        e.expire_at_ms.is_none_or(|t| t > self.now_ms)
    }

    /// The sorted set or stream at `key`, copied when it holds at most `max_bytes` bytes (as
    /// [`StoreLimits::max_bytes`] counts them). `Ok(None)`: no key, or a key that
    /// [`View::get`] returns. Reading it counts as no access.
    pub fn export(
        &self,
        db: u32,
        key: &[u8],
        max_bytes: usize,
    ) -> Result<Option<CollectionEntry>, TooLarge> {
        self.peek_slot(db, key, |slot| {
            let Some(slot) = slot else {
                return Ok(None);
            };
            if !matches!(slot.data, Stored::ZSet(_) | Stored::Stream(_)) {
                return Ok(None);
            }
            let bytes = slot.data.size();
            if bytes > max_bytes {
                return Err(TooLarge { bytes });
            }
            let value = match &slot.data {
                Stored::ZSet(z) => {
                    Collection::SortedSet(z.iter().map(|(m, s)| (m.clone(), s)).collect())
                }
                Stored::Stream(s) => Collection::Stream(StreamData {
                    entries: s.entries.iter().map(|(id, f)| (*id, f.clone())).collect(),
                    last_id: s.last_id,
                    entries_added: s.entries_added,
                    max_deleted: s.max_deleted,
                    groups: s
                        .groups
                        .iter()
                        .map(|g| (g.name.clone(), g.last_id))
                        .collect(),
                }),
                _ => return Ok(None),
            };
            Ok(Some(CollectionEntry {
                value,
                expire_at_ms: slot.expire_at_ms,
            }))
        })
    }

    /// Writes a sorted set or stream over whatever `key` holds, within the overlay's bounds.
    pub fn import(
        &mut self,
        db: u32,
        key: &[u8],
        entry: CollectionEntry,
    ) -> Result<(), ImportError> {
        let data = entry.value.into_stored()?;
        let slot = Slot {
            data,
            expire_at_ms: entry.expire_at_ms,
        };
        self.set_slot(db, key, slot).map_err(|_| ImportError::Full)
    }

    /// The live entry of `key`. Sorted sets and streams are kept beside [`Data`] and are not
    /// returned: `None`, although [`View::keys`] lists them ([`View::export`] reads them).
    pub fn get(&self, db: u32, key: &[u8]) -> Option<Entry> {
        self.slot(db, key).and_then(Slot::into_entry)
    }

    /// The live value of `key`, of any type.
    pub(crate) fn slot(&self, db: u32, key: &[u8]) -> Option<Slot> {
        match self.ov.entries.get(&(db, Bytes::copy_from_slice(key))) {
            Some(Some(e)) if self.live(e) => Some(e.clone()),
            Some(_) => None,
            None => self.seed_entry(db, key),
        }
    }

    /// `key` is live.
    pub(crate) fn exists(&self, db: u32, key: &[u8]) -> bool {
        self.peek_slot(db, key, |e| e.is_some())
    }

    /// Runs `f` on the live value of `key` without copying a value of the overlay.
    pub(crate) fn peek_slot<R>(
        &self,
        db: u32,
        key: &[u8],
        f: impl FnOnce(Option<&Slot>) -> R,
    ) -> R {
        match self.ov.entries.get(&(db, Bytes::copy_from_slice(key))) {
            Some(Some(e)) if self.live(e) => f(Some(e)),
            Some(_) => f(None),
            None => f(self.seed_entry(db, key).as_ref()),
        }
    }

    /// Runs `f` on the live entry of `key`, as [`View::get`] returns it.
    pub fn peek<R>(&self, db: u32, key: &[u8], f: impl FnOnce(Option<&Entry>) -> R) -> R {
        f(self.get(db, key).as_ref())
    }

    /// Read-modify-write of `key` in place. `f` sees the live entry (`None`: no key), may
    /// change, create or remove it (`None`), and returns its result with the bytes it added
    /// and removed, counted as [`Data::size`] counts them. `grow` is the most bytes the
    /// change may add: the write is refused before `f` runs when the overlay could not hold
    /// them. A sorted set or stream is seen as no key and is replaced only by a value.
    pub fn update<R>(
        &mut self,
        db: u32,
        key: &[u8],
        grow: usize,
        f: impl FnOnce(&mut Option<Entry>) -> (R, usize, usize),
    ) -> Result<R, Full> {
        self.update_slot(db, key, grow, |slot| {
            let other = slot
                .as_ref()
                .is_some_and(|s| matches!(s.data, Stored::ZSet(_) | Stored::Stream(_)));
            // What a hash keeps beside its pairs, which an entry does not carry.
            let kept = match slot.as_ref().map(|s| &s.data) {
                Some(Stored::Hash(h)) if h.has_times() => Some(h.clone()),
                _ => None,
            };
            let mut entry = if other {
                None
            } else {
                slot.take().and_then(Slot::into_entry)
            };
            let (r, added, removed) = f(&mut entry);
            if let Some(e) = entry {
                let mut next = Slot::from(e);
                if let (Some(old), Stored::Hash(h)) = (&kept, &mut next.data) {
                    h.adopt(old);
                }
                *slot = Some(next);
            }
            (r, added, removed)
        })
    }

    /// Read-modify-write of a value of any type, without copying it. `f` reports the bytes it
    /// added and removed; a change that leaves both at zero and keeps the key counts as no
    /// change.
    pub(crate) fn update_slot<R>(
        &mut self,
        db: u32,
        key: &[u8],
        grow: usize,
        f: impl FnOnce(&mut Option<Slot>) -> (R, usize, usize),
    ) -> Result<R, Full> {
        let k = (db, Bytes::copy_from_slice(key));
        let now = self.now_ms;
        let max_bytes = self.limits.max_bytes;
        let in_seed = self.in_seed(db, key);
        if self.ov.entries.len() >= self.limits.max_keys
            || self
                .ov
                .bytes
                .saturating_add(grow)
                .saturating_add(entry_size(&k.1, &None))
                > max_bytes
        {
            self.drop_expired();
        }
        let Some(slot) = self.ov.entries.get_mut(&k) else {
            // First change of the key in this overlay: from a copy of the seed entry.
            let mut cur = self.seed_entry(db, key);
            let had = cur.is_some();
            let base = entry_size(&k.1, &cur);
            if self.ov.bytes.saturating_add(base).saturating_add(grow) > max_bytes
                || self.ov.entries.len() >= self.limits.max_keys
            {
                return Err(Full);
            }
            let (r, added, removed) = f(&mut cur);
            if added != 0 || removed != 0 || had != cur.is_some() {
                self.put(db, k.1, cur)?;
            }
            return Ok(r);
        };
        if slot
            .as_ref()
            .is_some_and(|e| e.expire_at_ms.is_some_and(|t| t <= now))
        {
            let old = slot.as_ref().map_or(0, |e| e.data.size());
            *slot = None;
            self.ov.bytes = self.ov.bytes.saturating_sub(old);
        }
        if self.ov.bytes.saturating_add(grow) > max_bytes {
            return Err(Full);
        }
        // A tombstone costs what a key does (`entry_size`): only the value changes.
        let had = slot.is_some();
        let (r, added, removed) = f(slot);
        self.worked = self
            .worked
            .saturating_add(slot.as_ref().map_or(0, |e| e.data.weight()));
        let emptied = slot.is_none();
        let at = slot.as_ref().and_then(|e| e.expire_at_ms);
        let fields_at = slot.as_ref().and_then(|e| match &e.data {
            Stored::Hash(h) => h.next_expiry(),
            _ => None,
        });
        self.ov.expires(at);
        if let Some(at) = fields_at {
            self.ov.next_field_ms = Some(self.ov.next_field_ms.map_or(at, |n| n.min(at)));
        }
        self.ov.bytes = self.ov.bytes.saturating_add(added).saturating_sub(removed);
        // A removed key that the seed does not hold needs no tombstone.
        if emptied
            && !in_seed
            && let Some(old) = self.ov.entries.remove(&k)
        {
            self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k.1, &old));
        }
        if added != 0 || removed != 0 || had == emptied {
            self.modified(&k);
        }
        Ok(r)
    }

    /// The seed holds `key` (live or not).
    fn in_seed(&self, db: u32, key: &[u8]) -> bool {
        !self.ov.flushed.contains(&db)
            && usize::try_from(db)
                .ok()
                .and_then(|i| self.seed.get(i))
                .is_some_and(|s| s.contains_key(key))
    }

    /// The commands blocked on keys of this view.
    pub(crate) fn waiting(&mut self) -> &mut Waiting {
        &mut self.ov.waiting
    }

    /// Records a change of `k`: watchers, blocked commands, idle time.
    fn modified(&mut self, k: &(u32, Bytes)) {
        self.ov.waiting.written(k);
        if let Some(w) = self.ov.watched.get_mut(k) {
            w.version = w.version.saturating_add(1);
        }
        self.record_access(k.clone(), true);
    }

    /// Writes `key`.
    pub fn set(&mut self, db: u32, key: &[u8], entry: Entry) -> Result<(), Full> {
        self.set_slot(db, key, entry.into())
    }

    /// Writes a value of any type.
    pub(crate) fn set_slot(&mut self, db: u32, key: &[u8], slot: Slot) -> Result<(), Full> {
        self.put(db, Bytes::copy_from_slice(key), Some(slot))
    }

    /// Deletes `key`; true if it existed.
    pub fn del(&mut self, db: u32, key: &[u8]) -> Result<bool, Full> {
        if !self.exists(db, key) {
            return Ok(false);
        }
        let k = Bytes::copy_from_slice(key);
        let in_seed = self.seed_entry(db, key).is_some();
        if in_seed {
            self.put(db, k, None)?;
        } else {
            let k = (db, k);
            if let Some(old) = self.ov.entries.remove(&k) {
                self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k.1, &old));
            }
            self.modified(&k);
            self.ov.access.remove(&k);
            self.ov.frequency.remove(&k);
            self.ov.raw.remove(&k);
        }
        Ok(true)
    }

    fn put(&mut self, db: u32, key: Bytes, e: Option<Slot>) -> Result<(), Full> {
        self.worked = self
            .worked
            .saturating_add(e.as_ref().map_or(0, |e| e.data.weight()));
        let new = entry_size(&key, &e);
        let k = (db, key);
        self.ov.raw.remove(&k);
        // The overlay's size with the entry written, when it fits.
        let fits = |v: &Self| {
            let old = v.ov.entries.get(&k).map(|o| entry_size(&k.1, o));
            let bytes = v.ov.bytes.saturating_sub(old.unwrap_or(0));
            let bytes = bytes.saturating_add(new);
            let room = old.is_some() || v.ov.entries.len() < v.limits.max_keys;
            (room && bytes <= v.limits.max_bytes).then_some(bytes)
        };
        let bytes = match fits(self) {
            Some(n) => n,
            None => {
                self.drop_expired();
                fits(self).ok_or(Full)?
            }
        };
        self.ov.bytes = bytes;
        self.ov.expires(e.as_ref().and_then(|e| e.expire_at_ms));
        self.ov.fields_expire(e.as_ref());
        let gone = e.is_none();
        self.ov.entries.insert(k.clone(), e);
        self.modified(&k);
        if gone {
            self.ov.access.remove(&k);
            self.ov.frequency.remove(&k);
        }
        Ok(())
    }

    /// Takes the seed's entry of `key` into the overlay as it is, so that a change inside the
    /// value that leaves its size (a consumer group's) is kept. Nobody waiting is woken.
    pub(crate) fn own(&mut self, db: u32, key: &[u8]) -> Result<(), Full> {
        let k = (db, Bytes::copy_from_slice(key));
        if self.ov.entries.contains_key(&k) {
            return Ok(());
        }
        let Some(entry) = self.seed_entry(db, key) else {
            return Ok(());
        };
        let entry = Some(entry);
        let bytes = self.ov.bytes.saturating_add(entry_size(&k.1, &entry));
        if bytes > self.limits.max_bytes || self.ov.entries.len() >= self.limits.max_keys {
            return Err(Full);
        }
        self.ov.bytes = bytes;
        self.ov.entries.insert(k, entry);
        Ok(())
    }

    /// Forgets expired entries: the client no longer sees them, and they must not keep the
    /// overlay full. A key the seed holds stays deleted.
    fn drop_expired(&mut self) {
        let now = self.now_ms;
        if self.ov.next_expiry_ms.is_none_or(|t| t > now) {
            return;
        }
        let mut gone: Vec<(u32, Bytes)> = Vec::new();
        let mut next: Option<u64> = None;
        for (k, e) in &self.ov.entries {
            match e.as_ref().and_then(|e| e.expire_at_ms) {
                Some(at) if at <= now => gone.push(k.clone()),
                Some(at) => next = Some(next.map_or(at, |n| n.min(at))),
                None => {}
            }
        }
        self.ov.next_expiry_ms = next;
        for k in gone {
            if let Some(old) = self.ov.entries.remove(&k) {
                self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k.1, &old));
            }
            self.ov.access.remove(&k);
            self.ov.frequency.remove(&k);
            self.ov.raw.remove(&k);
            if self.in_seed(k.0, &k.1) {
                self.ov.bytes = self.ov.bytes.saturating_add(entry_size(&k.1, &None));
                self.ov.entries.insert(k, None);
            }
        }
    }

    /// Removes the hash fields whose time has come, and the hashes this empties: every use of
    /// the view sees them gone, as if the server's active expiry had just run. A change of a
    /// watched key breaks the watch; it is no access.
    fn expire_fields(&mut self) {
        let now = self.now_ms;
        if self.ov.next_field_ms.is_none_or(|t| t > now) {
            return;
        }
        let mut due: Vec<(u32, Bytes)> = Vec::new();
        let mut next: Option<u64> = None;
        for (k, e) in &self.ov.entries {
            if let Some(Stored::Hash(h)) = e.as_ref().map(|e| &e.data)
                && let Some(at) = h.next_expiry()
            {
                if at <= now {
                    due.push(k.clone());
                } else {
                    next = Some(next.map_or(at, |n| n.min(at)));
                }
            }
        }
        for k in due {
            let in_seed = self.in_seed(k.0, &k.1);
            let Some(entry) = self.ov.entries.get_mut(&k) else {
                continue;
            };
            let Some(slot) = entry else {
                continue;
            };
            let Stored::Hash(h) = &mut slot.data else {
                continue;
            };
            let before = h.size();
            h.purge(now);
            let after = h.size();
            if let Some(at) = h.next_expiry() {
                next = Some(next.map_or(at, |n| n.min(at)));
            }
            let emptied = h.is_empty();
            self.ov.bytes = self.ov.bytes.saturating_sub(before).saturating_add(after);
            if emptied {
                *entry = None;
                self.ov.bytes = self.ov.bytes.saturating_sub(after);
                self.ov.access.remove(&k);
                if !in_seed && let Some(old) = self.ov.entries.remove(&k) {
                    self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k.1, &old));
                }
            }
            self.ov.waiting.written(&k);
            if let Some(w) = self.ov.watched.get_mut(&k) {
                w.version = w.version.saturating_add(1);
            }
        }
        self.ov.next_field_ms = next;
    }

    /// The hash fields of `key` that expire, with their times in Unix milliseconds. Field
    /// expiry is kept beside [`Data::Hash`]: a caller that saves a hash saves these too.
    pub fn field_expiries(&self, db: u32, key: &[u8]) -> Vec<(Bytes, u64)> {
        self.peek_slot(db, key, |e| match e.map(|e| &e.data) {
            Some(Stored::Hash(h)) => h.expiries(),
            _ => Vec::new(),
        })
    }

    /// Gives fields of the hash at `key` an expiry (Unix milliseconds); fields it does not
    /// hold are passed over. [`ImportError::Full`]: the overlay has no room.
    pub fn set_field_expiries(
        &mut self,
        db: u32,
        key: &[u8],
        times: &[(Bytes, u64)],
    ) -> Result<(), ImportError> {
        let Some(mut slot) = self.slot(db, key) else {
            return Ok(());
        };
        let Stored::Hash(h) = &mut slot.data else {
            return Ok(());
        };
        let index: HashMap<&Bytes, u64> = times.iter().map(|(f, t)| (f, *t)).collect();
        let fields: Vec<Bytes> = h.iter().map(|(f, _)| f.clone()).collect();
        for f in fields {
            if let Some(&at) = index.get(&f)
                && let Some(i) = h.iter().position(|(have, _)| *have == f)
            {
                // The saved order is already the order the fields had.
                h.set_expiry(i, Some(at), false);
            }
        }
        self.set_slot(db, key, slot).map_err(|_| ImportError::Full)
    }

    /// `key` was last accessed `ms` ago (`RESTORE … IDLETIME`).
    pub(crate) fn set_idle(&mut self, db: u32, key: &[u8], ms: u64) {
        let at = self.now_ms.saturating_sub(ms);
        if let Some(t) = self.ov.access.get_mut(&(db, Bytes::copy_from_slice(key))) {
            *t = at;
        }
    }

    /// Marks `key` as just accessed.
    pub(crate) fn touch(&mut self, db: u32, key: &[u8]) {
        self.record_access((db, Bytes::copy_from_slice(key)), false);
    }

    fn record_access(&mut self, k: (u32, Bytes), written: bool) {
        self.ov
            .count_access(&k, self.now_ms, written, self.limits.max_keys);
        if let Some(t) = self.ov.access.get_mut(&k) {
            *t = self.now_ms;
        } else if self.ov.access.len() < self.limits.max_keys {
            self.ov.access.insert(k, self.now_ms);
        }
    }

    /// Milliseconds since the last access (since the store started for a key never accessed).
    pub(crate) fn idle_ms(&self, db: u32, key: &[u8]) -> u64 {
        let at = self
            .ov
            .access
            .get(&(db, Bytes::copy_from_slice(key)))
            .copied()
            .unwrap_or(self.started_ms);
        self.now_ms.saturating_sub(at)
    }

    /// `key` is the seed's, not written or deleted in this view.
    pub(crate) fn is_seeded(&self, db: u32, key: &[u8]) -> bool {
        self.in_seed(db, key)
            && !self
                .ov
                .entries
                .contains_key(&(db, Bytes::copy_from_slice(key)))
    }

    /// Starts watching `key`; `None` when `max_keys` keys are watched already.
    pub(crate) fn watch(&mut self, db: u32, key: &[u8]) -> Option<Mark> {
        let existed = self.exists(db, key);
        let k = (db, Bytes::copy_from_slice(key));
        if !self.ov.watched.contains_key(&k) && self.ov.watched.len() >= self.limits.max_keys {
            return None;
        }
        let w = self.ov.watched.entry(k).or_insert(Watched {
            refs: 0,
            version: 0,
        });
        w.refs = w.refs.saturating_add(1);
        Some(Mark {
            version: w.version,
            existed,
        })
    }

    /// Ends one watch of `key`.
    pub(crate) fn unwatch(&mut self, db: u32, key: &[u8]) {
        let k = (db, Bytes::copy_from_slice(key));
        if let Some(w) = self.ov.watched.get_mut(&k) {
            w.refs = w.refs.saturating_sub(1);
            if w.refs == 0 {
                self.ov.watched.remove(&k);
            }
        }
    }

    /// `key` changed, appeared or expired since `mark`.
    pub(crate) fn watch_broken(&self, db: u32, key: &[u8], mark: Mark) -> bool {
        let version = self
            .ov
            .watched
            .get(&(db, Bytes::copy_from_slice(key)))
            .map(|w| w.version);
        version != Some(mark.version) || self.exists(db, key) != mark.existed
    }

    /// Live keys of `db`, sorted.
    pub fn keys(&self, db: u32) -> Vec<Bytes> {
        let mut out = BTreeSet::new();
        if !self.ov.flushed.contains(&db)
            && let Some(s) = usize::try_from(db).ok().and_then(|i| self.seed.get(i))
        {
            for k in s.keys() {
                if !self.ov.entries.contains_key(&(db, k.clone())) {
                    out.insert(k.clone());
                }
            }
        }
        for ((d, k), e) in &self.ov.entries {
            if *d == db && e.as_ref().is_some_and(|e| self.live(e)) {
                out.insert(k.clone());
            }
        }
        out.into_iter().collect()
    }

    /// Number of live keys and of those with an expiry.
    pub fn counts(&self, db: u32) -> (usize, usize) {
        let keys = self.keys(db);
        let expires = keys
            .iter()
            .filter(|k| self.peek_slot(db, k, |e| e.is_some_and(|e| e.expire_at_ms.is_some())))
            .count();
        (keys.len(), expires)
    }

    /// Live hashes of `db` that `INFO keyspace` counts under `subexpiry`.
    pub fn hashes_with_expiries(&self, db: u32) -> usize {
        self.ov
            .entries
            .iter()
            .filter(|((d, _), e)| {
                *d == db
                    && e.as_ref().is_some_and(|e| {
                        self.live(e) && matches!(&e.data, Stored::Hash(h) if h.listed())
                    })
            })
            .count()
    }

    /// Empties `db` for this principal.
    pub fn flush(&mut self, db: u32) {
        // Watchers of keys that exist see the flush.
        let present: Vec<(u32, Bytes)> = self
            .ov
            .watched
            .keys()
            .filter(|(d, k)| *d == db && self.exists(db, k))
            .cloned()
            .collect();
        for k in present {
            self.modified(&k);
        }
        self.ov.access.retain(|(d, _), _| *d != db);
        self.ov.frequency.retain(|(d, _), _| *d != db);
        self.ov.raw.retain(|(d, _), _| *d != db);
        let gone: Vec<(u32, Bytes)> = self
            .ov
            .entries
            .keys()
            .filter(|(d, _)| *d == db)
            .cloned()
            .collect();
        for k in gone {
            if let Some(e) = self.ov.entries.remove(&k) {
                self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k.1, &e));
            }
        }
        self.ov.flushed.insert(db);
        // Who waits for a group of a stream that is gone is told so at once.
        self.ov.waiting.flushed(db);
    }

    /// Exchanges the contents of two databases for this principal. `Err`: the overlay cannot
    /// hold both, and nothing changed.
    pub(crate) fn swap(&mut self, a: u32, b: u32) -> Result<(), Full> {
        if a == b {
            return Ok(());
        }
        let take = |v: &Self, db: u32| -> Vec<(Bytes, Slot)> {
            v.keys(db)
                .into_iter()
                .filter_map(|k| v.slot(db, &k).map(|s| (k, s)))
                .collect()
        };
        let (of_a, of_b) = (take(self, a), take(self, b));
        // Both databases become entries of the overlay.
        let (mut entries, mut bytes) = (0usize, 0usize);
        for ((d, k), e) in &self.ov.entries {
            if *d != a && *d != b {
                entries = entries.saturating_add(1);
                bytes = bytes.saturating_add(entry_size(k, e));
            }
        }
        for (k, s) in of_a.iter().chain(&of_b) {
            entries = entries.saturating_add(1);
            bytes = bytes.saturating_add(k.len() + 32 + s.data.size());
        }
        if entries > self.limits.max_keys || bytes > self.limits.max_bytes {
            return Err(Full);
        }
        self.flush(a);
        self.flush(b);
        for (k, s) in of_a {
            self.put(b, k, Some(s))?;
        }
        for (k, s) in of_b {
            self.put(a, k, Some(s))?;
        }
        self.ov.waiting.swapped(a, b);
        Ok(())
    }

    /// Every live entry of databases `0..databases` that [`View::get`] returns.
    pub fn dump(&self, databases: u32) -> Vec<(u32, Vec<(Bytes, Entry)>)> {
        (0..databases)
            .filter_map(|db| {
                let keys = self.keys(db);
                if keys.is_empty() {
                    return None;
                }
                Some((
                    db,
                    keys.into_iter()
                        .filter_map(|k| self.get(db, &k).map(|e| (k, e)))
                        .collect(),
                ))
            })
            .collect()
    }

    /// Every live value of databases `0..databases`, for persistence content.
    pub(crate) fn dump_slots(&self, databases: u32) -> Vec<(u32, Vec<(Bytes, Slot)>)> {
        (0..databases)
            .filter_map(|db| {
                let keys = self.keys(db);
                if keys.is_empty() {
                    return None;
                }
                Some((
                    db,
                    keys.into_iter()
                        .filter_map(|k| self.slot(db, &k).map(|e| (k, e)))
                        .collect(),
                ))
            })
            .collect()
    }

    /// Current time of the view.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

/// Glob matching as used by `KEYS`, `SCAN MATCH` and `CONFIG GET`: `*`, `?`, `[…]` (ranges,
/// `^` negation) and `\` escapes. Patterns longer than 4096 bytes only match themselves.
pub fn glob_match(pattern: &[u8], s: &[u8], nocase: bool) -> bool {
    glob_counted(pattern, s, nocase).0
}

/// Pattern bytes a match may look at, for each byte of the text and besides. A pattern of
/// stars or of long classes can otherwise ask for the product of both lengths, for every key
/// of a `KEYS`; past the budget the text does not match.
const GLOB_STEPS_PER_BYTE: usize = 64;
const GLOB_STEPS: usize = 8192;

/// [`glob_match`] with the pattern bytes it looked at.
fn glob_counted(pattern: &[u8], s: &[u8], nocase: bool) -> (bool, usize) {
    if pattern.len() > 4096 {
        return (pattern == s, 0);
    }
    let budget = s
        .len()
        .saturating_mul(GLOB_STEPS_PER_BYTE)
        .saturating_add(GLOB_STEPS);
    let steps = std::cell::Cell::new(0usize);
    let eq = |a: u8, b: u8| {
        if nocase {
            a.eq_ignore_ascii_case(&b)
        } else {
            a == b
        }
    };
    // Matches one pattern element at `p` against `c`; returns (matched, next p).
    let one = |p: usize, c: u8| -> (bool, usize) {
        match pattern.get(p) {
            Some(b'?') => (true, p + 1),
            Some(b'\\') if p + 1 < pattern.len() => {
                (pattern.get(p + 1).is_some_and(|&x| eq(x, c)), p + 2)
            }
            Some(b'[') => {
                let mut i = p + 1;
                let neg = pattern.get(i) == Some(&b'^');
                if neg {
                    i += 1;
                }
                let mut hit = false;
                while let Some(&x) = pattern.get(i) {
                    if x == b']' {
                        break;
                    }
                    if x == b'\\' && i + 1 < pattern.len() {
                        i += 1;
                        hit |= pattern.get(i).is_some_and(|&y| eq(y, c));
                    } else if pattern.get(i + 1) == Some(&b'-')
                        && pattern.get(i + 2).is_some_and(|&y| y != b']')
                    {
                        let (mut lo, mut hi) = (x, pattern.get(i + 2).copied().unwrap_or(x));
                        if lo > hi {
                            std::mem::swap(&mut lo, &mut hi);
                        }
                        let cc = if nocase { c.to_ascii_lowercase() } else { c };
                        let (l2, h2) = if nocase {
                            (lo.to_ascii_lowercase(), hi.to_ascii_lowercase())
                        } else {
                            (lo, hi)
                        };
                        hit |= (l2..=h2).contains(&cc);
                        i += 2;
                    } else {
                        hit |= eq(x, c);
                    }
                    i += 1;
                }
                steps.set(steps.get().saturating_add(i - p));
                (hit != neg, (i + 1).min(pattern.len()))
            }
            Some(&x) => (eq(x, c), p + 1),
            None => (false, p),
        }
    };
    let (mut p, mut i) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while i < s.len() {
        steps.set(steps.get().saturating_add(1));
        if steps.get() > budget {
            return (false, steps.get());
        }
        if pattern.get(p) == Some(&b'*') {
            while pattern.get(p) == Some(&b'*') {
                p += 1;
            }
            star = Some((p, i));
            continue;
        }
        let (ok, np) = if p < pattern.len() {
            one(p, s.get(i).copied().unwrap_or(0))
        } else {
            (false, p)
        };
        if ok {
            p = np;
            i += 1;
        } else if let Some((sp, si)) = star {
            p = sp;
            i = si + 1;
            star = Some((sp, si + 1));
        } else {
            return (false, steps.get());
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p += 1;
    }
    (p >= pattern.len(), steps.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_match_looks_at_a_bounded_part_of_hostile_patterns() {
        // A long class tried at every position after a star.
        let mut class = b"*[".to_vec();
        class.extend(std::iter::repeat_n(b'a', 4000));
        class.extend_from_slice(b"]b");
        let text = vec![b'a'; 100_000];
        let (matched, steps) = glob_counted(&class, &text, false);
        assert!(!matched);
        assert!(
            steps <= 100_000 * GLOB_STEPS_PER_BYTE + GLOB_STEPS + 4096,
            "{steps}"
        );
        // Many stars and a text that never ends the last one.
        let stars = [b"*a".repeat(1000), b"b".to_vec()].concat();
        let (matched, steps) = glob_counted(&stars, &text, false);
        assert!(!matched);
        assert!(
            steps <= 100_000 * GLOB_STEPS_PER_BYTE + GLOB_STEPS + 4096,
            "{steps}"
        );
        // What ordinary patterns ask is far inside the budget.
        for (pattern, text, want) in [
            (&b"user:*"[..], &b"user:1001"[..], true),
            (b"*[0-9]*[0-9]", b"session:9f2c:7", true),
            (b"h[^e]llo", b"hello", false),
            (b"*a*b*c*", b"xxaxxbxxcxx", true),
        ] {
            assert_eq!(glob_match(pattern, text, false), want, "{pattern:?}");
        }
    }

    fn store() -> Store {
        let yaml = r#"
note: test
databases:
  - db: 0
    keys:
      - { key: "a", string: "1" }
      - { key: "h", hash: [["f", "v"]] }
      - { key: "t", string: "x", ttl_secs: 10 }
"#;
        Store::from_yaml(
            yaml,
            StoreLimits {
                max_principals: 2,
                max_keys: 3,
                max_bytes: 1000,
            },
            UNIX_EPOCH,
        )
        .unwrap()
    }

    #[test]
    fn overlay_isolation_and_seed_immutability() {
        let s = store();
        s.with_view("p1", 1000, |v| {
            v.set(
                0,
                b"a",
                Entry {
                    data: Data::Str(Bytes::from_static(b"2")),
                    expire_at_ms: None,
                },
            )
            .unwrap();
            assert!(v.del(0, b"h").unwrap());
            assert_eq!(
                v.keys(0),
                vec![Bytes::from_static(b"a"), Bytes::from_static(b"t")]
            );
        });
        s.with_view("p2", 1000, |v| {
            assert_eq!(
                v.get(0, b"a").unwrap().data,
                Data::Str(Bytes::from_static(b"1"))
            );
            assert!(v.get(0, b"h").is_some());
        });
        s.with_view("p1", 2000, |v| {
            assert_eq!(
                v.get(0, b"a").unwrap().data,
                Data::Str(Bytes::from_static(b"2"))
            )
        });
    }

    #[test]
    fn rolling_ttl_and_limits() {
        let s = store();
        s.with_view("p", 25_000, |v| {
            let e = v.get(0, b"t").unwrap();
            assert_eq!(e.expire_at_ms, Some(25_000 + 5_000));
            for k in [b"x1", b"x2", b"x3"] {
                let _ = v.set(
                    0,
                    k,
                    Entry {
                        data: Data::Str(Bytes::new()),
                        expire_at_ms: None,
                    },
                );
            }
            assert_eq!(
                v.set(
                    0,
                    b"x4",
                    Entry {
                        data: Data::Str(Bytes::new()),
                        expire_at_ms: None
                    }
                ),
                Err(Full)
            );
            v.flush(0);
            assert!(v.keys(0).is_empty());
        });
        s.with_view("q", 1, |_| {});
        s.with_view("r", 2, |_| {});
        assert_eq!(s.principals(), 2);
    }

    #[test]
    fn globs() {
        assert!(glob_match(b"*", b"anything", false));
        assert!(glob_match(b"user:*", b"user:1", false));
        assert!(glob_match(b"h?llo", b"hallo", false));
        assert!(glob_match(b"h[ae]llo", b"hello", false));
        assert!(!glob_match(b"h[^e]llo", b"hello", false));
        assert!(glob_match(b"h[a-c]llo", b"hbllo", false));
        assert!(glob_match(b"a\\*b", b"a*b", false));
        assert!(glob_match(b"*max*memory*", b"maxmemory-policy", false));
        assert!(glob_match(b"DIR", b"dir", true));
        assert!(!glob_match(b"a*b", b"acd", false));
    }
}
