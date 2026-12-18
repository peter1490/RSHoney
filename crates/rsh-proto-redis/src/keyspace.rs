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
use std::sync::atomic::AtomicU64;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::state::MemoryState;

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
    entries: HashMap<(u32, Bytes), Option<Entry>>,
    flushed: BTreeSet<u32>,
    bytes: usize,
    last_used_ms: u64,
}

fn entry_size(key: &Bytes, e: &Option<Entry>) -> usize {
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
            counters: Counters::default(),
        }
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
        };
        f(&mut v)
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
}

impl View<'_> {
    fn seed_entry(&self, db: u32, key: &[u8]) -> Option<Entry> {
        if self.ov.flushed.contains(&db) {
            return None;
        }
        let s = self.seed.get(usize::try_from(db).ok()?)?.get(key)?;
        let expire_at_ms = s.ttl_ms.map(|ttl| {
            let elapsed = self.now_ms.saturating_sub(self.started_ms);
            self.now_ms.saturating_add(ttl - elapsed % ttl)
        });
        Some(Entry {
            data: s.data.clone(),
            expire_at_ms,
        })
    }

    /// The live entry of `key`.
    pub fn get(&self, db: u32, key: &[u8]) -> Option<Entry> {
        match self.ov.entries.get(&(db, Bytes::copy_from_slice(key))) {
            Some(Some(e)) if e.expire_at_ms.is_none_or(|t| t > self.now_ms) => Some(e.clone()),
            Some(_) => None,
            None => self.seed_entry(db, key),
        }
    }

    /// Runs `f` on the live entry of `key` without copying an entry of the overlay.
    pub fn peek<R>(&self, db: u32, key: &[u8], f: impl FnOnce(Option<&Entry>) -> R) -> R {
        match self.ov.entries.get(&(db, Bytes::copy_from_slice(key))) {
            Some(Some(e)) if e.expire_at_ms.is_none_or(|t| t > self.now_ms) => f(Some(e)),
            Some(_) => f(None),
            None => f(self.seed_entry(db, key).as_ref()),
        }
    }

    /// Read-modify-write of `key` in place, without copying the value. `f` sees the live
    /// entry (`None`: no key), may change, create or remove it (`None`), and returns its
    /// result with the bytes it added and removed, counted as [`Data::size`] counts them.
    /// `grow` is the most bytes the change may add: the write is refused before `f` runs when
    /// the overlay could not hold them.
    pub fn update<R>(
        &mut self,
        db: u32,
        key: &[u8],
        grow: usize,
        f: impl FnOnce(&mut Option<Entry>) -> (R, usize, usize),
    ) -> Result<R, Full> {
        let k = (db, Bytes::copy_from_slice(key));
        let now = self.now_ms;
        let max_bytes = self.limits.max_bytes;
        let in_seed = self.in_seed(db, key);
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
            let (r, _, _) = f(&mut cur);
            if had || cur.is_some() {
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
        let (r, added, removed) = f(slot);
        let emptied = slot.is_none();
        self.ov.bytes = self.ov.bytes.saturating_add(added).saturating_sub(removed);
        // A removed key that the seed does not hold needs no tombstone.
        if emptied
            && !in_seed
            && let Some(old) = self.ov.entries.remove(&k)
        {
            self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k.1, &old));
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

    /// Writes `key`.
    pub fn set(&mut self, db: u32, key: &[u8], entry: Entry) -> Result<(), Full> {
        self.put(db, Bytes::copy_from_slice(key), Some(entry))
    }

    /// Deletes `key`; true if it existed.
    pub fn del(&mut self, db: u32, key: &[u8]) -> Result<bool, Full> {
        if self.get(db, key).is_none() {
            return Ok(false);
        }
        let k = Bytes::copy_from_slice(key);
        let in_seed = self.seed_entry(db, key).is_some();
        if in_seed {
            self.put(db, k, None)?;
        } else if let Some(old) = self.ov.entries.remove(&(db, k.clone())) {
            self.ov.bytes = self.ov.bytes.saturating_sub(entry_size(&k, &old));
        }
        Ok(true)
    }

    fn put(&mut self, db: u32, key: Bytes, e: Option<Entry>) -> Result<(), Full> {
        let new = entry_size(&key, &e);
        let old = self
            .ov
            .entries
            .get(&(db, key.clone()))
            .map_or(0, |o| entry_size(&key, o));
        let is_new = !self.ov.entries.contains_key(&(db, key.clone()));
        if (is_new && self.ov.entries.len() >= self.limits.max_keys)
            || self.ov.bytes.saturating_sub(old).saturating_add(new) > self.limits.max_bytes
        {
            return Err(Full);
        }
        self.ov.bytes = self.ov.bytes.saturating_sub(old).saturating_add(new);
        self.ov.entries.insert((db, key), e);
        Ok(())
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
            if *d == db
                && e.as_ref()
                    .is_some_and(|e| e.expire_at_ms.is_none_or(|t| t > self.now_ms))
            {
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
            .filter(|k| self.get(db, k).is_some_and(|e| e.expire_at_ms.is_some()))
            .count();
        (keys.len(), expires)
    }

    /// Empties `db` for this principal.
    pub fn flush(&mut self, db: u32) {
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
    }

    /// Every live entry of databases `0..databases`, for persistence content.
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

    /// Current time of the view.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

/// Glob matching as used by `KEYS`, `SCAN MATCH` and `CONFIG GET`: `*`, `?`, `[…]` (ranges,
/// `^` negation) and `\` escapes. Patterns longer than 4096 bytes only match themselves.
pub fn glob_match(pattern: &[u8], s: &[u8], nocase: bool) -> bool {
    if pattern.len() > 4096 {
        return pattern == s;
    }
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
                (hit != neg, (i + 1).min(pattern.len()))
            }
            Some(&x) => (eq(x, c), p + 1),
            None => (false, p),
        }
    };
    let (mut p, mut i) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while i < s.len() {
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
            return false;
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p += 1;
    }
    p >= pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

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
