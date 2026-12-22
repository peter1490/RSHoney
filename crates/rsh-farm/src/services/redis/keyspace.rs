//! The per-actor keyspace of a Redis decoy.
//!
//! The engine keeps data in a [`Store`]: the seed (immutable) and one bounded overlay per
//! *principal key*. The service gives every actor a principal key of its own, so one actor's
//! writes are never seen by another, and keeps the actor's overlay in the node's state store
//! (`shared.state`), so the actor finds its keys again on a later connection, after a decoy
//! rebuild or on another node sharing the store:
//!
//! 1. **Enter.** The first open session of an actor takes a fresh principal key (the actor key
//!    and a generation number) and loads the actor's saved overlay into it; later sessions of
//!    the same actor that overlap it share that key, so they see each other's writes live.
//! 2. **Leave.** Every session end saves the difference between the actor's view and the
//!    seed (written and deleted keys, of every type: sorted sets with their scores, streams
//!    with their identifiers and counters); the last session of the actor also empties the
//!    principal's overlay in memory (the state store is the source of truth).
//!
//! The saves of an actor run one at a time on a node, each of what the view holds by then,
//! and the record is written by compare-and-set. When it changed under these sessions
//! (another node), what was saved there is read and only the keys these sessions changed
//! are applied over it: per key, the last save wins. What does not fit
//! `keyspace.max_saved_bytes` is left out, plain values going in first, and named.
//!
//! The actor's server-wide state (`CONFIG SET`, `REPLICAOF`, ACL users and log, persistence
//! counters) lives in the engine store's shared state under a scope of its own,
//! `actor:<actor key>`, without the generation number: it is loaded with the overlay by the
//! actor's first session, saved with it at every session end, and reset in memory after the
//! actor's last session, so it survives reconnections and is never seen by another actor.
//!
//! A saved overlay is JSON cut into base64 chunks of [`CHUNK`] bytes under a small record
//! naming its SHA-256 and the write that made them; one that fails its digest, does not parse or exceeds
//! `keyspace.max_saved_bytes` is ignored (the actor starts from the seed) and reported.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use parking_lot::Mutex;
use rsh_profile::{ScopeKey, StateError, StateKey, StateStore};
use rsh_proto_redis::keyspace::{
    Collection, CollectionEntry, Data, Entry, Store, StreamData, StreamId, View, unix_ms,
};
use rsh_proto_redis::state::{ServerState, SharedState};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

use super::descriptor::KeyspaceSpec;

/// Raw bytes per stored chunk: 45 000 bytes are 60 000 base64 characters, under the state
/// store's 64 KiB value limit.
pub const CHUNK: usize = 45_000;
/// State-store profile the overlays are kept under.
pub const STATE_PROFILE: &str = "rsh-farm/redis";
/// Longest wait for the state store when loading or saving an overlay. The client is
/// already gone when a save runs, so this is not visible to it.
const STORE_TIMEOUT: Duration = Duration::from_secs(5);
/// Times a save is tried again because another writer got in first.
const SAVE_ATTEMPTS: usize = 4;
/// Keys a report of what was not saved names, and the characters it shows of each.
const NAMED_KEYS: usize = 8;
const NAME_CHARS: usize = 64;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Option<Bytes> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .ok()
        .map(Bytes::from)
}

/// A saved value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Saved {
    Str(String),
    Hash(Vec<(String, String)>),
    List(Vec<String>),
    Set(Vec<String>),
    /// Members and scores. A score is text, which holds every number a score can be
    /// (infinities and `-0` included), where a JSON number cannot.
    #[serde(rename = "zset")]
    SortedSet(Vec<(String, String)>),
    Stream(SavedStream),
}

/// Field and value pairs, base64.
type Fields = Vec<(String, String)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SavedStream {
    /// Identifier (milliseconds, sequence), then the entry's fields.
    entries: Vec<((u64, u64), Fields)>,
    last_id: (u64, u64),
    entries_added: u64,
    max_deleted: (u64, u64),
    /// Consumer groups: name and last delivered identifier.
    #[serde(default)]
    groups: Vec<(String, (u64, u64))>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SavedEntry {
    db: u32,
    key: String,
    value: Saved,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expire_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SavedKey {
    db: u32,
    key: String,
}

/// The difference between an actor's view and the seed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Snapshot {
    entries: Vec<SavedEntry>,
    deleted: Vec<SavedKey>,
    /// The actor's server-wide state, when it differs from the persona's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<ServerState>,
    /// Sorted sets and streams that each alone hold more than a whole saved keyspace may.
    #[serde(skip)]
    unsaved: Vec<SavedKey>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    sha256: String,
    len: u64,
    chunks: u64,
    /// Which write of the actor's made the chunks: no two writes share them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    write: Option<i64>,
}

/// What a node's open sessions of an actor share about the saved keyspace.
#[derive(Debug, Default)]
struct Base {
    /// The view as the store last had it from these sessions: what differs from it now,
    /// they changed since.
    view: Snapshot,
    /// The digest of the saved keyspace, while it holds exactly `view`.
    stored: Option<String>,
}

/// Why a saved keyspace was not read.
enum ReadError {
    /// The state store failed: what is saved may be fine.
    Store(String),
    /// What is saved cannot be used.
    Unusable(&'static str),
}

/// What a snapshot could not take along.
#[derive(Default)]
struct LeftOut {
    keys: Vec<SavedKey>,
    server: bool,
}

impl LeftOut {
    fn is_empty(&self) -> bool {
        self.keys.is_empty() && !self.server
    }

    /// Takes what was left out from `view`, so that it counts as not saved yet.
    fn remove_from(&self, view: &mut Snapshot) {
        let gone: std::collections::HashSet<(u32, &str)> =
            self.keys.iter().map(|k| (k.db, k.key.as_str())).collect();
        view.entries
            .retain(|e| !gone.contains(&(e.db, e.key.as_str())));
        view.deleted
            .retain(|k| !gone.contains(&(k.db, k.key.as_str())));
        if self.server {
            view.server = None;
        }
    }

    /// The report of what was not saved, the first keys by name.
    fn describe(&self) -> String {
        let names: Vec<String> = self
            .keys
            .iter()
            .take(NAMED_KEYS)
            .map(|k| {
                let raw = unb64(&k.key).unwrap_or_default();
                let name: String = String::from_utf8_lossy(&raw)
                    .chars()
                    .take(NAME_CHARS)
                    .collect();
                format!("db{} {name:?}", k.db)
            })
            .collect();
        let more = self.keys.len().saturating_sub(names.len());
        let mut left = Vec::new();
        if !names.is_empty() {
            let mut keys = format!("{} keys ({})", self.keys.len(), names.join(", "));
            if more > 0 {
                keys = format!("{keys} and {more} more not named");
            }
            left.push(keys);
        }
        if self.server {
            left.push("the server state".to_owned());
        }
        format!("over max_saved_bytes, not saved: {}", left.join("; "))
    }
}

/// What the store should hold: `theirs`, with what changed from `base` to `ours` applied to
/// it, key by key.
fn merge(theirs: &Snapshot, base: &Snapshot, ours: &Snapshot) -> Snapshot {
    // No value: deleted. No key: as in the seed.
    fn by_key(s: &Snapshot) -> BTreeMap<(u32, &str), Option<&SavedEntry>> {
        let deleted = s.deleted.iter().map(|k| ((k.db, k.key.as_str()), None));
        let written = s.entries.iter().map(|e| ((e.db, e.key.as_str()), Some(e)));
        deleted.chain(written).collect()
    }
    let (was, now, mut out) = (by_key(base), by_key(ours), by_key(theirs));
    for key in was.keys().chain(now.keys()) {
        if was.get(key) != now.get(key) {
            match now.get(key) {
                Some(v) => out.insert(*key, *v),
                None => out.remove(key),
            };
        }
    }
    Snapshot {
        entries: out.values().flatten().map(|e| (*e).clone()).collect(),
        deleted: out
            .iter()
            .filter(|(_, v)| v.is_none())
            .map(|((db, key), _)| SavedKey {
                db: *db,
                key: (*key).to_owned(),
            })
            .collect(),
        server: if base.server == ours.server {
            theirs.server.clone()
        } else {
            ours.server.clone()
        },
        unsaved: Vec::new(),
    }
}

fn json_len<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

/// Cuts `snap` to what `max` bytes of JSON hold: the server state and the deletions go in
/// first, then plain values, then sorted sets and streams.
fn fit(mut snap: Snapshot, max: usize) -> (Snapshot, LeftOut) {
    let mut left = LeftOut::default();
    if json_len(&snap) <= max {
        return (snap, left);
    }
    let mut kept = Snapshot::default();
    let mut used = json_len(&kept);
    // Whether `n` more bytes and their separator fit, counting them if so.
    let mut take = |n: usize| {
        let after = used.saturating_add(n).saturating_add(1);
        let fits = after <= max;
        if fits {
            used = after;
        }
        fits
    };
    if let Some(server) = snap.server.take() {
        if take(json_len(&server).saturating_add(r#""server":"#.len())) {
            kept.server = Some(server);
        } else {
            left.server = true;
        }
    }
    for k in snap.deleted {
        if take(json_len(&k)) {
            kept.deleted.push(k);
        } else {
            left.keys.push(k);
        }
    }
    let (collections, plain): (Vec<_>, Vec<_>) = snap
        .entries
        .into_iter()
        .partition(|e| matches!(e.value, Saved::SortedSet(_) | Saved::Stream(_)));
    for e in plain.into_iter().chain(collections) {
        if take(json_len(&e)) {
            kept.entries.push(e);
        } else {
            left.keys.push(SavedKey {
                db: e.db,
                key: e.key,
            });
        }
    }
    (kept, left)
}

fn fields_to_saved(fields: &[(Bytes, Bytes)]) -> Fields {
    fields.iter().map(|(k, v)| (b64(k), b64(v))).collect()
}

fn fields_from_saved(fields: &[(String, String)]) -> Option<Vec<(Bytes, Bytes)>> {
    fields
        .iter()
        .map(|(k, v)| Some((unb64(k)?, unb64(v)?)))
        .collect()
}

fn to_saved(data: &Data) -> Saved {
    match data {
        Data::Str(b) => Saved::Str(b64(b)),
        Data::Hash(kv) => Saved::Hash(fields_to_saved(kv)),
        Data::List(v) => Saved::List(v.iter().map(|x| b64(x)).collect()),
        Data::Set(v) => Saved::Set(v.iter().map(|x| b64(x)).collect()),
    }
}

fn collection_to_saved(value: &Collection) -> Saved {
    let id = |id: StreamId| (id.ms, id.seq);
    match value {
        Collection::SortedSet(members) => Saved::SortedSet(
            members
                .iter()
                .map(|(member, score)| (b64(member), format!("{score:?}")))
                .collect(),
        ),
        Collection::Stream(s) => Saved::Stream(SavedStream {
            entries: s
                .entries
                .iter()
                .map(|(i, fields)| (id(*i), fields_to_saved(fields)))
                .collect(),
            last_id: id(s.last_id),
            entries_added: s.entries_added,
            max_deleted: id(s.max_deleted),
            groups: s
                .groups
                .iter()
                .map(|(name, last)| (b64(name), id(*last)))
                .collect(),
        }),
    }
}

/// A saved value back in the form the engine takes it.
#[derive(Clone, Debug, PartialEq)]
enum Restored {
    Plain(Data),
    Collection(Collection),
}

fn from_saved(s: &Saved) -> Option<Restored> {
    let id = |(ms, seq): (u64, u64)| StreamId { ms, seq };
    Some(Restored::Plain(match s {
        Saved::Str(b) => Data::Str(unb64(b)?),
        Saved::Hash(kv) => Data::Hash(fields_from_saved(kv)?),
        Saved::List(v) => Data::List(
            v.iter()
                .map(|x| unb64(x))
                .collect::<Option<VecDeque<_>>>()?,
        ),
        Saved::Set(v) => Data::Set(v.iter().map(|x| unb64(x)).collect::<Option<Vec<_>>>()?),
        Saved::SortedSet(members) => {
            let members = members
                .iter()
                .map(|(member, score)| Some((unb64(member)?, score.parse().ok()?)))
                .collect::<Option<Vec<_>>>()?;
            return Some(Restored::Collection(Collection::SortedSet(members)));
        }
        Saved::Stream(s) => {
            let data = StreamData {
                entries: s
                    .entries
                    .iter()
                    .map(|(i, fields)| Some((id(*i), fields_from_saved(fields)?)))
                    .collect::<Option<Vec<_>>>()?,
                last_id: id(s.last_id),
                entries_added: s.entries_added,
                max_deleted: id(s.max_deleted),
                groups: s
                    .groups
                    .iter()
                    .map(|(name, last)| Some((unb64(name)?, id(*last))))
                    .collect::<Option<Vec<_>>>()?,
            };
            return Some(Restored::Collection(Collection::Stream(data)));
        }
    }))
}

/// The actor's changes against the seed. A sorted set or stream over `max_value` bytes is
/// counted and left out.
fn diff(view: &View<'_>, seed: &View<'_>, databases: u32, max_value: usize) -> Snapshot {
    let mut snap = Snapshot::default();
    for db in 0..databases {
        let keys = view.keys(db);
        for k in &keys {
            let (value, expire_at_ms) = match view.get(db, k) {
                Some(e) => {
                    let same = seed.get(db, k).is_some_and(|s| {
                        s.data == e.data && s.expire_at_ms.is_some() == e.expire_at_ms.is_some()
                    });
                    if same {
                        continue;
                    }
                    (to_saved(&e.data), e.expire_at_ms)
                }
                // A sorted set or a stream: a seed holds none, so it is the actor's.
                None => match view.export(db, k, max_value) {
                    Ok(Some(e)) => (collection_to_saved(&e.value), e.expire_at_ms),
                    Ok(None) => continue,
                    Err(_) => {
                        snap.unsaved.push(SavedKey { db, key: b64(k) });
                        continue;
                    }
                },
            };
            snap.entries.push(SavedEntry {
                db,
                key: b64(k),
                value,
                expire_at_ms,
            });
        }
        for k in seed.keys(db) {
            if keys.binary_search(&k).is_err() {
                snap.deleted.push(SavedKey { db, key: b64(&k) });
            }
        }
    }
    snap
}

/// How many saved keys a view did not take.
#[derive(Default)]
struct Missed {
    bounds: usize,
    unreadable: usize,
}

/// Applies a snapshot to an empty principal view.
fn apply(view: &mut View<'_>, snap: &Snapshot, databases: u32) -> Missed {
    let now = view.now_ms();
    let mut missed = Missed::default();
    for d in &snap.deleted {
        if d.db >= databases {
            continue;
        }
        match unb64(&d.key) {
            Some(k) if view.del(d.db, &k).is_err() => missed.bounds += 1,
            Some(_) => {}
            None => missed.unreadable += 1,
        }
    }
    for e in &snap.entries {
        if e.db >= databases || e.expire_at_ms.is_some_and(|t| t <= now) {
            continue;
        }
        let (Some(k), Some(value)) = (unb64(&e.key), from_saved(&e.value)) else {
            missed.unreadable += 1;
            continue;
        };
        let expire_at_ms = e.expire_at_ms;
        let written = match value {
            Restored::Plain(data) => view.set(e.db, &k, Entry { data, expire_at_ms }).is_ok(),
            Restored::Collection(value) => view
                .import(
                    e.db,
                    &k,
                    CollectionEntry {
                        value,
                        expire_at_ms,
                    },
                )
                .is_ok(),
        };
        if !written {
            missed.bounds += 1;
        }
    }
    missed
}

struct Active {
    key: String,
    sessions: u32,
    loaded: Arc<OnceCell<LoadOutcome>>,
    /// Also the order the actor's saves run in.
    base: Arc<AsyncMutex<Base>>,
}

/// How loading an actor's overlay went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadOutcome {
    /// Nothing saved.
    Empty,
    /// Loaded in full.
    Loaded {
        /// Keys written, deleted.
        entries: usize,
    },
    /// Loaded in part (overlay bounds) or not at all (corrupt, store unavailable).
    Problem(String),
}

/// How saving went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Saved.
    Saved {
        /// Bytes of JSON.
        bytes: usize,
    },
    /// Not saved.
    Problem(String),
}

/// A session's place in the keyspace.
#[derive(Clone, Debug)]
pub struct Ticket {
    /// Actor key.
    pub actor: String,
    /// Principal key of the engine's store.
    pub key: String,
    /// Scope of the actor's server-wide state in the engine's shared state.
    pub scope: String,
    /// What loading found.
    pub load: LoadOutcome,
}

/// The engine store of one decoy surface and the actors' overlays in the state store.
pub struct ActorKeyspaces {
    store: Arc<Store>,
    seed: Store,
    state: Arc<dyn StateStore>,
    decoy: String,
    databases: u32,
    spec: KeyspaceSpec,
    active: Mutex<HashMap<String, Active>>,
    generation: AtomicU64,
}

impl std::fmt::Debug for ActorKeyspaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActorKeyspaces")
            .field("decoy", &self.decoy)
            .field("active", &self.active.lock().len())
            .finish_non_exhaustive()
    }
}

impl ActorKeyspaces {
    /// Keyspaces over `store` (seed and overlays), with `seed` a second store over the same
    /// seed (no overlay) to compute differences against.
    pub fn new(
        store: Arc<Store>,
        seed: Store,
        state: Arc<dyn StateStore>,
        decoy: &str,
        databases: u32,
        spec: KeyspaceSpec,
    ) -> Self {
        Self {
            store,
            seed,
            state,
            decoy: decoy.to_owned(),
            databases,
            spec,
            active: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(1),
        }
    }

    /// The engine store.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    fn key(&self, actor: &str, name: String) -> StateKey {
        StateKey {
            decoy: self.decoy.clone(),
            profile: STATE_PROFILE.to_owned(),
            scope: ScopeKey::Actor(actor.to_owned()),
            name,
        }
    }

    fn meta_key(&self, actor: &str) -> StateKey {
        self.key(actor, "keyspace/meta".to_owned())
    }

    fn chunk_key(&self, actor: &str, record: &Record, i: u64) -> StateKey {
        let short = record.sha256.get(..16).unwrap_or(&record.sha256);
        let name = match record.write {
            Some(write) => format!("keyspace/{short}.{write}/{i}"),
            None => format!("keyspace/{short}/{i}"),
        };
        self.key(actor, name)
    }

    fn ttl(&self) -> Option<Duration> {
        self.spec.keep_secs.map(Duration::from_secs)
    }

    /// Enters a session of `actor` at `now_ms`; the first session of an actor loads its
    /// saved overlay.
    pub async fn enter(&self, actor: &str, now_ms: u64) -> Ticket {
        let (key, cell, base) = {
            let mut g = self.active.lock();
            let a = g.entry(actor.to_owned()).or_insert_with(|| {
                let n = self.generation.fetch_add(1, Ordering::Relaxed);
                Active {
                    key: format!("actor:{actor}#{n}"),
                    sessions: 0,
                    loaded: Arc::new(OnceCell::new()),
                    base: Arc::default(),
                }
            });
            a.sessions = a.sessions.saturating_add(1);
            (a.key.clone(), a.loaded.clone(), a.base.clone())
        };
        let load = cell
            .get_or_init(|| async {
                let mut base = base.lock().await;
                let load = self.load(actor, &key, &mut base, now_ms);
                match tokio::time::timeout(STORE_TIMEOUT, load).await {
                    Ok(o) => o,
                    Err(_) => LoadOutcome::Problem("state store timed out".into()),
                }
            })
            .await
            .clone();
        Ticket {
            actor: actor.to_owned(),
            key,
            scope: Self::scope(actor),
            load,
        }
    }

    /// The scope of `actor`'s server-wide state: stable across its sessions.
    pub fn scope(actor: &str) -> String {
        format!("actor:{actor}")
    }

    fn set_server(&self, scope: &str, state: ServerState) {
        let mut state = Some(state);
        self.store
            .shared_state()
            .update(scope, &mut |s| *s = state.take().unwrap_or_default());
    }

    /// The saved keyspace `record` names.
    async fn read(&self, actor: &str, record: &Record) -> Result<Snapshot, ReadError> {
        let max = u64::try_from(self.spec.max_saved_bytes).unwrap_or(u64::MAX);
        if record.len > max {
            return Err(ReadError::Unusable(
                "saved keyspace is over max_saved_bytes",
            ));
        }
        let mut raw: Vec<u8> = Vec::new();
        for i in 0..record.chunks {
            let chunk = self
                .state
                .get(&self.chunk_key(actor, record, i))
                .await
                .map_err(|e| ReadError::Store(e.to_string()))?;
            let Some(Value::String(s)) = chunk else {
                return Err(ReadError::Unusable("a saved keyspace chunk is missing"));
            };
            let Some(part) = unb64(&s) else {
                return Err(ReadError::Unusable("a saved keyspace chunk is corrupt"));
            };
            if u64::try_from(raw.len().saturating_add(part.len())).unwrap_or(u64::MAX) > max {
                return Err(ReadError::Unusable(
                    "saved keyspace is over max_saved_bytes",
                ));
            }
            raw.extend_from_slice(&part);
        }
        if hex::encode(Sha256::digest(&raw)) != record.sha256 {
            return Err(ReadError::Unusable("saved keyspace fails its digest"));
        }
        serde_json::from_slice(&raw)
            .map_err(|_| ReadError::Unusable("saved keyspace does not parse"))
    }

    /// What the actor's view holds beyond the seed, with its server-wide state.
    fn view_of(&self, key: &str, scope: &str, now_ms: u64) -> Snapshot {
        let max = self.spec.max_saved_bytes;
        let mut snap = self.store.with_view(key, now_ms, |v| {
            self.seed
                .with_view("seed", now_ms, |s| diff(v, s, self.databases, max))
        });
        let server = self.store.shared_state().snapshot(scope);
        if server != ServerState::default() {
            snap.server = Some(server);
        }
        snap
    }

    async fn load(&self, actor: &str, key: &str, base: &mut Base, now_ms: u64) -> LoadOutcome {
        // Whatever the store holds, the saved state is the truth: start from the persona's.
        let scope = Self::scope(actor);
        self.set_server(&scope, ServerState::default());
        let record = match self.state.get(&self.meta_key(actor)).await {
            Ok(Some(v)) => match serde_json::from_value::<Record>(v) {
                Ok(r) => r,
                Err(_) => return LoadOutcome::Problem("saved keyspace record is corrupt".into()),
            },
            Ok(None) => return LoadOutcome::Empty,
            Err(e) => return LoadOutcome::Problem(format!("state store: {e}")),
        };
        let snap = match self.read(actor, &record).await {
            Ok(snap) => snap,
            Err(ReadError::Store(e)) => return LoadOutcome::Problem(format!("state store: {e}")),
            Err(ReadError::Unusable(why)) => return LoadOutcome::Problem(why.into()),
        };
        let entries = snap.entries.len().saturating_add(snap.deleted.len());
        if let Some(server) = snap.server.clone() {
            self.set_server(&scope, server);
        }
        let missed = self
            .store
            .with_view(key, now_ms, |v| apply(v, &snap, self.databases));
        // What did not load is not among these sessions' changes: a save keeps it.
        base.view = self.view_of(key, &scope, now_ms);
        base.view.unsaved.clear();
        if missed.bounds == 0 && missed.unreadable == 0 {
            base.stored = Some(record.sha256);
            LoadOutcome::Loaded { entries }
        } else {
            LoadOutcome::Problem(format!(
                "saved keyspace loaded in part: {} keys over the overlay bounds, {} not readable",
                missed.bounds, missed.unreadable
            ))
        }
    }

    /// Leaves a session: saves the actor's changes and, after the actor's last session,
    /// empties its overlay in memory.
    pub async fn leave(&self, ticket: &Ticket, now_ms: u64) -> SaveOutcome {
        // Counted out when this returns, or is dropped.
        let _counted = Counted {
            spaces: self,
            ticket,
            now_ms,
        };
        let base = self
            .active
            .lock()
            .get(&ticket.actor)
            .filter(|a| a.key == ticket.key)
            .map(|a| a.base.clone())
            .unwrap_or_default();
        // One save of an actor at a time, each of what the view holds by then.
        let mut base = base.lock().await;
        let ours = self.view_of(&ticket.key, &ticket.scope, now_ms);
        let save = self.save(&ticket.actor, &mut base, ours);
        match tokio::time::timeout(STORE_TIMEOUT, save).await {
            Ok(o) => o,
            Err(_) => SaveOutcome::Problem("state store timed out".into()),
        }
    }

    /// Counts a session out; the actor's last one empties what it had in memory.
    fn depart(&self, ticket: &Ticket, now_ms: u64) {
        let mut g = self.active.lock();
        let Some(a) = g.get_mut(&ticket.actor).filter(|a| a.key == ticket.key) else {
            return;
        };
        a.sessions = a.sessions.saturating_sub(1);
        if a.sessions > 0 {
            return;
        }
        g.remove(&ticket.actor);
        // Under the lock: a session of the actor entering now loads after this.
        self.store.with_view(&ticket.key, now_ms, |v| {
            for db in 0..self.databases {
                v.flush(db);
            }
        });
        self.set_server(&ticket.scope, ServerState::default());
    }

    /// Writes the chunks of `raw` and returns the record that names them.
    async fn write(&self, actor: &str, raw: &[u8]) -> Result<Record, StateError> {
        let counter = self.key(actor, "keyspace/writes".to_owned());
        let write = self.state.increment(&counter, 1, self.ttl()).await?;
        let chunks = raw.chunks(CHUNK);
        let record = Record {
            sha256: hex::encode(Sha256::digest(raw)),
            len: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            chunks: u64::try_from(chunks.len()).unwrap_or(u64::MAX),
            write: Some(write),
        };
        for (i, part) in (0u64..).zip(chunks) {
            let k = self.chunk_key(actor, &record, i);
            self.state
                .put(&k, Value::String(b64(part)), self.ttl())
                .await?;
        }
        Ok(record)
    }

    /// Lets the chunks of a record nothing names expire (the state store cannot delete).
    async fn discard(&self, actor: &str, record: &Record) {
        for i in 0..record.chunks.min(1 << 16) {
            let k = self.chunk_key(actor, record, i);
            let _ = self
                .state
                .put(&k, Value::Null, Some(Duration::from_secs(1)))
                .await;
        }
    }

    async fn save(&self, actor: &str, base: &mut Base, mut ours: Snapshot) -> SaveOutcome {
        let mut lost = LeftOut {
            keys: std::mem::take(&mut ours.unsaved),
            server: false,
        };
        let meta = self.meta_key(actor);
        let failed = |e: StateError| SaveOutcome::Problem(format!("state store: {e}"));
        for _ in 0..SAVE_ATTEMPTS {
            let current = match self.state.get(&meta).await {
                Ok(v) => v,
                Err(e) => return failed(e),
            };
            let record = current
                .clone()
                .and_then(|v| serde_json::from_value::<Record>(v).ok());
            // Saved since these sessions last saw the store: what is there is kept, and
            // their changes are added to it.
            let theirs = match &record {
                Some(r) if base.stored.as_ref() != Some(&r.sha256) => {
                    match self.read(actor, r).await {
                        Ok(s) => Some(s),
                        Err(ReadError::Store(e)) => {
                            return SaveOutcome::Problem(format!("state store: {e}"));
                        }
                        Err(ReadError::Unusable(_)) => None,
                    }
                }
                _ => None,
            };
            let wanted = match theirs {
                Some(theirs) => merge(&theirs, &base.view, &ours),
                None => ours.clone(),
            };
            let (fitted, left) = fit(wanted, self.spec.max_saved_bytes);
            let raw = match serde_json::to_vec(&fitted) {
                Ok(r) => r,
                Err(e) => return SaveOutcome::Problem(e.to_string()),
            };
            if raw.len() > self.spec.max_saved_bytes {
                return SaveOutcome::Problem(format!(
                    "keyspace of {} bytes is over max_saved_bytes",
                    raw.len()
                ));
            }
            let new = match self.write(actor, &raw).await {
                Ok(r) => r,
                Err(e) => return failed(e),
            };
            let value = serde_json::to_value(&new).unwrap_or(Value::Null);
            match self
                .state
                .compare_and_swap(&meta, current.as_ref(), value, self.ttl())
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    self.discard(actor, &new).await;
                    continue;
                }
                Err(e) => return failed(e),
            }
            if let Some(old) = &record {
                self.discard(actor, old).await;
            }
            base.view = ours;
            left.remove_from(&mut base.view);
            base.stored = (fitted == base.view).then_some(new.sha256);
            lost.keys.extend(left.keys);
            lost.server = left.server;
            return if lost.is_empty() {
                SaveOutcome::Saved { bytes: raw.len() }
            } else {
                SaveOutcome::Problem(lost.describe())
            };
        }
        SaveOutcome::Problem("another writer kept saving first: not saved".into())
    }

    /// Sessions open now, by actor (for tests).
    pub fn open_actors(&self) -> usize {
        self.active.lock().len()
    }
}

/// A session being counted out of its actor's keyspace.
struct Counted<'a> {
    spaces: &'a ActorKeyspaces,
    ticket: &'a Ticket,
    now_ms: u64,
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.spaces.depart(self.ticket, self.now_ms);
    }
}

/// Unix milliseconds of the environment's clock.
pub fn now_ms(env: &dyn rsh_base::Env) -> u64 {
    unix_ms(env.now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_profile::MemoryStateStore;
    use rsh_proto_redis::keyspace::StoreLimits;
    use std::time::SystemTime;

    const SEED: &str = "note: test\ndatabases:\n  - db: 0\n    keys:\n      - { key: a, string: one }\n      - { key: h, hash: [[f, v]] }\n";

    fn spaces(state: Arc<dyn StateStore>) -> ActorKeyspaces {
        spaces_holding(state, 16)
    }

    /// Keyspaces whose overlays hold `max_keys` keys.
    fn spaces_holding(state: Arc<dyn StateStore>, max_keys: usize) -> ActorKeyspaces {
        let limits = StoreLimits {
            max_principals: 8,
            max_keys,
            max_bytes: 4096,
        };
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let store = Store::from_yaml(SEED, limits, now).unwrap_or_else(|e| panic!("{e}"));
        let seed = Store::from_yaml(
            SEED,
            StoreLimits {
                max_principals: 1,
                max_keys: 0,
                max_bytes: 0,
            },
            now,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        ActorKeyspaces::new(
            Arc::new(store),
            seed,
            state,
            "dcy",
            2,
            KeyspaceSpec {
                max_actors: 8,
                max_keys: 16,
                max_bytes: 4096,
                keep_secs: None,
                max_saved_bytes: 1 << 20,
            },
        )
    }

    const T: u64 = 1_000_000_000;

    #[tokio::test]
    async fn an_actor_finds_its_keys_again_and_nobody_else_does() {
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(
            Arc::new(rsh_base::SystemEnv::new()),
            1024,
        ));
        let ks = spaces(state.clone());
        let t = ks.enter("198.51.100.7", T).await;
        assert_eq!(t.load, LoadOutcome::Empty);
        ks.store().with_view(&t.key, T, |v| {
            v.set(
                1,
                b"new",
                Entry {
                    data: Data::List(VecDeque::from(vec![Bytes::from_static(b"\x00\xff")])),
                    expire_at_ms: None,
                },
            )
            .unwrap_or_else(|_| panic!("full"));
            v.del(0, b"a").unwrap_or_else(|_| panic!("full"));
        });
        assert!(matches!(ks.leave(&t, T).await, SaveOutcome::Saved { .. }));
        assert_eq!(ks.open_actors(), 0);

        // A rebuilt instance over the same state store.
        let ks2 = spaces(state.clone());
        let t2 = ks2.enter("198.51.100.7", T).await;
        assert_eq!(t2.load, LoadOutcome::Loaded { entries: 2 });
        ks2.store().with_view(&t2.key, T, |v| {
            assert!(v.get(0, b"a").is_none());
            assert!(v.get(0, b"h").is_some());
            assert_eq!(
                v.get(1, b"new").map(|e| e.data),
                Some(Data::List(VecDeque::from(vec![Bytes::from_static(
                    b"\x00\xff"
                )])))
            );
        });
        let other = ks2.enter("203.0.113.9", T).await;
        assert_eq!(other.load, LoadOutcome::Empty);
        ks2.store().with_view(&other.key, T, |v| {
            assert!(v.get(0, b"a").is_some());
            assert!(v.get(1, b"new").is_none());
        });
    }

    #[tokio::test]
    async fn overlapping_sessions_share_one_view() {
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(
            Arc::new(rsh_base::SystemEnv::new()),
            1024,
        ));
        let ks = spaces(state);
        let a = ks.enter("x", T).await;
        let b = ks.enter("x", T).await;
        assert_eq!(a.key, b.key);
        let _ = ks.leave(&a, T).await;
        assert_eq!(ks.open_actors(), 1);
        let _ = ks.leave(&b, T).await;
        assert_eq!(ks.open_actors(), 0);
        let c = ks.enter("x", T).await;
        assert_ne!(c.key, a.key);
    }

    #[tokio::test]
    async fn a_corrupt_saved_keyspace_is_ignored() {
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(
            Arc::new(rsh_base::SystemEnv::new()),
            1024,
        ));
        let ks = spaces(state.clone());
        let _ = state
            .put(
                &ks.meta_key("x"),
                serde_json::json!({"sha256": "00", "len": 3, "chunks": 1}),
                None,
            )
            .await;
        let t = ks.enter("x", T).await;
        assert!(matches!(t.load, LoadOutcome::Problem(_)));
        ks.store()
            .with_view(&t.key, T, |v| assert!(v.get(0, b"a").is_some()));
    }

    fn through_json(saved: &Saved) -> Saved {
        let text = serde_json::to_vec(saved).unwrap_or_else(|e| panic!("{e}"));
        serde_json::from_slice(&text).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn saved_values_round_trip() {
        for d in [
            Data::Str(Bytes::from_static(b"\xff")),
            Data::Hash(vec![(Bytes::from_static(b"k"), Bytes::new())]),
            Data::Set(vec![Bytes::from_static(b"m")]),
        ] {
            let saved = through_json(&to_saved(&d));
            assert_eq!(from_saved(&saved), Some(Restored::Plain(d)));
        }
        assert_eq!(from_saved(&Saved::Str("%%".into())), None);
    }

    #[test]
    fn sorted_sets_and_streams_round_trip_through_json() {
        let id = |ms, seq| StreamId { ms, seq };
        let member = |m: &'static [u8], s: f64| (Bytes::from_static(m), s);
        let zset = Collection::SortedSet(vec![
            member(b"low", f64::NEG_INFINITY),
            member(b"negzero", -0.0),
            member(b"tenth", 0.1),
            member(b"tiny", 5e-324),
            member(b"huge", f64::MAX),
            member(b"\x00\xff", f64::INFINITY),
        ]);
        let stream = Collection::Stream(StreamData {
            entries: vec![(
                id(u64::MAX, u64::MAX - 1),
                vec![(Bytes::from_static(b"f"), Bytes::from_static(b"\xff"))],
            )],
            last_id: id(u64::MAX, u64::MAX),
            entries_added: u64::MAX,
            max_deleted: id(1, 2),
            groups: vec![(Bytes::from_static(b"g"), id(3, 4))],
        });
        for value in [zset, stream] {
            let saved = through_json(&collection_to_saved(&value));
            let Some(Restored::Collection(back)) = from_saved(&saved) else {
                panic!("{saved:?}");
            };
            // Debug text tells -0 from 0, which `==` does not.
            assert_eq!(format!("{back:?}"), format!("{value:?}"));
        }
        let bad = Saved::SortedSet(vec![("bQ==".into(), "one".into())]);
        assert_eq!(from_saved(&bad), None);
    }

    #[tokio::test]
    async fn a_value_over_the_saved_bound_is_left_out_and_reported() {
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(
            Arc::new(rsh_base::SystemEnv::new()),
            1024,
        ));
        let mut ks = spaces(state.clone());
        ks.spec.max_saved_bytes = 200;
        let t = ks.enter("x", T).await;
        ks.store().with_view(&t.key, T, |v| {
            let zset = |member: String| CollectionEntry {
                value: Collection::SortedSet(vec![(Bytes::from(member), 1.0)]),
                expire_at_ms: None,
            };
            v.import(0, b"big", zset("m".repeat(300)))
                .unwrap_or_else(|e| panic!("{e}"));
            v.import(0, b"small", zset("m".into()))
                .unwrap_or_else(|e| panic!("{e}"));
        });
        assert_eq!(
            ks.leave(&t, T).await,
            SaveOutcome::Problem("over max_saved_bytes, not saved: 1 keys (db0 \"big\")".into())
        );
        let t = ks.enter("x", T).await;
        assert_eq!(t.load, LoadOutcome::Loaded { entries: 1 });
        ks.store().with_view(&t.key, T, |v| {
            assert!(v.export(0, b"small", 200).is_ok_and(|c| c.is_some()));
            assert!(v.export(0, b"big", usize::MAX).is_ok_and(|c| c.is_none()));
        });
    }

    fn memory() -> MemoryStateStore {
        MemoryStateStore::new(Arc::new(rsh_base::SystemEnv::new()), 1024)
    }

    /// A state store whose next write waits, once armed, and whose compare-and-set refuses
    /// as often as told.
    struct Difficult {
        inner: MemoryStateStore,
        slow_once: std::sync::atomic::AtomicBool,
        refusals: std::sync::atomic::AtomicU32,
    }

    impl Difficult {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: memory(),
                slow_once: false.into(),
                refusals: 0.into(),
            })
        }
    }

    type Answer<'a, T> = rsh_base::BoxFuture<'a, Result<T, StateError>>;

    impl StateStore for Difficult {
        fn get<'a>(&'a self, k: &'a StateKey) -> Answer<'a, Option<Value>> {
            self.inner.get(k)
        }
        fn put<'a>(&'a self, k: &'a StateKey, v: Value, ttl: Option<Duration>) -> Answer<'a, ()> {
            Box::pin(async move {
                if self.slow_once.swap(false, Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                self.inner.put(k, v, ttl).await
            })
        }
        fn put_if_absent<'a>(
            &'a self,
            k: &'a StateKey,
            v: Value,
            ttl: Option<Duration>,
        ) -> Answer<'a, Value> {
            self.inner.put_if_absent(k, v, ttl)
        }
        fn increment<'a>(
            &'a self,
            k: &'a StateKey,
            by: i64,
            ttl: Option<Duration>,
        ) -> Answer<'a, i64> {
            self.inner.increment(k, by, ttl)
        }
        fn compare_and_swap<'a>(
            &'a self,
            k: &'a StateKey,
            expected: Option<&'a Value>,
            v: Value,
            ttl: Option<Duration>,
        ) -> Answer<'a, bool> {
            let left = self
                .refusals
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            if left.is_ok() {
                return Box::pin(async { Ok(false) });
            }
            self.inner.compare_and_swap(k, expected, v, ttl)
        }
    }

    fn put_string(ks: &ActorKeyspaces, t: &Ticket, key: &str, value: String) {
        ks.store().with_view(&t.key, T, |v| {
            let entry = Entry {
                data: Data::Str(Bytes::from(value)),
                expire_at_ms: None,
            };
            v.set(0, key.as_bytes(), entry)
                .unwrap_or_else(|_| panic!("full"));
        });
    }

    fn sorted_set(member: String) -> CollectionEntry {
        CollectionEntry {
            value: Collection::SortedSet(vec![(Bytes::from(member), 1.0)]),
            expire_at_ms: None,
        }
    }

    /// Which of `keys` a new session of actor `x` finds.
    async fn found(ks: &ActorKeyspaces, keys: &[&str]) -> Vec<bool> {
        let t = ks.enter("x", T).await;
        let out = ks.store().with_view(&t.key, T, |v| {
            keys.iter()
                .map(|k| {
                    v.get(0, k.as_bytes()).is_some()
                        || v.export(0, k.as_bytes(), usize::MAX)
                            .is_ok_and(|e| e.is_some())
                })
                .collect()
        });
        let _ = ks.leave(&t, T).await;
        out
    }

    #[tokio::test]
    async fn sessions_that_leave_together_save_in_one_order() {
        let state = Difficult::new();
        let ks = Arc::new(spaces(state.clone()));
        let a = ks.enter("x", T).await;
        let b = ks.enter("x", T).await;
        put_string(&ks, &a, "first", "1".into());
        state.slow_once.store(true, Ordering::SeqCst);
        let other = ks.clone();
        let first = tokio::spawn(async move { other.leave(&a, T).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        put_string(&ks, &b, "second", "2".into());
        let second = ks.leave(&b, T).await;
        let first = first.await.unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(first, SaveOutcome::Saved { .. }), "{first:?}");
        assert!(matches!(second, SaveOutcome::Saved { .. }), "{second:?}");
        assert_eq!(ks.open_actors(), 0);
        assert_eq!(found(&ks, &["first", "second"]).await, [true, true]);
    }

    #[tokio::test]
    async fn what_another_node_saved_meanwhile_is_kept() {
        let state: Arc<dyn StateStore> = Arc::new(memory());
        let (one, two) = (spaces(state.clone()), spaces(state.clone()));
        let first = one.enter("x", T).await;
        let kept_open = one.enter("x", T).await;
        let second = two.enter("x", T).await;
        put_string(&one, &first, "one", "1".into());
        one.store().with_view(&first.key, T, |v| {
            v.del(0, b"a").unwrap_or_else(|_| panic!("full"));
        });
        put_string(&two, &second, "two", "2".into());
        put_string(&two, &second, "both", "two".into());
        assert!(matches!(
            one.leave(&first, T).await,
            SaveOutcome::Saved { .. }
        ));
        assert!(matches!(
            two.leave(&second, T).await,
            SaveOutcome::Saved { .. }
        ));
        // The first node's sessions have not seen the second's keys, and do not drop them.
        put_string(&one, &kept_open, "later", "3".into());
        put_string(&one, &kept_open, "both", "one".into());
        assert!(matches!(
            one.leave(&kept_open, T).await,
            SaveOutcome::Saved { .. }
        ));
        let ks = spaces(state);
        assert_eq!(
            found(&ks, &["one", "two", "later", "a", "h"]).await,
            [true, true, true, false, true]
        );
        let t = ks.enter("x", T).await;
        ks.store().with_view(&t.key, T, |v| {
            assert_eq!(
                v.get(0, b"both").map(|e| e.data),
                Some(Data::Str(Bytes::from_static(b"one"))),
                "per key, the last save wins"
            );
        });
    }

    #[tokio::test]
    async fn a_save_that_keeps_losing_the_race_is_not_reported_saved() {
        let state = Difficult::new();
        let ks = spaces(state.clone());
        let t = ks.enter("x", T).await;
        put_string(&ks, &t, "k", "v".into());
        state.refusals.store(1, Ordering::SeqCst);
        assert!(matches!(ks.leave(&t, T).await, SaveOutcome::Saved { .. }));
        let t = ks.enter("x", T).await;
        put_string(&ks, &t, "late", "v".into());
        state.refusals.store(u32::MAX, Ordering::SeqCst);
        assert!(matches!(ks.leave(&t, T).await, SaveOutcome::Problem(_)));
        state.refusals.store(0, Ordering::SeqCst);
        assert_eq!(found(&ks, &["k", "late"]).await, [true, false]);
    }

    #[tokio::test]
    async fn over_the_saved_bound_what_fits_is_saved_plain_values_first() {
        let mut ks = spaces(Arc::new(memory()));
        ks.spec.max_saved_bytes = 600;
        let t = ks.enter("x", T).await;
        ks.store().with_view(&t.key, T, |v| {
            v.import(0, b"za", sorted_set("a".repeat(300)))
                .unwrap_or_else(|e| panic!("{e}"));
        });
        put_string(&ks, &t, "cron", "* * * * * id".repeat(10));
        put_string(&ks, &t, "wide", "w".repeat(1000));
        put_string(&ks, &t, "ssh", "ssh-rsa AAAA".into());
        assert_eq!(
            ks.leave(&t, T).await,
            SaveOutcome::Problem(
                "over max_saved_bytes, not saved: 2 keys (db0 \"wide\", db0 \"za\")".into()
            )
        );
        assert_eq!(
            found(&ks, &["cron", "ssh", "za", "wide"]).await,
            [true, true, false, false]
        );
    }

    #[tokio::test]
    async fn what_did_not_load_is_still_saved() {
        let state: Arc<dyn StateStore> = Arc::new(memory());
        let keys = ["k1", "k2", "k3", "k4", "k5", "k6"];
        let ks = spaces(state.clone());
        let t = ks.enter("x", T).await;
        for k in keys {
            put_string(&ks, &t, k, "v".into());
        }
        assert!(matches!(ks.leave(&t, T).await, SaveOutcome::Saved { .. }));
        // A node whose overlays hold less.
        let small = spaces_holding(state.clone(), 2);
        let t = small.enter("x", T).await;
        assert!(matches!(&t.load, LoadOutcome::Problem(p) if p.contains("4 keys over")));
        assert!(matches!(
            small.leave(&t, T).await,
            SaveOutcome::Saved { .. }
        ));
        assert_eq!(found(&spaces(state), &keys).await, [true; 6]);
    }
}
