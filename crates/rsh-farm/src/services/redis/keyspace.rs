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
//! The actor's server-wide state (`CONFIG SET`, `REPLICAOF`, ACL users and log, persistence
//! counters) lives in the engine store's shared state under a scope of its own,
//! `actor:<actor key>`, without the generation number: it is loaded with the overlay by the
//! actor's first session, saved with it at every session end, and reset in memory after the
//! actor's last session, so it survives reconnections and is never seen by another actor.
//!
//! A saved overlay is JSON cut into base64 chunks of [`CHUNK`] bytes under a small record
//! naming its SHA-256; one that fails its digest, does not parse or exceeds
//! `keyspace.max_saved_bytes` is ignored (the actor starts from the seed) and reported.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use parking_lot::Mutex;
use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_proto_redis::keyspace::{
    Collection, CollectionEntry, Data, Entry, Store, StreamData, StreamId, View, unix_ms,
};
use rsh_proto_redis::state::{ServerState, SharedState};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;

use super::descriptor::KeyspaceSpec;

/// Raw bytes per stored chunk: 45 000 bytes are 60 000 base64 characters, under the state
/// store's 64 KiB value limit.
pub const CHUNK: usize = 45_000;
/// State-store profile the overlays are kept under.
pub const STATE_PROFILE: &str = "rsh-farm/redis";
/// Longest wait for the state store when loading or saving an overlay. The client is
/// already gone when a save runs, so this is not visible to it.
const STORE_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// Keys left out: each alone holds more than a whole saved keyspace may.
    #[serde(skip)]
    unsaved: usize,
}

#[derive(Serialize, Deserialize)]
struct Record {
    sha256: String,
    len: u64,
    chunks: u64,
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
                        snap.unsaved = snap.unsaved.saturating_add(1);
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

/// Applies a snapshot to an empty principal view. Returns false when the overlay bounds cut
/// it short.
fn apply(view: &mut View<'_>, snap: &Snapshot, databases: u32) -> bool {
    let now = view.now_ms();
    let mut complete = true;
    for d in &snap.deleted {
        if d.db >= databases {
            continue;
        }
        if let Some(k) = unb64(&d.key)
            && view.del(d.db, &k).is_err()
        {
            complete = false;
        }
    }
    for e in &snap.entries {
        if e.db >= databases || e.expire_at_ms.is_some_and(|t| t <= now) {
            continue;
        }
        let (Some(k), Some(value)) = (unb64(&e.key), from_saved(&e.value)) else {
            complete = false;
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
        complete &= written;
    }
    complete
}

struct Active {
    key: String,
    sessions: u32,
    loaded: Arc<OnceCell<LoadOutcome>>,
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

    fn chunk_key(&self, actor: &str, digest: &str, i: u64) -> StateKey {
        let short = digest.get(..16).unwrap_or(digest);
        self.key(actor, format!("keyspace/{short}/{i}"))
    }

    fn ttl(&self) -> Option<Duration> {
        self.spec.keep_secs.map(Duration::from_secs)
    }

    /// Enters a session of `actor` at `now_ms`; the first session of an actor loads its
    /// saved overlay.
    pub async fn enter(&self, actor: &str, now_ms: u64) -> Ticket {
        let (key, cell) = {
            let mut g = self.active.lock();
            let a = g.entry(actor.to_owned()).or_insert_with(|| {
                let n = self.generation.fetch_add(1, Ordering::Relaxed);
                Active {
                    key: format!("actor:{actor}#{n}"),
                    sessions: 0,
                    loaded: Arc::new(OnceCell::new()),
                }
            });
            a.sessions = a.sessions.saturating_add(1);
            (a.key.clone(), a.loaded.clone())
        };
        let load = cell
            .get_or_init(|| async {
                match tokio::time::timeout(STORE_TIMEOUT, self.load(actor, &key, now_ms)).await {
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

    async fn load(&self, actor: &str, key: &str, now_ms: u64) -> LoadOutcome {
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
        let max = u64::try_from(self.spec.max_saved_bytes).unwrap_or(u64::MAX);
        if record.len > max {
            return LoadOutcome::Problem(format!(
                "saved keyspace of {} bytes is over max_saved_bytes",
                record.len
            ));
        }
        let mut raw: Vec<u8> = Vec::new();
        for i in 0..record.chunks {
            let Ok(Some(Value::String(s))) = self
                .state
                .get(&self.chunk_key(actor, &record.sha256, i))
                .await
            else {
                return LoadOutcome::Problem("a saved keyspace chunk is missing".into());
            };
            let Some(part) = unb64(&s) else {
                return LoadOutcome::Problem("a saved keyspace chunk is corrupt".into());
            };
            if u64::try_from(raw.len().saturating_add(part.len())).unwrap_or(u64::MAX) > max {
                return LoadOutcome::Problem("saved keyspace over max_saved_bytes".into());
            }
            raw.extend_from_slice(&part);
        }
        if hex::encode(Sha256::digest(&raw)) != record.sha256 {
            return LoadOutcome::Problem("saved keyspace fails its digest".into());
        }
        let Ok(snap) = serde_json::from_slice::<Snapshot>(&raw) else {
            return LoadOutcome::Problem("saved keyspace does not parse".into());
        };
        let entries = snap.entries.len().saturating_add(snap.deleted.len());
        if let Some(server) = snap.server.clone() {
            self.set_server(&scope, server);
        }
        let complete = self
            .store
            .with_view(key, now_ms, |v| apply(v, &snap, self.databases));
        if complete {
            LoadOutcome::Loaded { entries }
        } else {
            LoadOutcome::Problem("saved keyspace loaded in part (overlay bounds)".into())
        }
    }

    /// Leaves a session: saves the actor's changes and, after the actor's last session,
    /// empties its overlay in memory.
    pub async fn leave(&self, ticket: &Ticket, now_ms: u64) -> SaveOutcome {
        let max = self.spec.max_saved_bytes;
        let mut snap = self.store.with_view(&ticket.key, now_ms, |v| {
            self.seed
                .with_view("seed", now_ms, |s| diff(v, s, self.databases, max))
        });
        let server = self.store.shared_state().snapshot(&ticket.scope);
        if server != ServerState::default() {
            snap.server = Some(server);
        }
        let last = {
            let mut g = self.active.lock();
            match g.get_mut(&ticket.actor) {
                Some(a) if a.key == ticket.key => {
                    a.sessions = a.sessions.saturating_sub(1);
                    if a.sessions == 0 {
                        g.remove(&ticket.actor);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            }
        };
        if last {
            self.store.with_view(&ticket.key, now_ms, |v| {
                for db in 0..self.databases {
                    v.flush(db);
                }
            });
            self.set_server(&ticket.scope, ServerState::default());
        }
        match tokio::time::timeout(STORE_TIMEOUT, self.save(&ticket.actor, &snap)).await {
            Ok(SaveOutcome::Saved { .. }) if snap.unsaved > 0 => SaveOutcome::Problem(format!(
                "{} values over max_saved_bytes are not saved",
                snap.unsaved
            )),
            Ok(o) => o,
            Err(_) => SaveOutcome::Problem("state store timed out".into()),
        }
    }

    async fn save(&self, actor: &str, snap: &Snapshot) -> SaveOutcome {
        let raw = match serde_json::to_vec(snap) {
            Ok(r) => r,
            Err(e) => return SaveOutcome::Problem(e.to_string()),
        };
        if raw.len() > self.spec.max_saved_bytes {
            return SaveOutcome::Problem(format!(
                "keyspace of {} bytes is over max_saved_bytes",
                raw.len()
            ));
        }
        let previous = match self.state.get(&self.meta_key(actor)).await {
            Ok(v) => v.and_then(|v| serde_json::from_value::<Record>(v).ok()),
            Err(e) => return SaveOutcome::Problem(format!("state store: {e}")),
        };
        let sha256 = hex::encode(Sha256::digest(&raw));
        let chunks = raw.chunks(CHUNK);
        let count = u64::try_from(chunks.len()).unwrap_or(u64::MAX);
        for (i, part) in (0u64..).zip(chunks) {
            let k = self.chunk_key(actor, &sha256, i);
            if let Err(e) = self
                .state
                .put(&k, Value::String(b64(part)), self.ttl())
                .await
            {
                return SaveOutcome::Problem(format!("state store: {e}"));
            }
        }
        let record = Record {
            sha256: sha256.clone(),
            len: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            chunks: count,
        };
        let v = serde_json::to_value(&record).unwrap_or(Value::Null);
        if let Err(e) = self.state.put(&self.meta_key(actor), v, self.ttl()).await {
            return SaveOutcome::Problem(format!("state store: {e}"));
        }
        // Superseded chunks expire quickly (the state store cannot delete).
        if let Some(old) = previous
            && old.sha256.get(..16) != sha256.get(..16)
        {
            for i in 0..old.chunks.min(1 << 16) {
                let k = self.chunk_key(actor, &old.sha256, i);
                let _ = self
                    .state
                    .put(&k, Value::Null, Some(Duration::from_secs(1)))
                    .await;
            }
        }
        SaveOutcome::Saved { bytes: raw.len() }
    }

    /// Sessions open now, by actor (for tests).
    pub fn open_actors(&self) -> usize {
        self.active.lock().len()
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
        let limits = StoreLimits {
            max_principals: 8,
            max_keys: 16,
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
            SaveOutcome::Problem("1 values over max_saved_bytes are not saved".into())
        );
        let t = ks.enter("x", T).await;
        assert_eq!(t.load, LoadOutcome::Loaded { entries: 1 });
        ks.store().with_view(&t.key, T, |v| {
            assert!(v.export(0, b"small", 200).is_ok_and(|c| c.is_some()));
            assert!(v.export(0, b"big", usize::MAX).is_ok_and(|c| c.is_none()));
        });
    }
}
