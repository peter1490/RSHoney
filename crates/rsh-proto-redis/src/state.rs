//! Server-wide state: what one connection changes and every later connection of the same
//! *scope* sees. A real server has one such state; a decoy keeps one per scope so that one
//! attacker's changes stay invisible to another (the scope defaults to the principal key, see
//! [`crate::RedisHandler::state_scope`]).
//!
//! The state covers `CONFIG SET` values, the `REPLICAOF` role, users created with
//! `ACL SETUSER`, `ACL LOG` entries, function libraries, the script cache, the slow log, the
//! persistence counters `SAVE` and `BGSAVE` move, and the replication ID and offset. The caller supplies the store through [`SharedState`];
//! [`MemoryState`] (kept by every [`crate::keyspace::Store`]) is the default.
//!
//! Every collection is bounded by the persona (`acl.max_users`, `acl.max_log`,
//! `limits.max_scripts`, `limits.max_script_cache_bytes`, `limits.max_slowlog_bytes`, the
//! number of configuration parameters) or by the store's bounds (scopes, feed capacity).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// A user as `ACL SETUSER` left it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AclUser {
    /// User name.
    pub name: String,
    /// `on` (otherwise `off`).
    pub enabled: bool,
    /// `nopass`: any password logs in.
    pub nopass: bool,
    /// SHA-256 of each password, lower-case hexadecimal, in the order added.
    pub passwords: Vec<String>,
    /// Other flags (`sanitize-payload`…), in the order set.
    pub flags: Vec<String>,
    /// Key patterns (`~*`, `%R~x`).
    pub keys: Vec<String>,
    /// Channel patterns (`&*`).
    pub channels: Vec<String>,
    /// Command rules (`+@all`, `-flushall`).
    pub commands: Vec<String>,
    /// Selectors (`(~k +get)`), in the order added.
    #[serde(default)]
    pub selectors: Vec<AclSelector>,
}

/// One selector of an [`AclUser`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AclSelector {
    /// Command rules.
    pub commands: Vec<String>,
    /// Key patterns.
    pub keys: Vec<String>,
    /// Channel patterns.
    pub channels: Vec<String>,
}

impl AclUser {
    /// A new user named `name`: disabled, no password, no permission.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            ..Self::default()
        }
    }
}

/// One `ACL LOG` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AclLogEntry {
    /// Events grouped in this entry.
    pub count: u64,
    /// Why (`auth`).
    pub reason: String,
    /// Where (`toplevel`).
    pub context: String,
    /// What was refused (the command).
    pub object: String,
    /// User name presented.
    pub username: String,
    /// First event, Unix milliseconds.
    pub created_ms: u64,
    /// Last event, Unix milliseconds.
    pub updated_ms: u64,
    /// `CLIENT INFO` line of the client at the last event.
    pub client_info: String,
    /// Entry number, from 0.
    pub entry_id: u64,
}

/// A function of a `FUNCTION LOAD`ed library. Only functions that return a constant are kept.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryFunction {
    /// Name, as registered.
    pub name: String,
    /// `description`, when given.
    pub description: Option<String>,
    /// `flags`, as given.
    pub flags: Vec<String>,
    /// The returned literal, as written.
    pub returns: String,
}

/// A library of `FUNCTION LOAD`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionLibrary {
    /// Name from the shebang line.
    pub name: String,
    /// The code as sent.
    pub code: String,
    /// Registered functions.
    pub functions: Vec<LibraryFunction>,
}

/// The state of one scope.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServerState {
    /// `CONFIG SET` values over the persona's, lower-case names, latest last.
    pub config: Vec<(String, String)>,
    /// Master named by `REPLICAOF host port` (never contacted).
    pub replica_of: Option<(String, String)>,
    /// Users created or changed by `ACL SETUSER`.
    pub acl_users: Vec<AclUser>,
    /// The generator of `math.random` in scripts; `None`: as the server started.
    #[serde(default)]
    pub lua_random: Option<u64>,
    /// `FUNCTION LOAD`ed libraries, oldest first.
    #[serde(default)]
    pub functions: Vec<FunctionLibrary>,
    /// The scripts `SCRIPT LOAD` and `EVAL` cached, oldest first: every connection of the
    /// scope may run them until `SCRIPT FLUSH`. At most `limits.max_scripts` of them and
    /// `limits.max_script_cache_bytes` bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) scripts: Vec<CachedScript>,
    /// Persona users removed by `ACL DELUSER`.
    pub acl_deleted: Vec<String>,
    /// `ACL LOG`, newest first.
    pub acl_log: VecDeque<AclLogEntry>,
    /// Next `ACL LOG` entry number.
    pub acl_log_next_id: u64,
    /// Saves (`SAVE`, `BGSAVE`, `SHUTDOWN`).
    pub rdb_saves: u64,
    /// Time of the last save, Unix seconds.
    pub last_save_secs: Option<u64>,
    /// A background save "runs" until this time, Unix milliseconds.
    pub bgsave_until_ms: Option<u64>,
    /// An AOF rewrite waits for the background save.
    pub aof_scheduled: bool,
    /// AOF rewrites started.
    pub aof_rewrites: u64,
    /// Forks (background saves and rewrites, replication payloads).
    pub forks: u64,
    /// Writes since the last save.
    pub changes_since_save: u64,
    /// Full resynchronisations served.
    pub sync_full: u64,
    /// Replication ID drawn when the first replica attached.
    pub replid: Option<String>,
    /// Replication offset: bytes of the replication stream.
    pub repl_offset: u64,
    /// Database of the last command of the replication stream.
    pub stream_db: Option<u32>,
    /// Replicas attached now; connections, so never saved.
    #[serde(default, skip)]
    pub(crate) replicas: Vec<Replica>,
    /// The slow log, newest first; kept while the process runs, as a server's is. At most
    /// `limits.max_slowlog_bytes`.
    #[serde(default, skip)]
    pub(crate) slowlog: VecDeque<SlowEntry>,
    /// Bytes of the slow log's entries (see [`SlowEntry::weight`]).
    #[serde(default, skip)]
    pub(crate) slowlog_bytes: usize,
    /// Number of the next slow log entry.
    #[serde(default, skip)]
    pub(crate) slowlog_next: u64,
}

/// One script of the cache.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedScript {
    /// SHA-1 of the body, lower-case hexadecimal.
    pub(crate) sha: String,
    /// The code as sent.
    #[serde(with = "base64_bytes")]
    pub(crate) body: Bytes,
    /// Loaded by `SCRIPT LOAD`: the last to make room.
    pub(crate) loaded: bool,
}

/// Bytes as a base64 string, for the state a caller saves.
mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(body: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(body))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD
            .decode(text)
            .map(Bytes::from)
            .map_err(serde::de::Error::custom)
    }
}

/// One entry of the slow log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SlowEntry {
    pub(crate) id: u64,
    /// Unix seconds.
    pub(crate) secs: u64,
    /// How long the command took.
    pub(crate) micros: u64,
    /// The arguments, secrets hidden and long ones cut.
    pub(crate) args: Vec<Bytes>,
    pub(crate) addr: String,
    pub(crate) name: Bytes,
    /// Arguments the command had.
    pub(crate) argc: u64,
}

impl SlowEntry {
    /// The memory the entry holds: its text and what points at it.
    pub(crate) fn weight(&self) -> usize {
        self.args
            .iter()
            .map(|a| a.len().saturating_add(size_of::<Bytes>()))
            .fold(
                size_of::<Self>()
                    .saturating_add(self.addr.len())
                    .saturating_add(self.name.len()),
                usize::saturating_add,
            )
    }
}

/// An attached replica, as `INFO` and `ROLE` list it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Replica {
    /// Client ID of its connection.
    pub(crate) id: u64,
    pub(crate) ip: String,
    /// The port it announced.
    pub(crate) port: u16,
    /// The offset it last acknowledged.
    pub(crate) ack: u64,
    /// When, Unix milliseconds.
    pub(crate) ack_ms: u64,
}

impl ServerState {
    /// The `CONFIG SET` value of `name` (case-insensitive), if any.
    pub fn config_value(&self, name: &str) -> Option<&str> {
        self.config
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Sets `name` (lower-cased) to `value`.
    pub fn set_config(&mut self, name: &str, value: &str) {
        let name = name.to_ascii_lowercase();
        self.config.retain(|(k, _)| *k != name);
        self.config.push((name, value.to_owned()));
    }
}

/// One command of the replication stream: a write of the scope, in the database it ran in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedItem {
    /// Client ID of the connection that ran it (a replica does not get its own writes).
    pub origin: u64,
    /// Database the command ran in.
    pub db: u32,
    /// Command and arguments as received.
    pub argv: Arc<[Bytes]>,
}

/// Where server-wide state lives. Implementations must be cheap and must not block: the
/// engine calls them while answering a command.
pub trait SharedState: Send + Sync + 'static {
    /// Runs `f` on the state of `scope` (a default state when there is none yet).
    fn update(&self, scope: &str, f: &mut dyn FnMut(&mut ServerState));

    /// A copy of the state of `scope`.
    fn snapshot(&self, scope: &str) -> ServerState {
        let mut out = ServerState::default();
        self.update(scope, &mut |s| out.clone_from(s));
        out
    }

    /// Hands a write of `scope` to the replicas attached in that scope. Default: dropped.
    fn propagate(&self, scope: &str, item: FeedItem) {
        let _ = (scope, item);
    }

    /// The replication stream of `scope`, for a replica that attaches. Default: none.
    fn subscribe(&self, scope: &str) -> Option<broadcast::Receiver<FeedItem>> {
        let _ = scope;
        None
    }
}

#[derive(Debug, Default)]
struct Slot {
    state: ServerState,
    used: u64,
}

/// [`SharedState`] in memory: at most `max_scopes` scopes (the least recently used is dropped
/// beyond that), and a replication stream per scope holding at most `feed_capacity` commands
/// for a slow replica (older ones are skipped).
#[derive(Debug)]
pub struct MemoryState {
    slots: Mutex<HashMap<String, Slot>>,
    feeds: Mutex<HashMap<String, broadcast::Sender<FeedItem>>>,
    max_scopes: usize,
    feed_capacity: usize,
    tick: AtomicU64,
}

impl MemoryState {
    /// A store of at most `max_scopes` scopes and `feed_capacity` queued stream commands.
    pub fn new(max_scopes: usize, feed_capacity: usize) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            feeds: Mutex::new(HashMap::new()),
            max_scopes: max_scopes.max(1),
            feed_capacity: feed_capacity.clamp(1, 1 << 16),
            tick: AtomicU64::new(0),
        }
    }

    /// Scopes with a state.
    pub fn scopes(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl Default for MemoryState {
    fn default() -> Self {
        Self::new(10_000, 1024)
    }
}

impl SharedState for MemoryState {
    fn update(&self, scope: &str, f: &mut dyn FnMut(&mut ServerState)) {
        let now = self.tick.fetch_add(1, Ordering::Relaxed);
        let mut g = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.contains_key(scope)
            && g.len() >= self.max_scopes
            && let Some(oldest) = g.iter().min_by_key(|(_, s)| s.used).map(|(k, _)| k.clone())
        {
            g.remove(&oldest);
        }
        let slot = g.entry(scope.to_owned()).or_default();
        slot.used = now;
        f(&mut slot.state);
    }

    fn propagate(&self, scope: &str, item: FeedItem) {
        let g = self.feeds.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tx) = g.get(scope) {
            // No receiver: nobody is attached; the item is dropped.
            let _ = tx.send(item);
        }
    }

    fn subscribe(&self, scope: &str) -> Option<broadcast::Receiver<FeedItem>> {
        let mut g = self.feeds.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.contains_key(scope) && g.len() >= self.max_scopes {
            g.retain(|_, tx| tx.receiver_count() > 0);
            if g.len() >= self.max_scopes {
                return None;
            }
        }
        let cap = self.feed_capacity;
        Some(
            g.entry(scope.to_owned())
                .or_insert_with(|| broadcast::channel(cap).0)
                .subscribe(),
        )
    }
}
