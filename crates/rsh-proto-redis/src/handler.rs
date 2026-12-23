//! The caller's side of a connection: telemetry, credentials, the shared keyspace and the
//! sink that receives would-be persistence content.

use std::sync::{Arc, Mutex, PoisonError};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::events::RedisEvent;
use crate::keyspace::Store;
use crate::state::SharedState;

/// Everything the engine calls back into. [`RedisServices`] is a ready-made implementation.
pub trait RedisHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &RedisEvent);
    /// A credential event: `false` when it could not be kept. The engine cuts a password out
    /// of its other events only once a credential event that reports it was kept. Default:
    /// [`Self::on_event`], kept.
    fn on_credential(&self, conn: &ConnInfo, event: &RedisEvent) -> bool {
        self.on_event(conn, event);
        true
    }
    /// Resolves when the handler can take more events; awaited before the engine handles the
    /// next message of the client. It must resolve within a bound. Default: at once.
    fn wait_for_room(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
    /// Verdict on credentials.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// Seeded keyspace and per-principal overlays, shared by every connection to the decoy.
    fn store(&self) -> &Store;
    /// Receives the content `SAVE` and friends would have written.
    fn persistence_sink(&self) -> &dyn PersistenceSink;
    /// Overlay key: whose writes this connection sees. Default: the accepted principal, or the
    /// client address when there is none.
    fn principal_key(&self, conn: &ConnInfo, principal: Option<&str>) -> String {
        match principal {
            Some(p) => format!("principal:{p}"),
            None => format!("peer:{}", conn.peer.ip()),
        }
    }
    /// Resolves when the engine should stop. Level-triggered.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    /// Server-wide state (`CONFIG SET`, `REPLICAOF`, ACL users and log, persistence and
    /// replication counters). Default: the store's own [`crate::state::MemoryState`].
    fn shared_state(&self) -> &dyn SharedState {
        self.store().shared_state()
    }
    /// Whose server-wide state this connection reads and changes. Default: the overlay key
    /// ([`Self::principal_key`]), so one attacker's changes stay invisible to another; a
    /// constant gives every connection the same state, as a real server does.
    fn state_scope(&self, conn: &ConnInfo, principal: Option<&str>) -> String {
        self.principal_key(conn, principal)
    }
}

/// What a would-be file is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistMeta {
    /// Command that triggered the write (`SAVE`, `BGSAVE`, `SHUTDOWN`).
    pub trigger: String,
    /// `dir` at the time.
    pub dir: String,
    /// `dbfilename` at the time.
    pub dbfilename: String,
    /// Path the server would have written.
    pub path: String,
    /// The connection.
    pub conn: ConnInfo,
}

/// How a would-be file ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistOutcome {
    /// Size of the whole content.
    pub size: u64,
    /// SHA-256 of the whole content, hexadecimal.
    pub sha256: String,
    /// The writer got only the first `limits.max_persist_bytes`.
    pub truncated: bool,
}

/// Receives would-be persistence content. Nothing is ever written to the host by the engine.
pub trait PersistenceSink: Send + Sync + 'static {
    /// Starts one would-be file.
    fn open(&self, meta: &PersistMeta) -> Box<dyn PersistWriter>;
}

/// One would-be file, streamed.
pub trait PersistWriter: Send {
    /// Next chunk, in order.
    fn write(&mut self, chunk: &[u8]);
    /// End of content.
    fn finish(self: Box<Self>, outcome: &PersistOutcome);
}

/// Drops the content (the event still carries size and hash).
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscardSink;

struct DiscardWriter;

impl PersistWriter for DiscardWriter {
    fn write(&mut self, _chunk: &[u8]) {}
    fn finish(self: Box<Self>, _outcome: &PersistOutcome) {}
}

impl PersistenceSink for DiscardSink {
    fn open(&self, _meta: &PersistMeta) -> Box<dyn PersistWriter> {
        Box::new(DiscardWriter)
    }
}

/// One would-be file kept by [`MemorySink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedFile {
    /// What it is.
    pub meta: PersistMeta,
    /// Content received.
    pub content: Vec<u8>,
    /// How it ended (`None` while open).
    pub outcome: Option<PersistOutcome>,
}

/// Keeps would-be files in memory, at most `max_files`. For tests and inspection.
#[derive(Clone, Debug)]
pub struct MemorySink {
    files: Arc<Mutex<Vec<PersistedFile>>>,
    max_files: usize,
}

impl MemorySink {
    /// A sink keeping at most `max_files` files.
    pub fn new(max_files: usize) -> Self {
        Self {
            files: Arc::new(Mutex::new(Vec::new())),
            max_files,
        }
    }

    /// Files so far.
    pub fn files(&self) -> Vec<PersistedFile> {
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct MemoryWriter {
    files: Arc<Mutex<Vec<PersistedFile>>>,
    index: Option<usize>,
}

impl PersistWriter for MemoryWriter {
    fn write(&mut self, chunk: &[u8]) {
        let mut g = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = self.index.and_then(|i| g.get_mut(i)) {
            f.content.extend_from_slice(chunk);
        }
    }

    fn finish(self: Box<Self>, outcome: &PersistOutcome) {
        let mut g = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = self.index.and_then(|i| g.get_mut(i)) {
            f.outcome = Some(outcome.clone());
        }
    }
}

impl PersistenceSink for MemorySink {
    fn open(&self, meta: &PersistMeta) -> Box<dyn PersistWriter> {
        let mut g = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let index = (g.len() < self.max_files).then(|| {
            g.push(PersistedFile {
                meta: meta.clone(),
                content: Vec::new(),
                outcome: None,
            });
            g.len() - 1
        });
        Box::new(MemoryWriter {
            files: Arc::clone(&self.files),
            index,
        })
    }
}

/// Receives events.
pub trait RedisObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &RedisEvent);
}

/// Drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl RedisObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &RedisEvent) {}
}

/// Keeps events in memory up to a capacity. For tests.
#[derive(Clone, Debug)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<RedisEvent>>>,
    capacity: usize,
}

impl EventLog {
    /// A log keeping at most `capacity` events.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::new())),
            capacity,
        }
    }

    /// Events so far.
    pub fn events(&self) -> Vec<RedisEvent> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl RedisObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &RedisEvent) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A [`RedisHandler`] assembled from parts.
#[derive(Clone)]
pub struct RedisServices {
    observer: Arc<dyn RedisObserver>,
    auth: Arc<dyn AuthPolicy>,
    store: Arc<Store>,
    sink: Arc<dyn PersistenceSink>,
    shutdown: CancellationToken,
    state: Option<Arc<dyn SharedState>>,
}

impl RedisServices {
    /// Services over `store` with no observer, [`RejectAll`] and [`DiscardSink`].
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            observer: Arc::new(NullObserver),
            auth: Arc::new(RejectAll),
            store,
            sink: Arc::new(DiscardSink),
            shutdown: CancellationToken::new(),
            state: None,
        }
    }

    /// Sets the server-wide state (default: the store's own).
    pub fn with_shared_state(mut self, s: Arc<dyn SharedState>) -> Self {
        self.state = Some(s);
        self
    }

    /// Sets the observer.
    pub fn with_observer(mut self, o: Arc<dyn RedisObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the credential policy.
    pub fn with_auth_policy(mut self, a: Arc<dyn AuthPolicy>) -> Self {
        self.auth = a;
        self
    }

    /// Sets the persistence sink.
    pub fn with_sink(mut self, s: Arc<dyn PersistenceSink>) -> Self {
        self.sink = s;
        self
    }

    /// Sets the shutdown token.
    pub fn with_shutdown(mut self, t: CancellationToken) -> Self {
        self.shutdown = t;
        self
    }

    /// The store.
    pub fn store_arc(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }
}

impl RedisHandler for RedisServices {
    fn on_event(&self, conn: &ConnInfo, event: &RedisEvent) {
        self.observer.on_event(conn, event);
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn store(&self) -> &Store {
        &self.store
    }

    fn persistence_sink(&self) -> &dyn PersistenceSink {
        self.sink.as_ref()
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        let t = self.shutdown.clone();
        Box::pin(async move { t.cancelled().await })
    }

    fn shared_state(&self) -> &dyn SharedState {
        match &self.state {
            Some(s) => s.as_ref(),
            None => self.store.shared_state(),
        }
    }
}
