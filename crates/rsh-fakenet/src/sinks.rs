//! Traits through which the fake internet reports and stores, and simple implementations.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::events::{FakeNetEvent, SessionTag, Verdict};

/// Receives every event. Called inline on the connection task: implementations must be
/// cheap and must not block (push to a channel, append to a buffer).
pub trait FakeNetObserver: Send + Sync + 'static {
    fn on_event(&self, event: FakeNetEvent);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl FakeNetObserver for NullObserver {
    fn on_event(&self, _event: FakeNetEvent) {}
}

/// Keeps events in memory, up to a cap (later events are counted and dropped). For tests and
/// small tools.
#[derive(Debug)]
pub struct MemoryObserver {
    events: Mutex<Vec<FakeNetEvent>>,
    cap: usize,
    dropped: AtomicU64,
}

impl MemoryObserver {
    /// An observer keeping at most `cap` events.
    pub fn new(cap: usize) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            cap,
            dropped: AtomicU64::new(0),
        }
    }

    /// A copy of the events so far.
    pub fn events(&self) -> Vec<FakeNetEvent> {
        self.events.lock().clone()
    }

    /// The verdicts so far.
    pub fn verdicts(&self) -> Vec<Verdict> {
        self.events
            .lock()
            .iter()
            .filter_map(|e| e.as_verdict().cloned())
            .collect()
    }

    /// Events dropped because the cap was reached.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Default for MemoryObserver {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl FakeNetObserver for MemoryObserver {
    fn on_event(&self, event: FakeNetEvent) {
        let mut events = self.events.lock();
        if events.len() < self.cap {
            events.push(event);
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Forwards events to a bounded Tokio channel; drops (and counts) when the channel is full so
/// that a slow consumer never stalls the sink services.
#[derive(Debug)]
pub struct ChannelObserver {
    tx: tokio::sync::mpsc::Sender<FakeNetEvent>,
    dropped: AtomicU64,
}

impl ChannelObserver {
    /// Wraps a sender.
    pub fn new(tx: tokio::sync::mpsc::Sender<FakeNetEvent>) -> Self {
        Self {
            tx,
            dropped: AtomicU64::new(0),
        }
    }

    /// Events dropped because the channel was full or closed.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl FakeNetObserver for ChannelObserver {
    fn on_event(&self, event: FakeNetEvent) {
        if self.tx.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// What an artifact is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactKind {
    /// Retrieved from the real internet by the fetch proxy.
    FetchedPayload {
        url: String,
        final_url: String,
        status: u16,
        content_type: Option<String>,
    },
    /// A mail message accepted by the SMTP sink (RFC 5322 text after dot-unstuffing).
    MailMessage {
        mail_from: String,
        rcpt_to: Vec<String>,
    },
    /// The body of an HTTP request sent by a twin (uploads, exfiltration).
    HttpRequestBody { method: String, url: String },
    /// Raw bytes of a generic TCP stream (up to the recording limit).
    StreamCapture { protocol: String },
}

/// An object to store, addressed by its SHA-256.
#[derive(Clone, Debug)]
pub struct Artifact {
    /// Lower-case hex SHA-256 of `bytes`.
    pub sha256: String,
    pub bytes: Bytes,
    pub kind: ArtifactKind,
    pub session: Option<SessionTag>,
    /// The twin the object came from or was fetched for.
    pub client: SocketAddr,
}

/// Failure to store an artifact.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[error("artifact store failed: {0}")]
pub struct ArtifactError(pub String);

/// Content-addressed storage for payloads, mail and captures. Implementations must be
/// idempotent per `sha256`.
pub trait ArtifactSink: Send + Sync + 'static {
    fn store(&self, artifact: Artifact) -> BoxFuture<'_, Result<(), ArtifactError>>;
}

/// Discards artifacts.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscardArtifacts;

impl ArtifactSink for DiscardArtifacts {
    fn store(&self, _artifact: Artifact) -> BoxFuture<'_, Result<(), ArtifactError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Keeps artifacts in memory, bounded by total bytes. For tests and small tools.
#[derive(Debug)]
pub struct MemoryArtifacts {
    inner: Mutex<MemoryArtifactsInner>,
    max_bytes: usize,
}

#[derive(Debug, Default)]
struct MemoryArtifactsInner {
    by_hash: HashMap<String, Artifact>,
    total: usize,
}

impl MemoryArtifacts {
    /// A store holding at most `max_bytes` of content.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(MemoryArtifactsInner::default()),
            max_bytes,
        }
    }

    /// The artifact with this hash, if stored.
    pub fn get(&self, sha256: &str) -> Option<Artifact> {
        self.inner.lock().by_hash.get(sha256).cloned()
    }

    /// Number of distinct artifacts.
    pub fn len(&self) -> usize {
        self.inner.lock().by_hash.len()
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All artifacts.
    pub fn all(&self) -> Vec<Artifact> {
        self.inner.lock().by_hash.values().cloned().collect()
    }
}

impl Default for MemoryArtifacts {
    fn default() -> Self {
        Self::new(256 << 20)
    }
}

impl ArtifactSink for MemoryArtifacts {
    fn store(&self, artifact: Artifact) -> BoxFuture<'_, Result<(), ArtifactError>> {
        let result = {
            let mut inner = self.inner.lock();
            if inner.by_hash.contains_key(&artifact.sha256) {
                Ok(())
            } else {
                let len = artifact.bytes.len();
                if inner.total.saturating_add(len) > self.max_bytes {
                    Err(ArtifactError("memory store full".into()))
                } else {
                    inner.total = inner.total.saturating_add(len);
                    inner.by_hash.insert(artifact.sha256.clone(), artifact);
                    Ok(())
                }
            }
        };
        Box::pin(async move { result })
    }
}

/// Maps a twin address to its decoy and session. Implemented by the twin farm, which knows
/// which VM got which address.
pub trait SessionDirectory: Send + Sync + 'static {
    fn lookup(&self, client: IpAddr) -> Option<SessionTag>;

    /// Lookup for a connection relayed by a twin gateway, which names itself in the PROXY
    /// header (`gateway`, the twin identifier). Twin-internal addresses are reused across
    /// twins, so an implementation that knows gateways should not fall back to `client` for a
    /// gateway it does not know. The default ignores the gateway.
    fn lookup_via(&self, client: IpAddr, gateway: Option<&str>) -> Option<SessionTag> {
        let _ = gateway;
        self.lookup(client)
    }
}

/// A session directory filled by explicit registration.
#[derive(Debug, Default)]
pub struct StaticSessions {
    map: RwLock<HashMap<IpAddr, SessionTag>>,
    gateways: RwLock<HashMap<String, SessionTag>>,
}

impl StaticSessions {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Associates `client` with `tag`, replacing any previous association.
    pub fn register(&self, client: IpAddr, tag: SessionTag) {
        self.map.write().insert(client, tag);
    }

    /// Removes the association of `client`.
    pub fn unregister(&self, client: IpAddr) -> Option<SessionTag> {
        self.map.write().remove(&client)
    }

    /// Associates the twin gateway named `gateway` (the unique-id its PROXY headers carry)
    /// with `tag`.
    pub fn register_gateway(&self, gateway: &str, tag: SessionTag) {
        self.gateways.write().insert(gateway.to_owned(), tag);
    }

    /// Removes the association of `gateway`.
    pub fn unregister_gateway(&self, gateway: &str) -> Option<SessionTag> {
        self.gateways.write().remove(gateway)
    }
}

impl SessionDirectory for StaticSessions {
    fn lookup(&self, client: IpAddr) -> Option<SessionTag> {
        self.map.read().get(&client).cloned()
    }

    /// A relayed connection is attributed by its gateway only: an unknown gateway gives no
    /// session (and therefore no fetch), whatever its client address.
    fn lookup_via(&self, client: IpAddr, gateway: Option<&str>) -> Option<SessionTag> {
        match gateway {
            Some(g) => self.gateways.read().get(g).cloned(),
            None => self.lookup(client),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::sha256_hex;

    #[tokio::test]
    async fn memory_artifacts_dedupe_and_bound() {
        let store = MemoryArtifacts::new(10);
        let mk = |b: &'static [u8]| Artifact {
            sha256: sha256_hex(b),
            bytes: Bytes::from_static(b),
            kind: ArtifactKind::StreamCapture {
                protocol: "generic".into(),
            },
            session: None,
            client: "192.0.2.1:1".parse().unwrap(),
        };
        store.store(mk(b"12345")).await.unwrap();
        store.store(mk(b"12345")).await.unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.store(mk(b"abcdefgh")).await.is_err());
    }

    #[test]
    fn static_sessions_roundtrip() {
        let dir = StaticSessions::new();
        let ip: IpAddr = "10.9.0.2".parse().unwrap();
        assert!(dir.lookup(ip).is_none());
        dir.register(
            ip,
            SessionTag {
                decoy_id: "d".into(),
                session_id: "s".into(),
                twin_id: None,
            },
        );
        assert_eq!(dir.lookup(ip).unwrap().session_id, "s");
        dir.unregister(ip);
        assert!(dir.lookup(ip).is_none());
    }
}
