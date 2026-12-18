//! TLS ≤ 1.2 session cache for session-ID (RFC 5246 §7.3) and ticket (RFC 5077) resumption.
//!
//! One cache is shared by every connection of a listener (or of the control and data
//! connections of an FTP decoy). It is bounded: when full, the oldest session is evicted.
//! Which sessions are stored and for how long is decided by the persona
//! (`sessions.tls12_session_id_resumption`, `tls12_ticket_resumption`,
//! `tls12_session_lifetime`).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// What is kept of a completed TLS ≤ 1.2 handshake to resume it.
#[derive(Clone)]
pub(crate) struct StoredSession {
    /// Name of the persona that created the session (sessions never cross personas).
    pub persona: String,
    pub version: u16,
    pub suite: u16,
    pub master: Vec<u8>,
    pub ems: bool,
    /// Unix time the session was created, from the environment.
    pub created: u64,
    /// SNI of the original handshake (RFC 6066 §3: resumption requires the same name).
    pub sni: Option<String>,
}

impl std::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSession")
            .field("persona", &self.persona)
            .field("version", &self.version)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// The lookup key of a session: its ID or the ticket that carries it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SessionKey<'a> {
    Id(&'a [u8]),
    Ticket(&'a [u8]),
}

impl SessionKey<'_> {
    fn bytes(&self) -> Vec<u8> {
        let (tag, b) = match self {
            SessionKey::Id(b) => (b'i', *b),
            SessionKey::Ticket(b) => (b't', *b),
        };
        let mut k = Vec::with_capacity(b.len().saturating_add(1));
        k.push(tag);
        k.extend_from_slice(b);
        k
    }
}

struct Inner {
    map: HashMap<Vec<u8>, StoredSession>,
    order: VecDeque<Vec<u8>>,
}

/// A bounded, thread-safe store of resumable TLS ≤ 1.2 sessions.
pub struct SessionCache {
    capacity: usize,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for SessionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCache")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

/// Largest ticket or session ID used as a key (longer client values are never looked up).
const MAX_KEY_LEN: usize = 65_535;

impl SessionCache {
    /// A cache holding at most `capacity` sessions (at least one).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Number of stored sessions.
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// Whether the cache holds no session.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Forgets every session.
    pub fn clear(&self) {
        let mut g = self.lock();
        g.map.clear();
        g.order.clear();
    }

    pub(crate) fn insert(&self, key: SessionKey<'_>, session: StoredSession) {
        let k = key.bytes();
        if k.len() > MAX_KEY_LEN {
            return;
        }
        let mut g = self.lock();
        if g.map.insert(k.clone(), session).is_none() {
            g.order.push_back(k);
        }
        while g.map.len() > self.capacity {
            match g.order.pop_front() {
                Some(old) => {
                    g.map.remove(&old);
                }
                None => break,
            }
        }
    }

    pub(crate) fn get(&self, key: SessionKey<'_>) -> Option<StoredSession> {
        let k = key.bytes();
        if k.len() > MAX_KEY_LEN {
            return None;
        }
        self.lock().map.get(&k).cloned()
    }

    pub(crate) fn remove(&self, key: SessionKey<'_>) {
        let k = key.bytes();
        let mut g = self.lock();
        if g.map.remove(&k).is_some() {
            g.order.retain(|o| *o != k);
        }
    }
}
