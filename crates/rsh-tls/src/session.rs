//! Session cache for TLS ≤ 1.2 session-ID (RFC 5246 §7.3) and ticket (RFC 5077) resumption,
//! and for TLS 1.3 PSK resumption (RFC 8446 §4.6.1).
//!
//! One cache is shared by every connection of a listener (or of the control and data
//! connections of an FTP decoy). It is bounded in sessions and in bytes: when full, the oldest
//! session is evicted. A session whose server name is longer than a DNS name is not kept.
//! Which sessions are stored and for how long is decided by the persona
//! (`sessions.tls12_session_id_resumption`, `tls12_ticket_resumption`,
//! `tls12_session_lifetime`, `tls13_psk_resumption`, `tls13_ticket_lifetime`).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// What a TLS 1.3 ticket adds to its stored session.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ticket13 {
    pub age_add: u32,
    /// Unix time in milliseconds the ticket was issued, from the environment.
    pub issued_ms: u64,
    /// The same for the full handshake that this chain of tickets started with.
    pub origin_ms: u64,
}

/// What is kept of a completed handshake to resume it.
#[derive(Clone)]
pub(crate) struct StoredSession {
    /// Name of the persona that created the session (sessions never cross personas).
    pub persona: String,
    pub version: u16,
    pub suite: u16,
    /// The TLS ≤ 1.2 master secret, or the PSK of a TLS 1.3 ticket.
    pub master: Vec<u8>,
    pub ems: bool,
    /// Set for a TLS 1.3 ticket.
    pub ticket13: Option<Ticket13>,
    /// Unix time the session was created, from the environment.
    pub created: u64,
    /// The `max_fragment_length` code the server acknowledged: it belongs to the session
    /// (RFC 6066 §4), whatever the hello that resumes it offers.
    pub max_fragment: Option<u8>,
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
    Ticket13(&'a [u8]),
}

impl SessionKey<'_> {
    fn bytes(&self) -> Vec<u8> {
        let (tag, b) = match self {
            SessionKey::Id(b) => (b'i', *b),
            SessionKey::Ticket(b) => (b't', *b),
            SessionKey::Ticket13(b) => (b'p', *b),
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
    /// [`footprint`] of everything stored.
    bytes: usize,
}

impl Inner {
    fn remove(&mut self, key: &[u8]) -> Option<StoredSession> {
        let session = self.map.remove(key)?;
        self.bytes = self.bytes.saturating_sub(footprint(key, &session));
        Some(session)
    }
}

/// The bytes of variable length a stored session holds. The key is held twice.
fn footprint(key: &[u8], session: &StoredSession) -> usize {
    [
        key.len(),
        key.len(),
        session.persona.len(),
        session.master.len(),
        session.sni.as_ref().map_or(0, String::len),
    ]
    .into_iter()
    .fold(0, usize::saturating_add)
}

/// A bounded, thread-safe store of resumable sessions.
pub struct SessionCache {
    capacity: usize,
    max_bytes: usize,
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

/// The longest server name a kept session may have: a DNS name is at most 255 bytes.
const MAX_SNI_LEN: usize = 255;

impl SessionCache {
    /// The default byte limit, [`SessionCache::with_max_bytes`].
    pub const DEFAULT_MAX_BYTES: usize = 1 << 20;

    /// A cache holding at most `capacity` sessions (at least one).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            max_bytes: Self::DEFAULT_MAX_BYTES,
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                order: VecDeque::new(),
                bytes: 0,
            }),
        }
    }

    /// Bounds the bytes the stored sessions hold (keys, secrets and names), 1 MiB by default.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Bytes the stored sessions hold, as [`SessionCache::with_max_bytes`] counts them.
    pub fn bytes(&self) -> usize {
        self.lock().bytes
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
        g.bytes = 0;
    }

    pub(crate) fn insert(&self, key: SessionKey<'_>, session: StoredSession) {
        let k = key.bytes();
        if k.len() > MAX_KEY_LEN {
            return;
        }
        let size = footprint(&k, &session);
        let kept = session.sni.as_ref().map_or(0, String::len) <= MAX_SNI_LEN;
        let mut g = self.lock();
        // Whatever was under this key is not what the client now holds.
        if g.remove(&k).is_some() {
            g.order.retain(|o| *o != k);
        }
        if !kept || size > self.max_bytes {
            return;
        }
        g.map.insert(k.clone(), session);
        g.order.push_back(k);
        g.bytes = g.bytes.saturating_add(size);
        while g.map.len() > self.capacity || g.bytes > self.max_bytes {
            match g.order.pop_front() {
                Some(old) => {
                    g.remove(&old);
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
        let _ = self.take(key);
    }

    /// Removes and returns the session: only one caller gets it.
    pub(crate) fn take(&self, key: SessionKey<'_>) -> Option<StoredSession> {
        let k = key.bytes();
        let mut g = self.lock();
        let session = g.remove(&k)?;
        g.order.retain(|o| *o != k);
        Some(session)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use proptest::prelude::*;

    use super::*;

    fn session(sni_len: usize) -> StoredSession {
        StoredSession {
            persona: "illustrative".to_owned(),
            version: 0x0303,
            suite: 0xc02b,
            master: vec![0; 48],
            ems: true,
            ticket13: None,
            created: 0,
            max_fragment: None,
            sni: Some("a".repeat(sni_len)),
        }
    }

    fn key(n: usize) -> [u8; 8] {
        (n as u64).to_be_bytes()
    }

    fn holds(cache: &SessionCache, n: usize) -> bool {
        cache.get(SessionKey::Id(&key(n))).is_some()
    }

    #[test]
    fn a_name_longer_than_a_dns_name_is_not_kept() {
        let cache = SessionCache::new(8);
        cache.insert(SessionKey::Id(&key(1)), session(255));
        assert!(holds(&cache, 1));
        for len in [256, 60_000] {
            cache.insert(SessionKey::Id(&key(2)), session(len));
            assert!(!holds(&cache, 2), "{len}");
        }
        // Nor does it leave behind what was under its key.
        cache.insert(SessionKey::Id(&key(1)), session(256));
        assert!(cache.is_empty());
        assert_eq!(cache.bytes(), 0);
    }

    #[test]
    fn the_cache_is_bounded_in_bytes() {
        let one = footprint(&SessionKey::Id(&key(0)).bytes(), &session(100));
        let cache = SessionCache::new(1000).with_max_bytes(3 * one);
        for n in 0..5 {
            cache.insert(SessionKey::Id(&key(n)), session(100));
        }
        assert_eq!((cache.len(), cache.bytes()), (3, 3 * one));
        assert!(!holds(&cache, 1) && holds(&cache, 2), "the oldest go first");
        // Replacing and removing keep the count right.
        cache.insert(SessionKey::Id(&key(2)), session(0));
        assert_eq!(cache.bytes(), 3 * one - 100);
        cache.remove(SessionKey::Id(&key(3)));
        assert_eq!(cache.bytes(), 2 * one - 100);
        cache.clear();
        assert_eq!(cache.bytes(), 0);
        // One that does not fit on its own is not kept, and evicts nothing.
        let cache = SessionCache::new(8).with_max_bytes(one);
        cache.insert(SessionKey::Id(&key(0)), session(100));
        cache.insert(SessionKey::Id(&key(1)), session(101));
        assert!(holds(&cache, 0) && !holds(&cache, 1));
        // A full cache of the longest names stays within the default.
        let cache = SessionCache::new(100_000);
        for n in 0..5000 {
            cache.insert(SessionKey::Id(&key(n)), session(255));
        }
        assert!(cache.bytes() <= SessionCache::DEFAULT_MAX_BYTES);
        assert!(cache.len() > 2000);
    }

    proptest! {
        /// Whatever is done with it, the cache stays within both bounds and its count is exact.
        #[test]
        fn the_byte_count_follows_the_contents(
            ops in prop::collection::vec((0u8..4, 0usize..6, 0usize..300), 0..64),
            max in 0usize..2000,
        ) {
            let cache = SessionCache::new(4).with_max_bytes(max);
            for (op, n, len) in ops {
                let k = key(n);
                match op {
                    0 => cache.remove(SessionKey::Id(&k)),
                    1 => drop(cache.take(SessionKey::Id(&k))),
                    _ => cache.insert(SessionKey::Id(&k), session(len)),
                }
                let g = cache.lock();
                prop_assert!(g.map.len() <= 4 && g.bytes <= max);
                let stored: usize = g.map.iter().map(|(k, s)| footprint(k, s)).sum();
                prop_assert_eq!(g.bytes, stored);
                prop_assert_eq!(g.order.len(), g.map.len());
                prop_assert_eq!(g.order.iter().collect::<HashSet<_>>().len(), g.order.len());
            }
        }
    }
}
