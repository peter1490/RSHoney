//! The KDC's [`TicketStore`]: the tickets a decoy issued, kept in the node's state store
//! (`shared.state`) so that a ticket presented after a restart, a decoy rebuild or on another
//! node sharing the store is still traced to the session that received it.
//!
//! The engine asks the store synchronously; the state store is asynchronous. So:
//!
//! * records live in memory (an engine [`MemoryTicketStore`], bounded) and are written
//!   through, in the background, by one writer task per store: each ticket under its own key
//!   (expiring with the ticket), plus an index of the most recent fingerprints and end
//!   times, bounded to [`MAX_INDEXED`] entries;
//! * the first session or datagram of a surface loads the index and its records into memory
//!   ([`NodeTicketStore::preload`]) before the engine runs, within [`STATE_IO`].
//!
//! The ticket-granting keys do not go through this store: they derive from the seed the node
//! keeps for the decoy (`catalog.persistent`), so [`TicketStore::load_secrets`] has nothing
//! and the engine generates them from that seed, the same keys at every start.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_proto_kerberos::{IssuedTicket, MemoryTicketStore, SealedSecrets, TicketStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{OnceCell, mpsc};

/// State-store profile the records are kept under.
pub const STATE_PROFILE: &str = "rsh-farm/kerberos";
/// Most fingerprints in the durable index (about 48 bytes each, under the state store's
/// 64 KiB value limit).
pub const MAX_INDEXED: usize = 1024;
/// Most records waiting for the writer; beyond, records stay in memory only (counted).
const WRITE_QUEUE: usize = 1024;
/// Longest wait for the state store, per operation.
const STATE_IO: Duration = Duration::from_secs(2);
/// Longest wait for the whole preload (what is not loaded by then stays in the store).
const PRELOAD: Duration = Duration::from_secs(5);
/// Shortest life of a stored record (a ticket already past its end time is still kept a
/// moment, so that the record outlives the request that presents it).
const MIN_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Index {
    /// `(fingerprint, endtime)`, oldest first.
    entries: VecDeque<(String, i64)>,
}

impl Index {
    fn push(&mut self, fingerprint: &str, endtime: i64, now: i64) {
        self.entries.retain(|(f, e)| *e >= now && f != fingerprint);
        while self.entries.len() >= MAX_INDEXED {
            self.entries.pop_front();
        }
        self.entries.push_back((fingerprint.to_owned(), endtime));
    }
}

/// The ticket store of one decoy surface.
pub struct NodeTicketStore {
    memory: MemoryTicketStore,
    state: Arc<dyn StateStore>,
    decoy: String,
    writer: parking_lot::Mutex<Option<mpsc::Sender<IssuedTicket>>>,
    loaded: OnceCell<()>,
    not_written: AtomicU64,
}

impl std::fmt::Debug for NodeTicketStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeTicketStore")
            .field("decoy", &self.decoy)
            .field("not_written", &self.not_written.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn key(decoy: &str, name: String) -> StateKey {
    StateKey {
        decoy: decoy.to_owned(),
        profile: STATE_PROFILE.to_owned(),
        scope: ScopeKey::Decoy,
        name,
    }
}

fn ticket_key(decoy: &str, fingerprint: &str) -> StateKey {
    key(decoy, format!("ticket/{fingerprint}"))
}

fn index_key(decoy: &str) -> StateKey {
    key(decoy, "tickets/index".to_owned())
}

/// Bounded wait on a state-store call; `None` on error or timeout.
async fn io<T, E: std::fmt::Display>(
    what: &str,
    f: impl std::future::Future<Output = Result<T, E>>,
) -> Option<T> {
    match tokio::time::timeout(STATE_IO, f).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, what, "kerberos ticket store");
            None
        }
        Err(_) => {
            tracing::debug!(what, "kerberos ticket store timed out");
            None
        }
    }
}

impl NodeTicketStore {
    /// A store for the decoy `decoy` over the node's state store, keeping at most
    /// `max_tickets` records in memory.
    pub fn new(state: Arc<dyn StateStore>, decoy: &str, max_tickets: usize) -> Self {
        Self {
            memory: MemoryTicketStore::new(max_tickets),
            state,
            decoy: decoy.to_owned(),
            writer: parking_lot::Mutex::new(None),
            loaded: OnceCell::new(),
            not_written: AtomicU64::new(0),
        }
    }

    /// Records kept in memory only (writer queue full, or no runtime to write from).
    pub fn not_written(&self) -> u64 {
        self.not_written.load(Ordering::Relaxed)
    }

    /// Loads the durable records into memory, once, within [`PRELOAD`]; later calls return
    /// at once. The most recent records are loaded first.
    pub async fn preload(&self) {
        self.loaded
            .get_or_init(|| async {
                let _ = tokio::time::timeout(PRELOAD, self.load_index()).await;
            })
            .await;
    }

    async fn load_index(&self) {
        let Some(Some(v)) = io("index", self.state.get(&index_key(&self.decoy))).await else {
            return;
        };
        let Ok(index) = serde_json::from_value::<Index>(v) else {
            return;
        };
        for (fingerprint, _) in index.entries.iter().rev().take(MAX_INDEXED) {
            let k = ticket_key(&self.decoy, fingerprint);
            if let Some(Some(v)) = io("ticket", self.state.get(&k)).await
                && let Ok(t) = serde_json::from_value::<IssuedTicket>(v)
                && t.fingerprint == *fingerprint
            {
                self.memory.record_ticket(&self.decoy, &t);
            }
        }
    }

    /// The writer's queue, started on first use (needs a tokio runtime).
    fn sender(&self) -> Option<mpsc::Sender<IssuedTicket>> {
        let mut g = self.writer.lock();
        if let Some(tx) = g.as_ref().filter(|tx| !tx.is_closed()) {
            return Some(tx.clone());
        }
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let (tx, rx) = mpsc::channel(WRITE_QUEUE);
        handle.spawn(write_loop(self.state.clone(), self.decoy.clone(), rx));
        *g = Some(tx.clone());
        Some(tx)
    }
}

/// Writes records and the index until every sender is gone.
async fn write_loop(
    state: Arc<dyn StateStore>,
    decoy: String,
    mut rx: mpsc::Receiver<IssuedTicket>,
) {
    let mut index = match io("index", state.get(&index_key(&decoy))).await {
        Some(Some(v)) => serde_json::from_value::<Index>(v).unwrap_or_default(),
        _ => Index::default(),
    };
    while let Some(t) = rx.recv().await {
        let life = t.endtime.saturating_sub(t.issued_at);
        let ttl = Duration::from_secs(u64::try_from(life).unwrap_or(0)).max(MIN_TTL);
        let v = serde_json::to_value(&t).unwrap_or(Value::Null);
        let _ = io(
            "ticket",
            state.put(&ticket_key(&decoy, &t.fingerprint), v, Some(ttl)),
        )
        .await;
        index.push(&t.fingerprint, t.endtime, t.issued_at);
        // Records that came meanwhile go in before the index is written once.
        while let Ok(more) = rx.try_recv() {
            let life = more.endtime.saturating_sub(more.issued_at);
            let ttl = Duration::from_secs(u64::try_from(life).unwrap_or(0)).max(MIN_TTL);
            let v = serde_json::to_value(&more).unwrap_or(Value::Null);
            let _ = io(
                "ticket",
                state.put(&ticket_key(&decoy, &more.fingerprint), v, Some(ttl)),
            )
            .await;
            index.push(&more.fingerprint, more.endtime, more.issued_at);
        }
        let v = serde_json::to_value(&index).unwrap_or(Value::Null);
        let _ = io("index", state.put(&index_key(&decoy), v, None)).await;
    }
}

impl TicketStore for NodeTicketStore {
    fn load_secrets(&self, _decoy_id: &str) -> Option<SealedSecrets> {
        // The keys derive from the decoy's kept seed (see the module documentation).
        None
    }

    fn save_secrets(&self, _decoy_id: &str, _sealed: &SealedSecrets) {}

    fn record_ticket(&self, decoy_id: &str, ticket: &IssuedTicket) {
        self.memory.record_ticket(decoy_id, ticket);
        let sent = self
            .sender()
            .is_some_and(|tx| tx.try_send(ticket.clone()).is_ok());
        if !sent {
            self.not_written.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn find_ticket(&self, decoy_id: &str, fingerprint: &str) -> Option<IssuedTicket> {
        self.memory.find_ticket(decoy_id, fingerprint)
    }
}
