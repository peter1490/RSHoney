//! Commands waiting on keys (`BLPOP`, `XREAD BLOCK` and the like). A real server serves the
//! command that has waited longest, key by key, as soon as the write is done: the connection
//! that writes does the serving here, and the queues say who comes next.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::oneshot;

use crate::session::{GroupRead, Reply};
use crate::values::StreamId;

/// What a blocking command waits for.
pub(crate) enum BlockOp {
    /// `BLPOP`, `BRPOP`.
    Pop { keys: Vec<Bytes>, left: bool },
    /// `BLMOVE`, `BRPOPLPUSH`.
    Move {
        src: Bytes,
        dst: Bytes,
        from_left: bool,
        to_left: bool,
    },
    /// `BZPOPMIN`, `BZPOPMAX`.
    ZPop { keys: Vec<Bytes>, max: bool },
    /// `BLMPOP`.
    Mpop {
        keys: Vec<Bytes>,
        left: bool,
        count: usize,
    },
    /// `BZMPOP`.
    ZMpop {
        keys: Vec<Bytes>,
        max: bool,
        count: usize,
    },
    /// `XREAD BLOCK`: entries after each ID.
    XRead {
        streams: Vec<(Bytes, StreamId)>,
        limit: Option<usize>,
    },
    /// `XREADGROUP BLOCK` with `>` on every stream.
    XReadGroup {
        keys: Vec<Bytes>,
        read: Box<GroupRead>,
    },
}

impl BlockOp {
    /// Whether the command is answered (with a refusal) when its key goes.
    pub(crate) fn wakes_without_key(&self) -> bool {
        matches!(self, Self::XReadGroup { .. })
    }

    /// The keys waited on, each once.
    pub(crate) fn keys(&self) -> Vec<Bytes> {
        let all: Vec<&Bytes> = match self {
            Self::Pop { keys, .. }
            | Self::ZPop { keys, .. }
            | Self::Mpop { keys, .. }
            | Self::ZMpop { keys, .. }
            | Self::XReadGroup { keys, .. } => keys.iter().collect(),
            Self::Move { src, .. } => vec![src],
            Self::XRead { streams, .. } => streams.iter().map(|(k, _)| k).collect(),
        };
        let mut seen = HashSet::new();
        all.into_iter()
            .filter(|k| seen.insert(*k))
            .cloned()
            .collect()
    }
}

/// A blocked command, as the connection that serves it needs it.
pub(crate) struct Job {
    /// Full command name, for the statistics.
    pub(crate) name: String,
    /// Command name without its subcommand.
    pub(crate) canon: String,
    /// Command flags, for propagation.
    pub(crate) flags: Vec<String>,
    pub(crate) op: BlockOp,
    pub(crate) args: Vec<Bytes>,
    /// The user of the blocked connection, whose permissions are looked at again when it is
    /// served.
    pub(crate) user: Option<String>,
    /// The database and protocol of the blocked connection.
    pub(crate) db: u32,
    pub(crate) proto: u8,
    /// Its client id (`CLIENT UNBLOCK`).
    pub(crate) client: u64,
}

/// A queued command and where its reply goes.
pub(crate) struct Waiter {
    pub(crate) job: Arc<Job>,
    pub(crate) keys: Vec<Bytes>,
    pub(crate) tx: oneshot::Sender<Vec<Reply>>,
}

/// The blocked commands of one view.
#[derive(Default)]
pub(crate) struct Waiting {
    waiters: HashMap<u64, Waiter>,
    /// Per key, the waiters in the order they blocked. No empty queue is kept.
    queues: HashMap<(u32, Bytes), VecDeque<u64>>,
    /// Keys with waiters that were written, in that order, each once (`marked`).
    ready: VecDeque<(u32, Bytes)>,
    marked: HashSet<(u32, Bytes)>,
}

impl std::fmt::Debug for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waiting")
            .field("waiters", &self.waiters.len())
            .field("keys", &self.queues.len())
            .finish()
    }
}

impl Waiting {
    /// Queues `id` behind those waiting already, on every key of its command. `false`, and
    /// nothing queued, when one of the queues holds `max_per_key` waiters.
    pub(crate) fn enqueue(&mut self, id: u64, waiter: Waiter, max_per_key: usize) -> bool {
        let db = waiter.job.db;
        let full = |k: &Bytes| {
            self.queues
                .get(&(db, k.clone()))
                .is_some_and(|q| q.len() >= max_per_key)
        };
        if max_per_key == 0 || waiter.keys.iter().any(full) {
            return false;
        }
        for k in &waiter.keys {
            self.queues
                .entry((db, k.clone()))
                .or_default()
                .push_back(id);
        }
        self.waiters.insert(id, waiter);
        true
    }

    /// Takes `id` out of every queue.
    pub(crate) fn remove(&mut self, id: u64) -> Option<Waiter> {
        let waiter = self.waiters.remove(&id)?;
        for k in &waiter.keys {
            let at = (waiter.job.db, k.clone());
            if let Some(q) = self.queues.get_mut(&at) {
                q.retain(|w| *w != id);
                if q.is_empty() {
                    self.queues.remove(&at);
                }
            }
        }
        Some(waiter)
    }

    /// `db` was emptied: every key of it that is waited on is looked at again.
    pub(crate) fn flushed(&mut self, db: u32) {
        let keys: Vec<(u32, Bytes)> = self
            .queues
            .keys()
            .filter(|(d, _)| *d == db)
            .cloned()
            .collect();
        for k in keys {
            self.written(&k);
        }
    }

    /// `key` was written.
    pub(crate) fn written(&mut self, key: &(u32, Bytes)) {
        if self.queues.contains_key(key) && self.marked.insert(key.clone()) {
            self.ready.push_back(key.clone());
        }
    }

    /// Two databases changed places.
    pub(crate) fn swapped(&mut self, a: u32, b: u32) {
        let keys: Vec<(u32, Bytes)> = self
            .queues
            .keys()
            .filter(|(d, _)| *d == a || *d == b)
            .cloned()
            .collect();
        for k in keys {
            self.written(&k);
        }
    }

    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// The written key that has been waiting longest to be looked at.
    pub(crate) fn next_ready(&mut self) -> Option<(u32, Bytes)> {
        let key = self.ready.pop_front()?;
        self.marked.remove(&key);
        Some(key)
    }

    /// Who waits on `key`, the longest first.
    pub(crate) fn queued(&self, key: &(u32, Bytes)) -> Vec<u64> {
        self.queues
            .get(key)
            .map_or_else(Vec::new, |q| q.iter().copied().collect())
    }

    pub(crate) fn job(&self, id: u64) -> Option<Arc<Job>> {
        self.waiters.get(&id).map(|w| Arc::clone(&w.job))
    }

    /// The waiting command of a client.
    pub(crate) fn of_client(&self, client: u64) -> Option<u64> {
        self.waiters
            .iter()
            .find(|(_, w)| w.job.client == client)
            .map(|(id, _)| *id)
    }
}
