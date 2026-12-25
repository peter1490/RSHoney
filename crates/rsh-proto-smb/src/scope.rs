//! Oplocks, leases and share modes seen across connections.
//!
//! An engine instance serves one connection and knows only its own opens. Connections that are
//! given the same [`CachingScope`] (through [`crate::SmbHandler::caching_scope`]) also know which
//! files the others hold open: an open or a write on one of them breaks the oplocks and leases
//! of the others, and an open is refused when the others do not share what it asks for, as
//! between two clients of one server. The scope holds no filesystem state and names files by
//! share and path, so its connections must see the same files under those names. They share
//! byte-range locks too (see [`crate::locks`]), and tell each other of the files they create,
//! rename and delete (see [`crate::notify`]): connections that must not learn each other's
//! file names belong in different scopes.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant;

use crate::fs::SmbPath;
use crate::kept::KeptFiles;
use crate::locks::LockTable;
use crate::notify::ChangeHub;
use crate::server::Durable;

/// Conflicts one connection can be behind with before further ones are dropped.
const BACKLOG: usize = 64;

/// `FILE_SHARE_*`.
const SHARE_READ: u32 = 0x1;
const SHARE_WRITE: u32 = 0x2;
const SHARE_DELETE: u32 = 0x4;
/// The access rights that share modes govern (MS-FSA 2.1.5.1.2.2): `FILE_READ_DATA` and
/// `FILE_EXECUTE`, `FILE_WRITE_DATA` and `FILE_APPEND_DATA`, `DELETE`.
const READING: u32 = 0x0000_0001 | 0x0000_0020;
const WRITING: u32 = 0x0000_0002 | 0x0000_0004;
const DELETING: u32 = 0x0001_0000;

/// What one open asks of a file and lets the others do with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sharing {
    /// Granted access.
    pub(crate) access: u32,
    /// `ShareAccess`.
    pub(crate) share: u32,
}

impl Sharing {
    fn allows(self, access: u32) -> bool {
        (access & READING == 0 || self.share & SHARE_READ != 0)
            && (access & WRITING == 0 || self.share & SHARE_WRITE != 0)
            && (access & DELETING == 0 || self.share & SHARE_DELETE != 0)
    }

    /// Whether the two cannot be open together. An open that touches neither data nor the
    /// name (attributes only) is outside share modes.
    pub(crate) fn clashes(self, other: Sharing) -> bool {
        let governed = READING | WRITING | DELETING;
        self.access & governed != 0
            && other.access & governed != 0
            && !(self.allows(other.access) && other.allows(self.access))
    }
}

/// A lease as other connections know it: `ClientGuid` and lease key (MS-SMB2 3.3.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeaseId {
    pub(crate) client: [u8; 16],
    pub(crate) key: [u8; 16],
}

/// One open of a connection, as far as other opens are concerned.
#[derive(Clone, Debug)]
pub(crate) struct Holding {
    /// Identity of the file (see [`crate::server::file_key`]).
    pub(crate) file: String,
    /// The name the file is open under (see [`crate::server::name_key`]).
    pub(crate) name: String,
    /// The `CreateGuid` the open was asked with, under its client.
    pub(crate) create_guid: Option<LeaseId>,
    pub(crate) lease: Option<LeaseId>,
    /// An attribute-only open that caches nothing: it disturbs nobody's caching.
    pub(crate) stat: bool,
    /// Holds write caching (an exclusive or batch oplock, or a lease with write caching).
    pub(crate) exclusive: bool,
    /// Holds handle caching (a batch oplock, or a lease with handle caching).
    pub(crate) handle: bool,
    /// Has a break it has not acknowledged yet.
    pub(crate) breaking: bool,
    /// Holds an oplock of Level II or above, not a lease.
    pub(crate) oplock: bool,
    /// Marked its file for deletion.
    pub(crate) delete_pending: bool,
    pub(crate) sharing: Sharing,
}

/// What the other opens of a file are, seen from a new one.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Others {
    /// There is one that caching has to be shared with.
    pub(crate) any: bool,
    /// One of them holds write caching.
    pub(crate) exclusive: bool,
    /// One of them has not acknowledged a break yet.
    pub(crate) breaking: bool,
    /// One of them and the new open do not share what the other asks for.
    pub(crate) clash: bool,
    /// Such a one holds handle caching, so it may close when told.
    pub(crate) clash_cached: bool,
    /// One of them holds an oplock.
    pub(crate) oplock: bool,
    /// One of them holds a lease with handle caching.
    pub(crate) lease_handle: bool,
}

impl Others {
    /// Adds another open of the file, seen from the new one `own`. An open under the same
    /// lease is the same cache, but share modes are per open.
    pub(crate) fn see(&mut self, other: &Holding, own: &Holding) {
        if own.lease.is_none() || other.lease != own.lease {
            self.any |= !other.stat;
            self.exclusive |= other.exclusive;
            self.breaking |= other.breaking;
            self.oplock |= other.oplock;
            self.lease_handle |= other.lease.is_some() && other.handle;
        }
        if other.sharing.clashes(own.sharing) {
            self.clash = true;
            self.clash_cached |= other.handle;
        }
    }
}

/// What another connection did to a file this one holds.
#[derive(Debug)]
pub(crate) enum Conflict {
    /// Opened for more than attributes: write caching must go, and read caching too when
    /// the open truncated the file.
    Opened {
        file: String,
        lease: Option<LeaseId>,
        truncated: bool,
        /// The open asks for this and share modes are enforced: holders that do not share
        /// it give up handle caching too, so that they can close.
        asks: Option<Sharing>,
        /// The open waits until the breaks are acknowledged.
        waits: bool,
    },
    /// Renamed by another connection: opens of the name `from` are of the name `to` now, and
    /// a mark for deletion set on it is gone.
    Renamed { from: String, to: SmbPath },
    /// Changed: read caching must go.
    Written {
        file: String,
        lease: Option<LeaseId>,
    },
    /// The mark for deletion of the name `name` was cleared through another connection.
    Unmarked { name: String },
    /// Renamed or marked for deletion by an open outside `lease`: handle caching must go,
    /// and the request waits for the acknowledgements.
    Handles {
        file: String,
        lease: Option<LeaseId>,
    },
}

/// The answer to a [`Notice`]: dropped once the breaks it caused are written, or, when the
/// sender waits for them, once they are acknowledged.
#[derive(Debug)]
pub(crate) struct Done {
    answer: Option<oneshot::Sender<()>>,
    wake: Arc<Notify>,
}

impl Drop for Done {
    fn drop(&mut self) {
        // The channel closes before the waiter is woken to look at it.
        self.answer.take();
        self.wake.notify_one();
    }
}

/// A conflict and the signal its receiver drops.
pub(crate) type Notice = (Conflict, Done);

/// A conflict another connection has been told of.
#[derive(Debug)]
pub(crate) struct Delivery {
    member: u64,
    done: oneshot::Receiver<()>,
}

impl Delivery {
    /// Whether the receiver still holds its [`Done`].
    pub(crate) fn pending(&mut self) -> bool {
        matches!(
            self.done.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        )
    }

    /// Completes when the receiver has dealt with the conflict (or is gone).
    pub(crate) async fn done(&mut self) {
        // An error means the other connection dropped its end: nothing left to wait for.
        let _ = (&mut self.done).await;
    }
}

#[derive(Debug)]
struct Member {
    conflicts: mpsc::Sender<Notice>,
    holdings: Vec<Holding>,
    /// Did not answer a conflict in time: not waited for until it takes one up again, so
    /// that a connection that hangs delays the others once.
    stalled: bool,
}

#[derive(Debug, Default)]
struct State {
    next: u64,
    members: HashMap<u64, Member>,
}

/// The connections that see each other's opens, byte-range locks and changes. One per group
/// of connections the embedder wants to behave as clients of the same server, and who may
/// learn each other's file names.
#[derive(Debug, Default)]
pub struct CachingScope {
    state: Mutex<State>,
    locks: Arc<LockTable>,
    changes: Arc<ChangeHub>,
    /// Extended attributes and descriptors clients set.
    kept: Arc<KeptFiles>,
    /// Durable opens of connections that have ended, oldest first.
    durables: Mutex<Vec<Durable>>,
    /// Signalled when an open is added to `durables`.
    kept_added: Notify,
    /// Whether a task is closing the kept opens as they time out. Cleared under the lock of
    /// `durables`.
    sweeping: AtomicBool,
    /// The last number given to an open of a connection of the scope.
    opens: AtomicU64,
    /// Names marked for deletion whose marking open has closed while others stayed: the last
    /// close deletes them.
    orphans: Mutex<HashSet<String>>,
}

impl CachingScope {
    /// An empty scope.
    pub fn new() -> Self {
        Self::default()
    }

    /// The extended attributes and descriptors the connections keep.
    pub(crate) fn kept(&self) -> Arc<KeptFiles> {
        self.kept.clone()
    }

    /// The byte-range locks the connections of the scope share.
    pub(crate) fn locks(&self) -> Arc<LockTable> {
        self.locks.clone()
    }

    /// Where the connections of the scope tell each other of changes (`CHANGE_NOTIFY`).
    pub(crate) fn changes(&self) -> Arc<ChangeHub> {
        self.changes.clone()
    }

    /// Number of files on which a byte-range lock is held or waited for.
    pub fn locked_files(&self) -> usize {
        self.locks.files()
    }

    /// Number of durable opens kept for a client to reconnect to. Those that have timed out
    /// are closed first.
    pub fn disconnected_opens(&self) -> usize {
        let (gone, left) = {
            let mut held = self.durables.lock();
            let gone = take_gone(&mut held, |_| false);
            (gone, held.len())
        };
        abandon(gone);
        left
    }

    /// Keeps a durable open of a connection that ended; past `limit` the oldest goes. An open
    /// that goes without having been taken up again is reported closed: when it times out (at
    /// once while a runtime runs, else at the next use of the scope), when another open
    /// disturbs it, when the limit pushes it out or with the scope.
    pub(crate) fn keep(self: &Arc<Self>, durable: Durable, limit: usize) {
        let gone = {
            let mut held = self.durables.lock();
            let mut gone = take_gone(&mut held, |_| false);
            held.push(durable);
            let over = held.len().saturating_sub(limit);
            gone.extend(held.drain(..over));
            gone
        };
        abandon(gone);
        self.kept_added.notify_one();
        self.sweep();
    }

    /// Starts the task that closes the kept opens as they time out, if none runs.
    fn sweep(self: &Arc<Self>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let scope = self.clone();
        runtime.spawn(async move {
            loop {
                let next = {
                    let held = scope.durables.lock();
                    let next = held.iter().map(|d| d.expires).min();
                    if next.is_none() {
                        scope.sweeping.store(false, Ordering::SeqCst);
                    }
                    next
                };
                let Some(at) = next else { return };
                tokio::select! {
                    () = tokio::time::sleep_until(at) => {
                        scope.disconnected_opens();
                    }
                    () = scope.kept_added.notified() => {}
                }
            }
        });
    }

    /// Takes the kept open that `which` accepts.
    pub(crate) fn reclaim(&self, which: impl Fn(&Durable) -> bool) -> Option<Durable> {
        let (gone, taken) = {
            let mut held = self.durables.lock();
            let gone = take_gone(&mut held, |_| false);
            let at = held.iter().position(which);
            (gone, at.map(|at| held.remove(at)))
        };
        abandon(gone);
        taken
    }

    /// Closes the kept opens of `file`: another open disturbs it, and the server does not
    /// keep them for clients that are not there to answer a break.
    pub(crate) fn purge(&self, file: &str) {
        let gone = take_gone(&mut self.durables.lock(), |d| d.file == file);
        abandon(gone);
    }

    /// A number no open of the scope has had.
    pub(crate) fn next_open(&self) -> u64 {
        self.opens.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    /// Number of connections currently in the scope.
    pub fn connections(&self) -> usize {
        self.state.lock().members.len()
    }

    pub(crate) fn join(self: Arc<Self>) -> (Membership, mpsc::Receiver<Notice>) {
        let (tx, rx) = mpsc::channel(BACKLOG);
        let mut s = self.state.lock();
        s.next = s.next.wrapping_add(1);
        let id = s.next;
        s.members.insert(
            id,
            Member {
                conflicts: tx,
                holdings: Vec::new(),
                stalled: false,
            },
        );
        drop(s);
        (
            Membership {
                scope: self,
                id,
                wake: Arc::new(Notify::new()),
            },
            rx,
        )
    }
}

/// Takes the kept opens `gone` accepts, and those that have timed out, out of `held`. They are
/// to be reported closed once its lock is released.
fn take_gone(held: &mut Vec<Durable>, gone: impl Fn(&Durable) -> bool) -> Vec<Durable> {
    let now = Instant::now();
    let (out, left) = std::mem::take(held)
        .into_iter()
        .partition(|d| d.expires <= now || gone(d));
    *held = left;
    out
}

fn abandon(gone: Vec<Durable>) {
    gone.into_iter().for_each(Durable::abandon);
}

impl Drop for CachingScope {
    fn drop(&mut self) {
        abandon(std::mem::take(self.durables.get_mut()));
    }
}

/// One connection's place in a scope, left when dropped.
#[derive(Debug)]
pub(crate) struct Membership {
    scope: Arc<CachingScope>,
    id: u64,
    /// Signalled when a conflict this connection sent has been answered.
    wake: Arc<Notify>,
}

impl Drop for Membership {
    fn drop(&mut self) {
        self.scope.state.lock().members.remove(&self.id);
    }
}

impl Membership {
    /// Signalled when something this connection waits for may have happened.
    pub(crate) fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    /// Replaces what this connection holds.
    pub(crate) fn update(&self, holdings: Vec<Holding>) {
        if let Some(m) = self.scope.state.lock().members.get_mut(&self.id) {
            m.holdings = holdings;
        }
    }

    /// A number for a new open, that no open of the scope has had.
    pub(crate) fn next_open(&self) -> u64 {
        self.scope.next_open()
    }

    /// This connection takes conflicts up again.
    pub(crate) fn alive(&self) {
        if let Some(m) = self.scope.state.lock().members.get_mut(&self.id) {
            m.stalled = false;
        }
    }

    /// Stops waiting for the receivers that have not answered.
    pub(crate) fn give_up_on(&self, deliveries: &mut [Delivery]) {
        for d in deliveries {
            if d.pending()
                && let Some(m) = self.scope.state.lock().members.get_mut(&d.member)
            {
                m.stalled = true;
            }
        }
    }

    fn others(s: &State, own: u64, holding: &Holding) -> Others {
        let mut others = Others::default();
        for (_, m) in s.members.iter().filter(|(id, _)| **id != own) {
            for h in m.holdings.iter().filter(|h| h.file == holding.file) {
                if m.stalled {
                    // It was given its time to give its caching up, and did not: the caching
                    // counts as gone, as after a break nobody acknowledges.
                    let h = Holding {
                        exclusive: false,
                        handle: false,
                        breaking: false,
                        oplock: false,
                        delete_pending: false,
                        ..h.clone()
                    };
                    others.see(&h, holding);
                } else {
                    others.see(h, holding);
                }
            }
        }
        others
    }

    /// Records the open this connection is about to make, and returns what the other
    /// connections have open of the same file. One step, so that two connections opening at
    /// once cannot both believe they are alone. With `enforce`, an open that clashes is not
    /// recorded. The record lasts until the next [`Membership::update`].
    pub(crate) fn claim(&self, holding: Holding, enforce: bool) -> Others {
        let mut s = self.scope.state.lock();
        let others = Self::others(&s, self.id, &holding);
        if !(enforce && others.clash)
            && let Some(m) = s.members.get_mut(&self.id)
        {
            m.holdings.push(holding);
        }
        others
    }

    /// Whether another connection has `file` open.
    #[cfg(test)]
    fn peek_any(&self, file: &str) -> bool {
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .any(|(_, m)| m.holdings.iter().any(|h| h.file == file))
    }

    /// Keeps a durable open of this connection, which is ending.
    pub(crate) fn keep(&self, durable: Durable, limit: usize) {
        self.scope.keep(durable, limit);
    }

    /// Takes the kept open that `which` accepts.
    pub(crate) fn reclaim(&self, which: impl Fn(&Durable) -> bool) -> Option<Durable> {
        self.scope.reclaim(which)
    }

    /// Drops the kept opens of `file`.
    pub(crate) fn purge(&self, file: &str) {
        self.scope.purge(file);
    }

    /// Whether another connection holds a lease of `file` with handle caching, outside
    /// `own`, that could still be asked for it.
    pub(crate) fn handle_leased(&self, file: &str, own: Option<LeaseId>) -> bool {
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, m)| **id != self.id && !m.stalled)
            .flat_map(|(_, m)| &m.holdings)
            .any(|h| {
                h.file == file
                    && h.lease.is_some()
                    && (own.is_none() || h.lease != own)
                    && (h.handle || h.breaking)
            })
    }

    /// Whether another connection has `file` open.
    pub(crate) fn open_elsewhere(&self, file: &str) -> bool {
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .any(|(_, m)| m.holdings.iter().any(|h| h.file == file))
    }

    /// Whether an open of another connection was asked with this `CreateGuid`.
    pub(crate) fn create_guid_held(&self, guid: LeaseId) -> bool {
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .any(|(_, m)| m.holdings.iter().any(|h| h.create_guid == Some(guid)))
    }

    /// Whether the name `name` is marked for deletion by another connection, or by an open
    /// that has closed.
    pub(crate) fn delete_pending(&self, name: &str) -> bool {
        if self.scope.orphans.lock().contains(name) {
            return true;
        }
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .any(|(_, m)| {
                m.holdings
                    .iter()
                    .any(|h| h.name == name && h.delete_pending)
            })
    }

    /// The marking open of `name` closed while its file stayed open under it.
    pub(crate) fn orphan(&self, name: &str) {
        self.scope.orphans.lock().insert(name.to_owned());
    }

    /// Whether `name` was left to be deleted by its last close; the mark is taken.
    pub(crate) fn take_orphan(&self, name: &str) -> bool {
        self.scope.orphans.lock().remove(name)
    }

    /// Whether `name` was left to be deleted.
    pub(crate) fn orphaned(&self, name: &str) -> bool {
        self.scope.orphans.lock().contains(name)
    }

    /// Whether another connection has the name `name` open.
    pub(crate) fn name_open_elsewhere(&self, name: &str) -> bool {
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .any(|(_, m)| m.holdings.iter().any(|h| h.name == name))
    }

    /// The file `file` that had the name `name` has the name `to_name` (identity `to_file`):
    /// the other connections that hold it are told, their records and the kept durable opens
    /// follow, and a mark for deletion of the old name is gone. Returns what to wait for.
    pub(crate) fn renamed(
        &self,
        file: &str,
        name: &str,
        to_file: &str,
        to_name: &str,
        to: &SmbPath,
    ) -> Vec<Delivery> {
        self.scope.orphans.lock().remove(name);
        for d in self.scope.durables.lock().iter_mut() {
            d.renamed(file, name, to_file, to);
        }
        let mut told = Vec::new();
        let mut s = self.scope.state.lock();
        for (id, m) in s.members.iter_mut().filter(|(id, _)| **id != self.id) {
            let mut held = false;
            for h in &mut m.holdings {
                if h.file == file && h.name == name {
                    to_file.clone_into(&mut h.file);
                    to_name.clone_into(&mut h.name);
                    h.delete_pending = false;
                    held = true;
                }
            }
            if !held {
                continue;
            }
            let (answer, done) = oneshot::channel();
            let notice = Done {
                answer: Some(answer),
                wake: self.wake.clone(),
            };
            let renamed = Conflict::Renamed {
                from: name.to_owned(),
                to: to.clone(),
            };
            if m.conflicts.try_send((renamed, notice)).is_ok() && !m.stalled {
                told.push(Delivery { member: *id, done });
            }
        }
        told
    }

    /// Whether any other connection has a file under the directory named `name` open.
    pub(crate) fn open_below(&self, name: &str) -> bool {
        let below = format!("{name}\\");
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .flat_map(|(_, m)| &m.holdings)
            .any(|h| h.name.starts_with(&below))
    }

    /// The mark for deletion of the name `name` is cleared: what an open that has closed left
    /// is forgotten, and the other connections that hold the name are told to clear theirs.
    /// Returns what to wait for.
    pub(crate) fn unmark(&self, name: &str) -> Vec<Delivery> {
        self.scope.orphans.lock().remove(name);
        let mut told = Vec::new();
        let mut s = self.scope.state.lock();
        for (id, m) in s.members.iter_mut().filter(|(id, _)| **id != self.id) {
            let mut marked = false;
            for h in &mut m.holdings {
                if h.name == name && h.delete_pending {
                    h.delete_pending = false;
                    marked = true;
                }
            }
            if !marked {
                continue;
            }
            let (answer, done) = oneshot::channel();
            let notice = Done {
                answer: Some(answer),
                wake: self.wake.clone(),
            };
            let unmarked = Conflict::Unmarked {
                name: name.to_owned(),
            };
            if m.conflicts.try_send((unmarked, notice)).is_ok() && !m.stalled {
                told.push(Delivery { member: *id, done });
            }
        }
        told
    }

    /// Whether an open of `file` elsewhere does not let it be deleted or renamed.
    pub(crate) fn pins(&self, file: &str, share: u32) -> bool {
        let s = self.scope.state.lock();
        let wanted = Sharing {
            access: DELETING,
            share,
        };
        s.members
            .iter()
            .filter(|(id, _)| **id != self.id)
            .flat_map(|(_, m)| &m.holdings)
            .any(|h| h.file == file && h.sharing.clashes(wanted))
    }

    /// Tells every other connection that holds the file. A stalled one is told but not
    /// among those to wait for.
    pub(crate) fn publish(&self, file: &str, conflict: impl Fn() -> Conflict) -> Vec<Delivery> {
        let s = self.scope.state.lock();
        s.members
            .iter()
            .filter(|(id, m)| **id != self.id && m.holdings.iter().any(|h| h.file == file))
            .filter_map(|(id, m)| {
                let (answer, done) = oneshot::channel();
                let notice = Done {
                    answer: Some(answer),
                    wake: self.wake.clone(),
                };
                // A connection that is this far behind misses the break.
                m.conflicts.try_send((conflict(), notice)).ok()?;
                (!m.stalled).then_some(Delivery { member: *id, done })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sharing(access: u32, share: u32) -> Sharing {
        Sharing { access, share }
    }

    fn holding(file: &str, held: Sharing) -> Holding {
        Holding {
            file: file.to_owned(),
            name: file.to_owned(),
            create_guid: None,
            lease: None,
            stat: false,
            exclusive: true,
            handle: true,
            breaking: false,
            oplock: false,
            delete_pending: false,
            sharing: held,
        }
    }

    #[test]
    fn a_member_that_does_not_answer_is_waited_for_once() {
        let scope = Arc::new(CachingScope::new());
        let (slow, mut slow_rx) = scope.clone().join();
        let (quick, _quick_rx) = scope.clone().join();
        slow.update(vec![holding("F", sharing(0x1, 0x7))]);
        let told = || {
            quick.publish("F", || Conflict::Written {
                file: "F".to_owned(),
                lease: None,
            })
        };
        let mut first = told();
        assert_eq!(first.len(), 1);
        quick.give_up_on(&mut first);
        // Still told, so that it breaks what it must when it reads again.
        assert!(told().is_empty());
        assert!(slow_rx.try_recv().is_ok() && slow_rx.try_recv().is_ok());
        slow.alive();
        let mut again = told();
        assert_eq!(again.len(), 1);
        assert!(again[0].pending());
        let (_, done) = slow_rx.try_recv().expect("the third notice");
        drop(done);
        assert!(!again[0].pending());
        // An answer in time, even a late look at it, is no reason to stop waiting.
        quick.give_up_on(&mut again);
        assert_eq!(told().len(), 1);
    }

    #[test]
    fn a_claim_that_clashes_is_not_recorded() {
        let scope = Arc::new(CachingScope::new());
        let (a, _a_rx) = scope.clone().join();
        let (b, _b_rx) = scope.clone().join();
        let alone = a.claim(holding("F", sharing(0x1, 0x1)), true);
        assert!(!alone.any && !alone.clash);
        assert!(!a.pins("F", 0x7), "its own");
        assert!(b.pins("F", 0x7) && !b.pins("G", 0x7));
        let refused = b.claim(holding("F", sharing(0x2, 0x7)), true);
        assert!(refused.clash && refused.clash_cached && refused.exclusive);
        assert!(!a.peek_any("F"));
        drop(a);
        assert_eq!(scope.connections(), 1);
    }

    #[test]
    fn share_modes_follow_the_access_asked_for() {
        let all = SHARE_READ | SHARE_WRITE | SHARE_DELETE;
        let read = 0x1;
        // Nothing shared: a second reader is refused, an attribute open is not.
        assert!(sharing(read, 0).clashes(sharing(read, all)));
        assert!(sharing(read, all).clashes(sharing(read, 0)));
        assert!(!sharing(read, 0).clashes(sharing(0x80, 0)));
        // Readers sharing read: a writer and a deleter are refused, a reader is not.
        let reader = sharing(read, SHARE_READ);
        assert!(!reader.clashes(sharing(read, all)));
        assert!(reader.clashes(sharing(0x2, all)));
        assert!(reader.clashes(sharing(0x4, all)));
        assert!(reader.clashes(sharing(DELETING, all)));
        assert!(!reader.clashes(sharing(0x20, all)));
    }
}
