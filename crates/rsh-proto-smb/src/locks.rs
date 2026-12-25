//! Byte-range locks (MS-FSA 2.1.4.10, 2.1.5.7 and 2.1.5.8), kept per file and shared by the
//! connections of a [`crate::CachingScope`]; a connection outside any scope has its own table.
//!
//! The table only knows ranges and who holds them. Which status a conflict answers, and what
//! an access mask must hold to lock, come from the persona.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;

/// One range a request asks to lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Range {
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) exclusive: bool,
}

#[derive(Clone, Copy, Debug)]
struct Held {
    member: u64,
    open: u64,
    range: Range,
}

/// Why a request that may wait was not granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Blocked {
    /// Another lock is in the way. The wait is registered; this is the generation of the
    /// file's locks at the refusal.
    Waiting(u64),
    /// The connection holds as many locks as it may.
    Full,
}

/// Why a lock was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Another lock is in the way.
    Conflict,
    /// The connection holds as many locks as it may.
    Full,
}

#[derive(Debug, Default)]
struct FileLocks {
    held: Vec<Held>,
    /// Raised by every change that gives waiting requests a reason to look again.
    generation: u64,
    /// Members and opens with a request waiting on this file.
    waiting: HashSet<(u64, u64)>,
}

#[derive(Debug, Default)]
struct State {
    next: u64,
    files: HashMap<String, FileLocks>,
    wakers: HashMap<u64, Arc<Notify>>,
    /// Where the file went, for the opens (member, open) that held or waited when it was
    /// renamed. Their connections may still know it by the old name.
    moved: HashMap<(u64, u64), String>,
}

impl State {
    /// The name `by` finds its file's locks under: `file`, unless it was renamed under it.
    fn filed(&self, by: (u64, u64), file: &str) -> String {
        self.moved.get(&by).map_or(file, String::as_str).to_owned()
    }

    fn count(&self, member: u64) -> usize {
        self.files
            .values()
            .map(|f| f.held.iter().filter(|h| h.member == member).count())
            .sum()
    }

    /// Raises the generation of `file` and tells the other members that wait on it.
    fn changed(&mut self, file: &str, by: u64) {
        let Some(f) = self.files.get_mut(file) else {
            return;
        };
        f.generation = f.generation.wrapping_add(1);
        for (m, _) in f.waiting.iter().filter(|(m, _)| *m != by) {
            if let Some(w) = self.wakers.get(m) {
                w.notify_one();
            }
        }
    }

    /// Drops the entries that hold nothing and have nobody waiting.
    fn prune(&mut self) {
        self.files
            .retain(|_, f| !f.held.is_empty() || !f.waiting.is_empty());
    }
}

/// The ranges locked in the files of one scope.
#[derive(Debug, Default)]
pub(crate) struct LockTable {
    state: Mutex<State>,
    #[cfg(test)]
    after_refusal: Hook,
}

/// Run once, when the table is free again after a refusal of [`LockMember::lock_or_wait`].
#[cfg(test)]
#[derive(Default)]
struct Hook(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl std::fmt::Debug for Hook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hook")
    }
}

/// One connection's place in a table; its locks go when it is dropped.
#[derive(Debug)]
pub(crate) struct LockMember {
    table: Arc<LockTable>,
    id: u64,
    /// Whether closing an open (the end of the connection included) gives waiting requests a
    /// reason to look again.
    close_wakes: bool,
}

/// Whether two ranges overlap (MS-FSA 2.1.4.10, as Samba's `byte_range_overlap`): a range of
/// length 0 at offset 0 overlaps nothing, one elsewhere only what strictly surrounds it.
fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    if a == (0, 0) || b == (0, 0) {
        return false;
    }
    let last = |(offset, length): (u64, u64)| offset.wrapping_add(length).wrapping_sub(1);
    !(a.0 > last(b) || b.0 > last(a))
}

/// Whether `held` keeps `new`, asked by (`member`, `open`), from being taken. Shared locks
/// never conflict; a shared lock may sit on the same open's exclusive one.
fn blocks_lock(held: &Held, member: u64, open: u64, new: Range) -> bool {
    if !held.range.exclusive && !new.exclusive {
        return false;
    }
    if held.range.exclusive && !new.exclusive && held.member == member && held.open == open {
        return false;
    }
    overlaps(
        (held.range.offset, held.range.length),
        (new.offset, new.length),
    )
}

/// Whether `held` forbids a read (`write` false) or write of the range by (`member`, `open`):
/// an exclusive lock of another open forbids both, any shared lock forbids writing, the
/// holder's included.
fn blocks_io(held: &Held, member: u64, open: u64, offset: u64, length: u64, write: bool) -> bool {
    let own = held.member == member && held.open == open;
    let forbidding = if write {
        !(own && held.range.exclusive)
    } else {
        held.range.exclusive && !own
    };
    forbidding && overlaps((held.range.offset, held.range.length), (offset, length))
}

impl LockTable {
    /// Number of files with a lock held or waited for.
    pub(crate) fn files(&self) -> usize {
        self.state.lock().files.len()
    }

    /// Joins the table. `wake` is signalled when a file this member waits on changes.
    pub(crate) fn join(
        self: Arc<Self>,
        wake: Option<Arc<Notify>>,
        close_wakes: bool,
    ) -> LockMember {
        let mut s = self.state.lock();
        s.next = s.next.wrapping_add(1);
        let id = s.next;
        if let Some(w) = wake {
            s.wakers.insert(id, w);
        }
        drop(s);
        LockMember {
            table: self,
            id,
            close_wakes,
        }
    }
}

impl LockMember {
    /// Takes every range for `open`, or none of them. At most `limit` locks per member.
    pub(crate) fn lock(
        &self,
        file: &str,
        open: u64,
        ranges: &[Range],
        limit: usize,
    ) -> Result<(), Refused> {
        self.take(&mut self.table.state.lock(), file, open, ranges, limit)
    }

    /// [`Self::lock`] for a request that waits for what is in its way. The wait is registered
    /// in the critical section that refuses, so that no release made in between is lost.
    pub(crate) fn lock_or_wait(
        &self,
        file: &str,
        open: u64,
        ranges: &[Range],
        limit: usize,
    ) -> Result<(), Blocked> {
        let mut s = self.table.state.lock();
        let file = &s.filed((self.id, open), file);
        let refused = match self.take(&mut s, file, open, ranges, limit) {
            Ok(()) => return Ok(()),
            Err(Refused::Full) => return Err(Blocked::Full),
            Err(Refused::Conflict) => {
                let f = s.files.entry(file.to_owned()).or_default();
                f.waiting.insert((self.id, open));
                Blocked::Waiting(f.generation)
            }
        };
        drop(s);
        #[cfg(test)]
        if let Some(hook) = self.table.after_refusal.0.lock().take() {
            hook();
        }
        Err(refused)
    }

    fn take(
        &self,
        s: &mut State,
        file: &str,
        open: u64,
        ranges: &[Range],
        limit: usize,
    ) -> Result<(), Refused> {
        if s.count(self.id).saturating_add(ranges.len()) > limit {
            return Err(Refused::Full);
        }
        let file = &s.filed((self.id, open), file);
        let f = s.files.entry(file.to_owned()).or_default();
        let before = f.held.len();
        for range in ranges {
            if f.held.iter().any(|h| blocks_lock(h, self.id, open, *range)) {
                f.held.truncate(before);
                s.prune();
                return Err(Refused::Conflict);
            }
            f.held.push(Held {
                member: self.id,
                open,
                range: *range,
            });
        }
        s.changed(file, self.id);
        Ok(())
    }

    /// Releases the lock `open` holds on exactly this range, an exclusive one first.
    pub(crate) fn unlock(&self, file: &str, open: u64, offset: u64, length: u64) -> bool {
        let mut s = self.table.state.lock();
        let file = &s.filed((self.id, open), file);
        let Some(f) = s.files.get_mut(file) else {
            return false;
        };
        let mine = |h: &Held| {
            h.member == self.id
                && h.open == open
                && h.range.offset == offset
                && h.range.length == length
        };
        let Some(at) = f
            .held
            .iter()
            .position(|h| mine(h) && h.range.exclusive)
            .or_else(|| f.held.iter().position(mine))
        else {
            return false;
        };
        f.held.remove(at);
        s.changed(file, self.id);
        s.prune();
        true
    }

    /// Whether a lock forbids this read or write. A transfer of no bytes is never forbidden.
    pub(crate) fn forbids(
        &self,
        file: &str,
        open: u64,
        offset: u64,
        length: u64,
        write: bool,
    ) -> bool {
        if length == 0 {
            return false;
        }
        let s = self.table.state.lock();
        s.files
            .get(&s.filed((self.id, open), file))
            .is_some_and(|f| {
                f.held
                    .iter()
                    .any(|h| blocks_io(h, self.id, open, offset, length, write))
            })
    }

    /// Whether `open` holds a lock anywhere.
    pub(crate) fn holds(&self, open: u64) -> bool {
        let s = self.table.state.lock();
        s.files
            .values()
            .any(|f| f.held.iter().any(|h| h.member == self.id && h.open == open))
    }

    /// Whether any range of `file` is locked.
    pub(crate) fn any_locked(&self, file: &str) -> bool {
        self.table
            .state
            .lock()
            .files
            .get(file)
            .is_some_and(|f| !f.held.is_empty())
    }

    /// Releases everything `open` holds (it is being closed).
    pub(crate) fn release_open(&self, open: u64) {
        let mut s = self.table.state.lock();
        let mut touched = Vec::new();
        for (file, f) in &mut s.files {
            let before = f.held.len();
            f.held.retain(|h| !(h.member == self.id && h.open == open));
            if f.held.len() != before {
                touched.push(file.clone());
            }
        }
        if self.close_wakes {
            for file in &touched {
                s.changed(file, self.id);
            }
        }
        s.moved.remove(&(self.id, open));
        s.prune();
    }

    /// The file of `open`, known as `from`, is now `to`. Its locks and the requests that wait
    /// on it go with it, whoever has them: they are the file's, not the name's.
    pub(crate) fn rename(&self, open: u64, from: &str, to: &str) {
        let mut s = self.table.state.lock();
        let from = s.filed((self.id, open), from);
        if from == to {
            return;
        }
        // Opens that an earlier rename sent to `from` follow.
        for name in s.moved.values_mut().filter(|n| **n == from) {
            to.clone_into(name);
        }
        let Some(old) = s.files.remove(&from) else {
            return;
        };
        let users = old.held.iter().map(|h| (h.member, h.open));
        for by in users.chain(old.waiting.iter().copied()) {
            s.moved.insert(by, to.to_owned());
        }
        let new = s.files.entry(to.to_owned()).or_default();
        // Past what any waiting request has seen.
        new.generation = new.generation.max(old.generation);
        new.held.extend(old.held);
        new.waiting.extend(old.waiting);
        s.changed(to, self.id);
    }

    /// Nothing of `open` waits on `file` any more.
    pub(crate) fn stop_waiting(&self, open: u64, file: &str) {
        let mut s = self.table.state.lock();
        let file = s.filed((self.id, open), file);
        if let Some(f) = s.files.get_mut(&file) {
            f.waiting.remove(&(self.id, open));
        }
        s.prune();
    }

    /// The generation of the locks of `open`'s file: unchanged means a waiting request has
    /// no reason to retry.
    pub(crate) fn generation(&self, open: u64, file: &str) -> u64 {
        let s = self.table.state.lock();
        s.files
            .get(&s.filed((self.id, open), file))
            .map_or(0, |f| f.generation)
    }
}

impl Drop for LockMember {
    fn drop(&mut self) {
        let mut s = self.table.state.lock();
        let mut touched = Vec::new();
        for (file, f) in &mut s.files {
            let before = f.held.len();
            f.held.retain(|h| h.member != self.id);
            f.waiting.retain(|(m, _)| *m != self.id);
            if f.held.len() != before {
                touched.push(file.clone());
            }
        }
        s.wakers.remove(&self.id);
        s.moved.retain(|(m, _), _| *m != self.id);
        if self.close_wakes {
            for file in &touched {
                s.changed(file, self.id);
            }
        }
        s.prune();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(offset: u64, length: u64, exclusive: bool) -> Range {
        Range {
            offset,
            length,
            exclusive,
        }
    }

    fn table(close_wakes: bool) -> (Arc<LockTable>, LockMember) {
        let t = Arc::new(LockTable::default());
        let m = t.clone().join(None, close_wakes);
        (t, m)
    }

    #[test]
    fn overlap_follows_ms_fsa() {
        assert!(!overlaps((0, 0), (0, 10)));
        assert!(overlaps((5, 0), (0, 10)));
        assert!(!overlaps((5, 0), (5, 0)));
        assert!(!overlaps((5, 0), (5, 1)));
        assert!(!overlaps((10, 0), (0, 10)));
        assert!(overlaps((u64::MAX - 0xFF, 0x100), (u64::MAX, 1)));
        assert!(!overlaps((u64::MAX, 0), (u64::MAX, 1)));
        assert!(!overlaps((0, 10), (10, 5)));
        assert!(overlaps((0, 10), (9, 5)));
    }

    #[test]
    fn shared_and_exclusive_rules() {
        let (_t, m) = table(false);
        assert_eq!(m.lock("F", 1, &[r(0, 10, true)], 100), Ok(()));
        // The holder stacks a shared lock on its own exclusive one, not another exclusive.
        assert_eq!(m.lock("F", 1, &[r(0, 10, false)], 100), Ok(()));
        assert_eq!(
            m.lock("F", 1, &[r(0, 10, true)], 100),
            Err(Refused::Conflict)
        );
        assert_eq!(
            m.lock("F", 2, &[r(5, 1, false)], 100),
            Err(Refused::Conflict)
        );
        assert!(m.forbids("F", 2, 0, 4, false));
        assert!(!m.forbids("F", 1, 0, 4, false));
        // A shared lock forbids writing to everyone, its holder included.
        assert!(m.forbids("F", 1, 0, 4, true));
        assert!(!m.forbids("F", 2, 0, 0, true));
        assert!(!m.forbids("F", 2, 30, 4, true));
        // The exclusive one is released first.
        assert!(m.unlock("F", 1, 0, 10));
        assert!(!m.forbids("F", 2, 0, 4, false));
        assert!(m.unlock("F", 1, 0, 10));
        assert!(!m.unlock("F", 1, 0, 10));
        assert!(!m.any_locked("F"));
    }

    #[test]
    fn a_request_takes_all_or_nothing_within_the_limit() {
        let (_t, m) = table(false);
        assert_eq!(m.lock("F", 1, &[r(20, 10, true)], 100), Ok(()));
        assert_eq!(
            m.lock("F", 2, &[r(0, 5, true), r(25, 2, true)], 100),
            Err(Refused::Conflict)
        );
        assert_eq!(m.lock("F", 1, &[r(0, 5, true)], 100), Ok(()));
        assert_eq!(m.lock("G", 1, &[r(0, 1, true)], 2), Err(Refused::Full));
        assert!(!m.any_locked("G"));
    }

    #[test]
    fn closing_wakes_only_when_it_should() {
        for wakes in [false, true] {
            let (t, a) = table(wakes);
            let b = t.join(None, wakes);
            assert_eq!(a.lock("F", 1, &[r(0, 1, true)], 100), Ok(()));
            let Err(Blocked::Waiting(seen)) = b.lock_or_wait("F", 2, &[r(0, 1, true)], 100) else {
                panic!("not refused");
            };
            a.release_open(1);
            assert_eq!(b.generation(2, "F") != seen, wakes);
            let seen = b.generation(2, "F");
            assert_eq!(a.lock("F", 3, &[r(50, 1, true)], 100), Ok(()));
            assert_ne!(b.generation(2, "F"), seen, "a later lock always does");
        }
    }

    #[test]
    fn a_release_right_after_the_refusal_is_not_lost() {
        let t = Arc::new(LockTable::default());
        let wake = Arc::new(Notify::new());
        let holder = t.clone().join(None, false);
        let waiter = t.clone().join(Some(wake.clone()), false);
        assert_eq!(holder.lock("F", 1, &[r(0, 10, true)], 100), Ok(()));
        // The holder lets go as soon as the table is free after the refusal, as another
        // connection can.
        *t.after_refusal.0.lock() = Some(Box::new(move || {
            assert!(holder.unlock("F", 1, 0, 10));
        }));
        let Err(Blocked::Waiting(seen)) = waiter.lock_or_wait("F", 2, &[r(0, 10, true)], 100)
        else {
            panic!("not refused");
        };
        assert!(t.after_refusal.0.lock().is_none(), "the release was made");
        // The waiter is woken, and finds a reason to look again.
        assert_ne!(waiter.generation(2, "F"), seen);
        let mut woken = std::pin::pin!(wake.notified());
        assert!(woken.as_mut().enable(), "no wake-up");
        assert_eq!(waiter.lock_or_wait("F", 2, &[r(0, 10, true)], 100), Ok(()));
    }

    #[test]
    fn a_renamed_open_keeps_its_locks() {
        let (_t, m) = table(false);
        assert_eq!(m.lock("A", 1, &[r(0, 1, true)], 100), Ok(()));
        m.rename(1, "A", "B");
        assert!(m.any_locked("B") && !m.any_locked("A"));
        assert!(m.unlock("B", 1, 0, 1));
    }

    #[test]
    fn a_rename_takes_every_holder_and_waiter_of_the_file_along() {
        let (t, a) = table(false);
        let b = t.clone().join(None, false);
        let c = t.clone().join(None, false);
        assert_eq!(c.lock("A", 3, &[r(0, 1, true)], 100), Ok(()));
        let Err(Blocked::Waiting(seen)) = b.lock_or_wait("A", 2, &[r(0, 1, true)], 100) else {
            panic!("not refused");
        };
        // Twice, by an open that holds nothing; the others still say the first name.
        a.rename(1, "A", "B");
        a.rename(1, "B", "C");
        assert_ne!(b.generation(2, "A"), seen, "the waiter looks again");
        assert!(b.forbids("A", 2, 0, 1, false), "and finds the lock");
        assert!(c.unlock("A", 3, 0, 1));
        assert_eq!(b.lock_or_wait("A", 2, &[r(0, 1, true)], 100), Ok(()));
        b.stop_waiting(2, "A");
        assert!(a.forbids("C", 1, 0, 1, false));
        // The old name is another file's now.
        assert_eq!(a.lock("A", 4, &[r(0, 1, true)], 100), Ok(()));
        // A closed open is forgotten.
        b.release_open(2);
        assert_eq!(
            t.state.lock().moved.len(),
            1,
            "only the holder that unlocked"
        );
        drop(c);
        assert!(t.state.lock().moved.is_empty());
    }

    #[test]
    fn a_dropped_member_leaves_nothing() {
        let (t, a) = table(false);
        let b = t.join(None, false);
        assert_eq!(a.lock("F", 1, &[r(0, 1, true)], 100), Ok(()));
        drop(a);
        assert_eq!(b.lock("F", 1, &[r(0, 1, true)], 100), Ok(()));
    }
}
