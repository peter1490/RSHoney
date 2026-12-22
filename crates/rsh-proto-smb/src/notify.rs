//! What `CHANGE_NOTIFY` reports: the changes below watched directories.
//!
//! A watch starts with the first request on a directory handle, which fixes its filter, whether
//! the tree below is watched and how large an answer may be. From then on changes are queued on
//! the handle until a request takes them. A connection keeps its watches in [`Watches`]; changes
//! reach it through a [`ChangeHub`], shared by the connections of a [`crate::CachingScope`].
//! Which operation reports what comes from [`crate::persona::NotifyPersona`].
//!
//! Both queues, the records of the watches and the news of the hub, are bounded in entries and
//! in bytes ([`crate::persona::SmbLimits`]): names are as long as the client made them. What
//! does not fit is dropped and the watch is lost, which its request is told.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;

/// One change to the tree of a share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    /// Share name, upper-cased.
    pub(crate) share: String,
    /// Components from the root of the share, as they are on disk; one copy for all the
    /// connections that are told.
    pub(crate) path: Arc<[String]>,
    /// `FILE_ACTION_*`.
    pub(crate) action: u32,
    /// The `FILE_NOTIFY_CHANGE_*` bits that report it.
    pub(crate) filter: u32,
    /// Told to watches of a tree above the directory that holds the name, instead of to
    /// watches of that directory.
    pub(crate) below: bool,
}

/// One entry of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) action: u32,
    /// Path below the watched directory, `\`-separated; one copy for all the watches that
    /// see it from the same depth.
    pub(crate) name: Arc<str>,
}

/// Memory an entry of a queue takes on top of its name.
const ENTRY_COST: usize = 64;

impl Record {
    fn cost(name: &str) -> usize {
        name.len().saturating_add(ENTRY_COST)
    }
}

/// What a watch has for the next request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Queued {
    Records(Vec<Record>),
    /// More changed than was kept: the client has to list the directory again.
    Lost,
}

#[derive(Debug)]
struct Watch {
    share: String,
    /// The watched directory, upper-cased.
    directory: Vec<String>,
    filter: u32,
    tree: bool,
    /// Largest answer, from the request that started the watch.
    max_buffer: u32,
    records: Vec<Record>,
    /// What the records cost together.
    bytes: usize,
    lost: bool,
}

impl Watch {
    /// Where the name a change has for this watch starts in its path, if it is one of its.
    fn sees(&self, change: &Change) -> Option<usize> {
        if change.share != self.share || change.filter & self.filter == 0 {
            return None;
        }
        let depth = self.directory.len();
        let holds = change.path.len() == depth.saturating_add(1);
        let above = change.path.len() > depth.saturating_add(1) && self.tree;
        if !(if change.below { above } else { holds }) {
            return None;
        }
        let inside = self
            .directory
            .iter()
            .zip(change.path.iter())
            .all(|(w, c)| *w == c.to_uppercase());
        inside.then_some(depth)
    }
}

/// How much is kept for the next request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// Entries queued on one handle before its changes count as lost.
    pub(crate) per_watch: usize,
    /// Entries queued on all handles of a connection together.
    pub(crate) total: usize,
    /// Bytes queued on one handle.
    pub(crate) per_watch_bytes: usize,
    /// Bytes queued on all handles of a connection together.
    pub(crate) total_bytes: usize,
}

/// The watches of one connection, by open.
#[derive(Debug, Default)]
pub(crate) struct Watches {
    by_open: BTreeMap<u64, Watch>,
    queued: usize,
    queued_bytes: usize,
}

impl Watches {
    /// Starts to watch `directory` of `share` for `open`. A watch that is already there keeps
    /// its filter and its reach.
    pub(crate) fn start(
        &mut self,
        open: u64,
        share: &str,
        directory: &[String],
        filter: u32,
        tree: bool,
        max_buffer: u32,
    ) {
        self.by_open.entry(open).or_insert_with(|| Watch {
            share: share.to_uppercase(),
            directory: directory.iter().map(|c| c.to_uppercase()).collect(),
            filter,
            tree,
            max_buffer,
            records: Vec::new(),
            bytes: 0,
            lost: false,
        });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.by_open.is_empty()
    }

    /// Largest answer the watch of `open` gives.
    pub(crate) fn max_buffer(&self, open: u64) -> u32 {
        self.by_open.get(&open).map_or(0, |w| w.max_buffer)
    }

    /// The watches of the directory `directory` of `share` itself.
    pub(crate) fn of_directory(&self, share: &str, directory: &[String]) -> Vec<u64> {
        let share = share.to_uppercase();
        self.by_open
            .iter()
            .filter(|(_, w)| {
                w.share == share
                    && w.directory.len() == directory.len()
                    && w.directory
                        .iter()
                        .zip(directory)
                        .all(|(a, b)| *a == b.to_uppercase())
            })
            .map(|(open, _)| *open)
            .collect()
    }

    /// Every watch has missed changes.
    pub(crate) fn lose_all(&mut self) {
        for w in self.by_open.values_mut() {
            w.records = Vec::new();
            w.bytes = 0;
            w.lost = true;
        }
        self.queued = 0;
        self.queued_bytes = 0;
    }

    pub(crate) fn remove(&mut self, open: u64) {
        if let Some(w) = self.by_open.remove(&open) {
            self.queued = self.queued.saturating_sub(w.records.len());
            self.queued_bytes = self.queued_bytes.saturating_sub(w.bytes);
        }
    }

    /// Queues the changes of one operation where they are watched; whether anything was.
    pub(crate) fn record(&mut self, changes: &[Change], bounds: Bounds) -> bool {
        let mut any = false;
        for change in changes {
            // The names of this change, by the depth they start at.
            let mut names: Vec<(usize, Arc<str>)> = Vec::new();
            for w in self.by_open.values_mut() {
                let Some(depth) = w.sees(change) else {
                    continue;
                };
                any = true;
                if w.lost {
                    continue;
                }
                let name = match names.iter().find(|n| n.0 == depth) {
                    Some((_, name)) => name.clone(),
                    None => {
                        let parts = change.path.get(depth..).unwrap_or_default();
                        let name: Arc<str> = parts.join("\\").into();
                        names.push((depth, name.clone()));
                        name
                    }
                };
                // The same news twice in a row is told once.
                if w.records
                    .last()
                    .is_some_and(|r| r.action == change.action && r.name == name)
                {
                    continue;
                }
                let cost = Record::cost(&name);
                if w.records.len() >= bounds.per_watch
                    || self.queued >= bounds.total
                    || w.bytes.saturating_add(cost) > bounds.per_watch_bytes
                    || self.queued_bytes.saturating_add(cost) > bounds.total_bytes
                {
                    self.queued = self.queued.saturating_sub(w.records.len());
                    self.queued_bytes = self.queued_bytes.saturating_sub(w.bytes);
                    w.records = Vec::new();
                    w.bytes = 0;
                    w.lost = true;
                    continue;
                }
                w.records.push(Record {
                    action: change.action,
                    name,
                });
                w.bytes = w.bytes.saturating_add(cost);
                self.queued = self.queued.saturating_add(1);
                self.queued_bytes = self.queued_bytes.saturating_add(cost);
            }
        }
        any
    }

    /// The opens that have something for a request.
    pub(crate) fn ready(&self) -> Vec<u64> {
        self.by_open
            .iter()
            .filter(|(_, w)| w.lost || !w.records.is_empty())
            .map(|(open, _)| *open)
            .collect()
    }

    /// Takes what `open` has for a request.
    pub(crate) fn take(&mut self, open: u64) -> Option<Queued> {
        let w = self.by_open.get_mut(&open)?;
        if std::mem::take(&mut w.lost) {
            return Some(Queued::Lost);
        }
        if w.records.is_empty() {
            return None;
        }
        let records = std::mem::take(&mut w.records);
        self.queued = self.queued.saturating_sub(records.len());
        self.queued_bytes = self
            .queued_bytes
            .saturating_sub(std::mem::take(&mut w.bytes));
        Some(Queued::Records(records))
    }
}

/// `FILE_NOTIFY_INFORMATION` entries, or `None` when they take more than `room` bytes.
pub(crate) fn encode(records: &[Record], room: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut previous: Option<usize> = None;
    for record in records {
        let start = out.len().checked_next_multiple_of(4)?;
        let name: Vec<u8> = record
            .name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        if start.checked_add(12)?.checked_add(name.len())? > room {
            return None;
        }
        out.resize(start, 0);
        if let Some(at) = previous {
            let next = u32::try_from(start.checked_sub(at)?).ok()?;
            out.get_mut(at..at.checked_add(4)?)?
                .copy_from_slice(&next.to_le_bytes());
        }
        previous = Some(start);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&record.action.to_le_bytes());
        out.extend_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        out.extend_from_slice(&name);
    }
    // The last entry is padded too, and the padding counts.
    let length = out.len().checked_next_multiple_of(4)?;
    if length > room {
        return None;
    }
    out.resize(length, 0);
    Some(out)
}

/// Changes not yet taken up by a connection: at most this many, and no more bytes than the
/// connection allows.
const BACKLOG: usize = 4096;

/// What a connection is told of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum News {
    /// The changes of one step of an operation: a waiting request is answered with them.
    Changes(Vec<Change>),
    /// A directory is being deleted: requests that wait on it end.
    Gone { share: String, path: Vec<String> },
}

impl News {
    /// How many changes it holds, and the memory they take, as if no path were shared.
    fn size(&self) -> (usize, usize) {
        let cost = |share: &str, path: &[String]| {
            path.iter()
                .fold(share.len().saturating_add(ENTRY_COST), |n, c| {
                    n.saturating_add(c.len())
                        .saturating_add(size_of::<String>())
                })
        };
        match self {
            News::Changes(changes) => (
                changes.len(),
                changes
                    .iter()
                    .fold(0, |n: usize, c| n.saturating_add(cost(&c.share, &c.path))),
            ),
            News::Gone { share, path } => (1, cost(share, path)),
        }
    }
}

#[derive(Debug, Default)]
struct Mailbox {
    wake: Option<Arc<Notify>>,
    watching: bool,
    news: Vec<News>,
    queued: usize,
    bytes: usize,
    /// Largest `bytes`.
    limit: usize,
    overflowed: bool,
}

impl Mailbox {
    fn empty(&mut self) {
        self.news = Vec::new();
        self.queued = 0;
        self.bytes = 0;
    }
}

#[derive(Debug, Default)]
struct HubState {
    next: u64,
    members: HashMap<u64, Mailbox>,
}

/// Where the connections of a scope leave their changes for each other.
#[derive(Debug, Default)]
pub(crate) struct ChangeHub {
    state: Mutex<HubState>,
}

/// One connection's place in a hub, left when dropped.
#[derive(Debug)]
pub(crate) struct ChangeMember {
    hub: Arc<ChangeHub>,
    id: u64,
}

impl ChangeHub {
    /// Joins the hub. At most `limit` bytes of news wait to be taken up; `wake` is signalled
    /// when there is some.
    pub(crate) fn join(self: Arc<Self>, wake: Option<Arc<Notify>>, limit: usize) -> ChangeMember {
        let mut s = self.state.lock();
        s.next = s.next.wrapping_add(1);
        let id = s.next;
        s.members.insert(
            id,
            Mailbox {
                wake,
                limit,
                ..Mailbox::default()
            },
        );
        drop(s);
        ChangeMember { hub: self, id }
    }
}

impl ChangeMember {
    /// Whether this connection has watches to be told for.
    pub(crate) fn watching(&self, watching: bool) {
        if let Some(m) = self.hub.state.lock().members.get_mut(&self.id) {
            m.watching = watching;
            // What was not taken up is no news to a watch that starts later.
            if !watching {
                m.empty();
                m.overflowed = false;
            }
        }
    }

    /// Tells every connection that watches, this one included.
    pub(crate) fn publish(&self, news: &[News]) {
        let mut s = self.hub.state.lock();
        for (id, m) in &mut s.members {
            if !m.watching {
                continue;
            }
            for n in news {
                let (count, bytes) = n.size();
                if m.queued.saturating_add(count) > BACKLOG
                    || m.bytes.saturating_add(bytes) > m.limit
                {
                    m.empty();
                    m.overflowed = true;
                }
                if count <= BACKLOG && bytes <= m.limit {
                    m.queued = m.queued.saturating_add(count);
                    m.bytes = m.bytes.saturating_add(bytes);
                    m.news.push(n.clone());
                }
            }
            if *id != self.id
                && let Some(w) = &m.wake
            {
                w.notify_one();
            }
        }
    }

    /// What has been told since the last call, and whether some of it was dropped.
    pub(crate) fn take(&self) -> (Vec<News>, bool) {
        let mut s = self.hub.state.lock();
        let Some(m) = s.members.get_mut(&self.id) else {
            return (Vec::new(), false);
        };
        m.queued = 0;
        m.bytes = 0;
        (
            std::mem::take(&mut m.news),
            std::mem::take(&mut m.overflowed),
        )
    }
}

impl Drop for ChangeMember {
    fn drop(&mut self) {
        self.hub.state.lock().members.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(path: &[&str], filter: u32) -> Change {
        Change {
            share: "PUBLIC".into(),
            path: path.iter().map(|s| (*s).to_owned()).collect(),
            action: 1,
            filter,
            below: false,
        }
    }

    const BOUNDS: Bounds = Bounds {
        per_watch: 3,
        total: 4,
        per_watch_bytes: 1 << 16,
        total_bytes: 1 << 18,
    };

    fn names(q: Option<Queued>) -> Vec<String> {
        match q {
            Some(Queued::Records(r)) => r.into_iter().map(|r| r.name.to_string()).collect(),
            Some(Queued::Lost) => vec!["<lost>".into()],
            None => Vec::new(),
        }
    }

    #[test]
    fn a_watch_sees_its_directory_and_with_the_tree_what_is_below() {
        let mut w = Watches::default();
        let dir = vec!["Docs".to_owned()];
        w.start(1, "public", &dir, 1, false, 1024);
        w.start(2, "Public", &dir, 1, true, 1024);
        // A second request changes nothing about a watch.
        w.start(1, "public", &dir, 2, true, 8);
        assert_eq!(w.max_buffer(1), 1024);
        assert!(w.record(&[change(&["docs", "a"], 1)], BOUNDS));
        let below = Change {
            below: true,
            ..change(&["DOCS", "Sub", "b"], 1)
        };
        assert!(!w.record(&[change(&["docs", "Sub", "c"], 1)], BOUNDS));
        assert!(w.record(&[below], BOUNDS));
        assert!(!w.record(&[change(&["docs", "a"], 2)], BOUNDS), "filtered");
        assert!(!w.record(&[change(&["docs"], 1)], BOUNDS), "itself");
        assert!(!w.record(&[change(&["other", "a"], 1)], BOUNDS));
        assert_eq!(w.ready(), [1, 2]);
        assert_eq!(names(w.take(1)), ["a"]);
        assert_eq!(names(w.take(2)), ["a", "Sub\\b"]);
        assert_eq!(w.take(2), None);
        assert!(w.ready().is_empty());
    }

    #[test]
    fn what_does_not_fit_is_lost_once() {
        let mut w = Watches::default();
        w.start(1, "public", &[], 1, false, 1024);
        w.start(2, "public", &[], 1, false, 1024);
        for i in 0..4 {
            w.record(&[change(&[&i.to_string()], 1)], BOUNDS);
        }
        // Watch 1 is over its own bound, watch 2 over the connection's.
        assert_eq!(w.take(1), Some(Queued::Lost));
        assert_eq!(w.take(2), Some(Queued::Lost));
        assert_eq!(w.queued, 0);
        w.record(&[change(&["again"], 1)], BOUNDS);
        assert_eq!(names(w.take(1)), ["again"]);
        w.remove(2);
        assert_eq!(w.queued, 0);
    }

    /// A change of a name of `size` bytes at the root.
    fn long(tag: char, size: usize) -> Change {
        change(&[&tag.to_string().repeat(size)], 1)
    }

    #[test]
    fn long_names_fill_a_watch_and_the_connection_by_their_bytes() {
        let bounds = Bounds {
            per_watch: 1000,
            total: 1000,
            per_watch_bytes: 2500,
            total_bytes: 4000,
        };
        let mut w = Watches::default();
        w.start(1, "public", &[], 1, false, 1024);
        // Two names of 1000 bytes fit one handle, a third does not.
        for tag in ['a', 'b'] {
            w.record(&[long(tag, 1000)], bounds);
        }
        assert_eq!(w.queued_bytes, 2 * Record::cost(&"a".repeat(1000)));
        w.record(&[long('c', 1000)], bounds);
        assert_eq!((w.queued, w.queued_bytes), (0, 0));
        assert_eq!(w.take(1), Some(Queued::Lost));
        // Sixty handles keep no more than the connection may, and share one copy of a name.
        for open in 1..=60 {
            w.start(open, "public", &[], 1, false, 1024);
        }
        w.record(&[long('d', 1000)], bounds);
        assert!(w.queued_bytes <= bounds.total_bytes);
        let kept: Vec<Arc<str>> = (1..=60)
            .filter_map(|open| match w.take(open) {
                Some(Queued::Records(r)) => r.first().map(|r| r.name.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(kept.len(), 3);
        assert!(kept.windows(2).all(|p| Arc::ptr_eq(&p[0], &p[1])));
        assert_eq!((w.queued, w.queued_bytes), (0, 0));
        for open in 1..=60 {
            w.remove(open);
        }
        assert_eq!((w.queued, w.queued_bytes), (0, 0));
    }

    #[test]
    fn a_mailbox_is_bounded_in_bytes() {
        let hub = Arc::new(ChangeHub::default());
        let a = hub.clone().join(None, 1 << 20);
        let b = hub.clone().join(None, 5000);
        b.watching(true);
        let news = [News::Changes(vec![long('a', 2000)])];
        a.publish(&news);
        a.publish(&news);
        assert_eq!(b.take().0.len(), 2);
        for _ in 0..3 {
            a.publish(&news);
        }
        let (kept, overflowed) = b.take();
        assert!(overflowed && kept.len() == 1, "{}", kept.len());
        // One change that is too long by itself is not kept at all.
        a.publish(&[News::Changes(vec![long('a', 6000)])]);
        assert_eq!(b.take(), (Vec::new(), true));
        // Nothing waits for a connection that watches no more.
        a.publish(&news);
        b.watching(false);
        b.watching(true);
        assert_eq!(b.take(), (Vec::new(), false));
    }

    #[test]
    fn a_watch_is_told_nothing_of_another_share() {
        let mut w = Watches::default();
        w.start(1, "finance", &[], 1, true, 1024);
        // The same path, name and filter in the share the watch is not on.
        assert!(!w.record(&[change(&["a"], 1)], BOUNDS));
        assert!(w.ready().is_empty());
        assert_eq!(w.take(1), None);
        let own = Change {
            share: "FINANCE".into(),
            ..change(&["a"], 1)
        };
        assert!(w.record(&[own], BOUNDS));
        assert_eq!(names(w.take(1)), ["a"]);
    }

    #[test]
    fn entries_are_chained_and_aligned() {
        let records = [
            Record {
                action: 4,
                name: "a".into(),
            },
            Record {
                action: 5,
                name: "bc".into(),
            },
        ];
        let out = encode(&records, 1024).expect("fits");
        assert_eq!(
            out,
            [
                16, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0, // first, padded
                0, 0, 0, 0, 5, 0, 0, 0, 4, 0, 0, 0, b'b', 0, b'c', 0,
            ]
        );
        assert!(encode(&records, out.len()).is_some());
        assert_eq!(encode(&records, out.len() - 1), None);
        assert_eq!(encode(&[], 0), Some(Vec::new()));
        let one = encode(&records[1..], 1024).expect("fits");
        assert_eq!(one.len(), 16);
        let short = [Record {
            action: 1,
            name: "a".into(),
        }];
        assert_eq!(encode(&short, 1024).map(|o| o.len()), Some(16));
        assert_eq!(encode(&short, 15), None, "the padding counts");
    }

    #[test]
    fn the_hub_tells_those_that_watch_and_is_bounded() {
        let hub = Arc::new(ChangeHub::default());
        let a = hub.clone().join(None, 1 << 20);
        let b = hub.clone().join(None, 1 << 20);
        let news = [News::Changes(vec![change(&["a"], 1)])];
        a.publish(&news);
        assert_eq!(b.take(), (Vec::new(), false), "nothing is watched");
        b.watching(true);
        a.publish(&news);
        assert_eq!(b.take(), (news.to_vec(), false));
        assert_eq!(a.take(), (Vec::new(), false));
        for _ in 0..=BACKLOG {
            a.publish(&news);
        }
        let (kept, overflowed) = b.take();
        assert!(overflowed && kept.len() <= BACKLOG);
        drop(b);
        a.publish(&news);
    }
}
