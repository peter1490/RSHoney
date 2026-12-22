//! What `CHANGE_NOTIFY` reports: the changes below watched directories.
//!
//! A watch starts with the first request on a directory handle, which fixes its filter and
//! whether the tree below is watched. From then on changes are queued on the handle until a
//! request takes them. A connection keeps its watches in [`Watches`]; with a
//! [`crate::CachingScope`], the other connections queue their changes there too. Which
//! operation reports what comes from [`crate::persona::NotifyPersona`].

use std::collections::BTreeMap;

/// One change to the tree of a share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    /// Share name, upper-cased.
    pub(crate) share: String,
    /// Components from the root of the share, as they are on disk.
    pub(crate) path: Vec<String>,
    /// `FILE_ACTION_*`.
    pub(crate) action: u32,
    /// The `FILE_NOTIFY_CHANGE_*` bits that report it.
    pub(crate) filter: u32,
}

/// One entry of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) action: u32,
    /// Path below the watched directory, `\`-separated.
    pub(crate) name: String,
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
    records: Vec<Record>,
    lost: bool,
}

impl Watch {
    /// The name a change has for this watch, if it is one of its.
    fn name_of(&self, change: &Change) -> Option<String> {
        if change.share != self.share || change.filter & self.filter == 0 {
            return None;
        }
        let depth = self.directory.len();
        if change.path.len() <= depth || (!self.tree && change.path.len() > depth.saturating_add(1))
        {
            return None;
        }
        let below = self
            .directory
            .iter()
            .zip(&change.path)
            .all(|(w, c)| *w == c.to_uppercase());
        if !below {
            return None;
        }
        Some(change.path.get(depth..)?.join("\\"))
    }
}

/// How much is kept for the next request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// Entries queued on one handle before its changes count as lost.
    pub(crate) per_watch: usize,
    /// Entries queued on all handles of a connection together.
    pub(crate) total: usize,
}

/// The watches of one connection, by open.
#[derive(Debug, Default)]
pub(crate) struct Watches {
    by_open: BTreeMap<u64, Watch>,
    queued: usize,
}

impl Watches {
    pub(crate) fn contains(&self, open: u64) -> bool {
        self.by_open.contains_key(&open)
    }

    /// Starts to watch `directory` of `share` for `open`. A watch that is already there keeps
    /// its filter and its reach.
    pub(crate) fn start(
        &mut self,
        open: u64,
        share: &str,
        directory: &[String],
        filter: u32,
        tree: bool,
    ) {
        self.by_open.entry(open).or_insert_with(|| Watch {
            share: share.to_uppercase(),
            directory: directory.iter().map(|c| c.to_uppercase()).collect(),
            filter,
            tree,
            records: Vec::new(),
            lost: false,
        });
    }

    pub(crate) fn remove(&mut self, open: u64) {
        if let Some(w) = self.by_open.remove(&open) {
            self.queued = self.queued.saturating_sub(w.records.len());
        }
    }

    /// Queues the changes of one operation where they are watched; whether anything was.
    pub(crate) fn record(&mut self, changes: &[Change], bounds: Bounds) -> bool {
        let mut any = false;
        for w in self.by_open.values_mut() {
            for change in changes {
                let Some(name) = w.name_of(change) else {
                    continue;
                };
                any = true;
                if w.lost {
                    continue;
                }
                if w.records.len() >= bounds.per_watch || self.queued >= bounds.total {
                    self.queued = self.queued.saturating_sub(w.records.len());
                    w.records = Vec::new();
                    w.lost = true;
                    continue;
                }
                w.records.push(Record {
                    action: change.action,
                    name,
                });
                self.queued = self.queued.saturating_add(1);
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
    Some(out)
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
        }
    }

    const BOUNDS: Bounds = Bounds {
        per_watch: 3,
        total: 4,
    };

    fn names(q: Option<Queued>) -> Vec<String> {
        match q {
            Some(Queued::Records(r)) => r.into_iter().map(|r| r.name).collect(),
            Some(Queued::Lost) => vec!["<lost>".into()],
            None => Vec::new(),
        }
    }

    #[test]
    fn a_watch_sees_its_directory_and_with_the_tree_what_is_below() {
        let mut w = Watches::default();
        let dir = vec!["Docs".to_owned()];
        w.start(1, "public", &dir, 1, false);
        w.start(2, "Public", &dir, 1, true);
        // A second request changes nothing about a watch.
        w.start(1, "public", &dir, 2, true);
        assert!(w.record(&[change(&["docs", "a"], 1)], BOUNDS));
        assert!(w.record(&[change(&["DOCS", "Sub", "b"], 1)], BOUNDS));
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
        w.start(1, "public", &[], 1, false);
        w.start(2, "public", &[], 1, false);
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
    }
}
