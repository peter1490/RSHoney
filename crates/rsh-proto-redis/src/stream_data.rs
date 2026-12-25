//! A stream as the engine keeps it: entries, the listpack nodes a real server would hold them
//! in (what `XINFO` counts and approximate trimming removes), and consumer groups with their
//! consumers and pending entries. The rules for the group counters (`entries-read`, `lag`)
//! are those of the reference server.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;

use crate::values::StreamId;

/// Bytes counted for a consumer group, beside its name.
pub(crate) const GROUP_BYTES: usize = 64;
/// Bytes counted for a consumer, beside its name.
pub(crate) const CONSUMER_BYTES: usize = 48;
/// Bytes counted for one pending entry.
pub(crate) const PENDING_BYTES: usize = 64;

/// Bytes counted for one stream entry.
pub(crate) fn entry_bytes(fields: &[(Bytes, Bytes)]) -> usize {
    fields
        .iter()
        .map(|(f, v)| f.len() + v.len() + 16)
        .sum::<usize>()
        + 24
}

/// `stream-node-max-entries` and `stream-node-max-bytes`; 0: no limit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeLimits {
    pub(crate) entries: u64,
    pub(crate) bytes: u64,
}

impl Default for NodeLimits {
    fn default() -> Self {
        Self {
            entries: 100,
            bytes: 4096,
        }
    }
}

/// One listpack node: entries from `master` up to the next node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    /// Identifier the entries of the node are written relative to.
    pub(crate) master: StreamId,
    /// Entries not deleted.
    pub(crate) live: u64,
    /// Entries written, deleted ones included.
    pub(crate) all: u64,
    /// Estimated size of the listpack.
    pub(crate) bytes: u64,
    /// Field names of the first entry, which later entries with the same ones do not repeat.
    pub(crate) fields: Vec<Bytes>,
}

/// A pending entry of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) consumer: Bytes,
    pub(crate) delivered_ms: u64,
    pub(crate) count: u64,
}

/// A consumer of a group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Consumer {
    /// Last time it was named by a command.
    pub(crate) seen_ms: u64,
    /// Last time entries were given to it.
    pub(crate) active_ms: Option<u64>,
    pub(crate) pending: BTreeSet<StreamId>,
}

/// A consumer group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) name: Bytes,
    pub(crate) last_id: StreamId,
    /// Entries read through the group; `None`: not known.
    pub(crate) entries_read: Option<u64>,
    pub(crate) pending: BTreeMap<StreamId, Pending>,
    pub(crate) consumers: BTreeMap<Bytes, Consumer>,
}

impl Group {
    pub(crate) fn new(name: Bytes, last_id: StreamId, entries_read: Option<u64>) -> Self {
        Self {
            name,
            last_id,
            entries_read,
            ..Self::default()
        }
    }

    pub(crate) fn size(&self) -> usize {
        self.name.len()
            + GROUP_BYTES
            + self
                .consumers
                .keys()
                .map(|n| n.len() + CONSUMER_BYTES)
                .sum::<usize>()
            + self.pending.len().saturating_mul(PENDING_BYTES)
    }

    /// The consumer `name`, created when it is new, noted as seen now. The bytes it added.
    pub(crate) fn touch_consumer(&mut self, name: &Bytes, now: u64) -> usize {
        if let Some(c) = self.consumers.get_mut(name) {
            c.seen_ms = now;
            return 0;
        }
        self.consumers.insert(
            name.clone(),
            Consumer {
                seen_ms: now,
                ..Consumer::default()
            },
        );
        name.len() + CONSUMER_BYTES
    }

    /// Makes `id` pending for `consumer` (which exists), delivered at `ms`, `count` times.
    /// The bytes it added.
    pub(crate) fn assign(&mut self, id: StreamId, consumer: &Bytes, ms: u64, count: u64) -> usize {
        let old = self.pending.insert(
            id,
            Pending {
                consumer: consumer.clone(),
                delivered_ms: ms,
                count,
            },
        );
        let added = if let Some(old) = &old {
            if old.consumer != *consumer
                && let Some(c) = self.consumers.get_mut(&old.consumer)
            {
                c.pending.remove(&id);
            }
            0
        } else {
            PENDING_BYTES
        };
        if let Some(c) = self.consumers.get_mut(consumer) {
            c.pending.insert(id);
        }
        added
    }

    /// Takes `id` out of the pending entries; whether it was one.
    pub(crate) fn drop_pending(&mut self, id: StreamId) -> bool {
        let Some(p) = self.pending.remove(&id) else {
            return false;
        };
        if let Some(c) = self.consumers.get_mut(&p.consumer) {
            c.pending.remove(&id);
        }
        true
    }

    /// Removes a consumer with what was pending for it: the number of those entries, and the
    /// bytes freed. `None`: no such consumer.
    pub(crate) fn delete_consumer(&mut self, name: &[u8]) -> Option<(usize, usize)> {
        let c = self.consumers.remove(name)?;
        for id in &c.pending {
            self.pending.remove(id);
        }
        let n = c.pending.len();
        Some((
            n,
            name.len() + CONSUMER_BYTES + n.saturating_mul(PENDING_BYTES),
        ))
    }
}

/// What trimming removes up to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum TrimTo {
    Len(usize),
    MinId(StreamId),
}

/// What happens to the references consumer groups hold to removed entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RefPolicy {
    /// Pending entries stay (the default).
    #[default]
    Keep,
    /// Pending entries go with them.
    Delete,
    /// Only entries every group has been given and has acknowledged are removed.
    Acked,
}

/// Entries of a stream and what it remembers about them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stream {
    pub(crate) entries: BTreeMap<StreamId, Vec<(Bytes, Bytes)>>,
    pub(crate) last_id: StreamId,
    pub(crate) entries_added: u64,
    pub(crate) max_deleted: StreamId,
    /// Consumer groups, in the order they were created or imported.
    pub(crate) groups: Vec<Group>,
    pub(crate) nodes: VecDeque<Node>,
}

/// Listpack bytes of a string.
fn packed(b: &Bytes) -> u64 {
    u64::try_from(b.len()).unwrap_or(u64::MAX).saturating_add(2)
}

impl Stream {
    /// Entries held.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn size(&self) -> usize {
        self.entries.values().map(|f| entry_bytes(f)).sum::<usize>()
            + self.groups.iter().map(Group::size).sum::<usize>()
    }

    /// The first entry's identifier, `0-0` of an empty stream.
    pub(crate) fn first_id(&self) -> StreamId {
        self.entries.keys().next().copied().unwrap_or(StreamId::MIN)
    }

    /// Appends an entry whose identifier is above every one given out.
    pub(crate) fn append(&mut self, id: StreamId, fields: Vec<(Bytes, Bytes)>, limits: NodeLimits) {
        let names: Vec<Bytes> = fields.iter().map(|(f, _)| f.clone()).collect();
        let total: u64 = fields.iter().fold(0, |a, (f, v)| {
            a.saturating_add(u64::try_from(f.len().saturating_add(v.len())).unwrap_or(u64::MAX))
        });
        let named: u64 = names.iter().fold(2, |a, f| a.saturating_add(packed(f)));
        let values: u64 = fields
            .iter()
            .fold(8, |a, (_, v)| a.saturating_add(packed(v)));
        let room = self.nodes.back_mut().filter(|n| {
            !(limits.bytes > 0 && n.bytes.saturating_add(total) >= limits.bytes)
                && !(limits.entries > 0 && n.all >= limits.entries)
        });
        match room {
            Some(n) => {
                n.live = n.live.saturating_add(1);
                n.all = n.all.saturating_add(1);
                let own = if n.fields == names { 0 } else { named };
                n.bytes = n.bytes.saturating_add(values).saturating_add(own);
            }
            None => self.nodes.push_back(Node {
                master: id,
                live: 1,
                all: 1,
                bytes: named.saturating_add(values).saturating_add(17),
                fields: names,
            }),
        }
        self.entries.insert(id, fields);
    }

    fn node_of(&self, id: StreamId) -> Option<usize> {
        self.nodes
            .partition_point(|n| n.master <= id)
            .checked_sub(1)
    }

    /// Removes an entry without recording a deletion (trimming). The bytes it held.
    fn take(&mut self, id: StreamId) -> Option<usize> {
        let f = self.entries.remove(&id)?;
        if let Some(i) = self.node_of(id)
            && let Some(n) = self.nodes.get_mut(i)
        {
            n.live = n.live.saturating_sub(1);
            if n.live == 0 {
                self.nodes.remove(i);
            }
        }
        Some(entry_bytes(&f))
    }

    /// Deletes `id`, remembering the largest deleted identifier.
    pub(crate) fn remove(&mut self, id: StreamId) -> Option<usize> {
        let bytes = self.take(id)?;
        self.max_deleted = self.max_deleted.max(id);
        Some(bytes)
    }

    /// Whether some group still has `id` to be given, or pending.
    pub(crate) fn referenced(&self, id: StreamId) -> bool {
        self.groups
            .iter()
            .any(|g| g.last_id < id || g.pending.contains_key(&id))
    }

    /// Takes `id` out of every group's pending entries; the bytes freed.
    pub(crate) fn drop_references(&mut self, id: StreamId) -> usize {
        self.groups
            .iter_mut()
            .map(|g| if g.drop_pending(id) { PENDING_BYTES } else { 0 })
            .sum()
    }

    /// Removes from the oldest end down to `to`. `approx` with [`RefPolicy::Keep`]: whole
    /// nodes only; with another policy entry by entry, also past the node the threshold is
    /// in. `limit` bounds the entries of the nodes looked at when `approx` (0: no bound),
    /// and the entries removed otherwise. The entries removed and the bytes freed.
    pub(crate) fn trim(
        &mut self,
        to: TrimTo,
        approx: bool,
        limit: usize,
        policy: RefPolicy,
    ) -> (usize, usize) {
        let more = |len: usize, id: StreamId| match to {
            TrimTo::Len(n) => len > n,
            TrimTo::MinId(min) => id < min,
        };
        let mut ids: Vec<StreamId> = Vec::new();
        let mut len = self.len();
        if approx {
            // Entries of the nodes gone through, which the limit is held against.
            let mut taken = 0usize;
            'nodes: for (i, node) in self.nodes.iter().enumerate() {
                if matches!(to, TrimTo::Len(n) if len <= n) {
                    break;
                }
                let next = self.nodes.get(i + 1).map(|n| n.master);
                let end = next.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                let range = (std::ops::Bound::Included(node.master), end);
                let live = usize::try_from(node.live).unwrap_or(usize::MAX);
                if limit > 0 && taken.saturating_add(live) > limit {
                    break;
                }
                if policy == RefPolicy::Keep {
                    let whole = match to {
                        TrimTo::Len(n) => len.saturating_sub(live) >= n,
                        TrimTo::MinId(min) => self
                            .entries
                            .range(range)
                            .next_back()
                            .is_none_or(|(id, _)| *id < min),
                    };
                    if !whole {
                        break;
                    }
                    taken = taken.saturating_add(live);
                    len = len.saturating_sub(live);
                    ids.extend(self.entries.range(range).map(|(id, _)| *id));
                    continue;
                }
                for (id, _) in self.entries.range(range) {
                    if !more(len, *id) {
                        break 'nodes;
                    }
                    if policy == RefPolicy::Acked && self.referenced(*id) {
                        continue;
                    }
                    ids.push(*id);
                    taken = taken.saturating_add(1);
                    len = len.saturating_sub(1);
                }
            }
        } else {
            for id in self.entries.keys().copied() {
                if !more(len, id) || (limit > 0 && ids.len() >= limit) {
                    break;
                }
                if policy == RefPolicy::Acked && self.referenced(id) {
                    continue;
                }
                ids.push(id);
                len = len.saturating_sub(1);
            }
        }
        let mut bytes = 0usize;
        for id in &ids {
            bytes = bytes.saturating_add(self.take(*id).unwrap_or(0));
            if policy == RefPolicy::Delete {
                bytes = bytes.saturating_add(self.drop_references(*id));
            }
        }
        (ids.len(), bytes)
    }

    /// `radix-tree-keys` and `radix-tree-nodes`: the listpack nodes, and the nodes of the
    /// path-compressed tree of their 16-byte master identifiers.
    pub(crate) fn radix(&self) -> (usize, usize) {
        let keys: Vec<[u8; 16]> = self
            .nodes
            .iter()
            .map(|n| {
                let mut k = [0u8; 16];
                let (ms, seq) = k.split_at_mut(8);
                ms.copy_from_slice(&n.master.ms.to_be_bytes());
                seq.copy_from_slice(&n.master.seq.to_be_bytes());
                k
            })
            .collect();
        (keys.len(), if keys.is_empty() { 1 } else { tree(&keys, 0) })
    }

    /// Whether an entry at or after `start` may have been deleted.
    pub(crate) fn has_tombstones(&self, start: StreamId) -> bool {
        if self.entries.is_empty() || self.max_deleted == StreamId::MIN {
            return false;
        }
        if self.first_id() > self.max_deleted {
            return false;
        }
        start <= self.max_deleted
    }

    /// How many entries were added up to `id`, when that can be told.
    pub(crate) fn distance(&self, id: StreamId) -> Option<u64> {
        if self.entries_added == 0 {
            return Some(0);
        }
        if self.entries.is_empty() && id <= self.last_id {
            return Some(self.entries_added);
        }
        match id.cmp(&self.last_id) {
            std::cmp::Ordering::Equal => return Some(self.entries_added),
            std::cmp::Ordering::Greater => return None,
            std::cmp::Ordering::Less => {}
        }
        let first = self.first_id();
        let len = u64::try_from(self.len()).unwrap_or(u64::MAX);
        if self.max_deleted == StreamId::MIN || self.max_deleted < first {
            if id < first {
                return Some(self.entries_added.saturating_sub(len));
            }
            if id == first {
                return Some(self.entries_added.saturating_sub(len).saturating_add(1));
            }
        }
        None
    }

    /// `lag` of a group.
    pub(crate) fn lag(&self, g: &Group) -> Option<i64> {
        let signed = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        // Nothing held, so nothing to be read: whatever was added has gone.
        if self.entries_added == 0 || self.entries.is_empty() {
            return Some(0);
        }
        // Behind the first entry with no deletion ahead, every entry held is to be read.
        let first = self.first_id();
        if g.last_id < first && (self.max_deleted == StreamId::MIN || self.max_deleted < first) {
            return Some(signed(u64::try_from(self.len()).unwrap_or(u64::MAX)));
        }
        if let Some(read) = g.entries_read
            && !self.has_tombstones(g.last_id)
        {
            return Some(signed(self.entries_added).saturating_sub(signed(read)));
        }
        self.distance(g.last_id)
            .map(|read| signed(self.entries_added).saturating_sub(signed(read)))
    }

    /// Group `g` is given `id`, which is above what it had.
    pub(crate) fn advance(&self, g: &mut Group, id: StreamId) {
        if id <= g.last_id {
            return;
        }
        if g.entries_read.is_some()
            && g.last_id >= self.first_id()
            && !self.has_tombstones(g.last_id)
        {
            g.entries_read = g.entries_read.map(|n| n.saturating_add(1));
        } else if self.entries_added != 0 {
            g.entries_read = self.distance(id);
        }
        g.last_id = id;
    }

    /// The group `name`.
    pub(crate) fn group(&self, name: &[u8]) -> Option<&Group> {
        self.groups.iter().find(|g| g.name == name)
    }
}

/// Nodes of a radix tree with path compression over `keys`, sorted, distinct and of equal
/// length, from byte `depth` on: a compressed node for a shared run, a branching node, and
/// what hangs below each branch.
fn tree(keys: &[[u8; 16]], depth: usize) -> usize {
    if keys.len() <= 1 {
        return usize::from(depth < 16);
    }
    let mut at = depth;
    let byte = |k: &[u8; 16], i: usize| k.get(i).copied();
    let (Some(first), Some(last)) = (keys.first(), keys.last()) else {
        return 0;
    };
    while at < 16 && byte(first, at) == byte(last, at) {
        at += 1;
    }
    let mut nodes = usize::from(at > depth) + 1;
    let mut start = 0;
    while let Some(k) = keys.get(start) {
        let b = byte(k, at);
        let end = keys
            .get(start..)
            .map_or(0, |rest| rest.partition_point(|x| byte(x, at) == b));
        let end = start + end.max(1);
        nodes += tree(keys.get(start..end).unwrap_or(&[]), at + 1);
        start = end;
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ms: u64, seq: u64) -> StreamId {
        StreamId { ms, seq }
    }

    fn entry() -> Vec<(Bytes, Bytes)> {
        vec![(Bytes::from_static(b"f"), Bytes::from_static(b"v"))]
    }

    fn filled(n: u64) -> Stream {
        let mut s = Stream::default();
        for i in 1..=n {
            s.append(id(i, 1), entry(), NodeLimits::default());
            s.last_id = id(i, 1);
            s.entries_added += 1;
        }
        s
    }

    #[test]
    fn nodes_count_as_the_reference_counts_them() {
        // XINFO STREAM of redis 8.12.2 (s16/streams_more.json, scene `nodes`).
        let mut s = filled(250);
        assert_eq!(s.radix(), (3, 5));
        assert_eq!(s.trim(TrimTo::Len(100), true, 0, RefPolicy::Keep).0, 100);
        assert_eq!(s.radix(), (2, 4));
        assert_eq!(s.trim(TrimTo::Len(0), true, 0, RefPolicy::Keep).0, 150);
        assert_eq!(s.radix(), (0, 1));
        assert_eq!(s.max_deleted, StreamId::MIN);
        assert_eq!(filled(2).radix(), (1, 1));
    }

    #[test]
    fn deleting_every_entry_of_a_node_removes_it() {
        let mut s = filled(150);
        for i in 1..=99 {
            assert!(s.remove(id(i, 1)).is_some());
        }
        assert_eq!(s.radix().0, 2);
        assert!(s.remove(id(100, 1)).is_some());
        assert_eq!(s.radix().0, 1);
        assert_eq!(s.max_deleted, id(100, 1));
    }

    #[test]
    fn pending_entries_follow_their_consumer() {
        let mut g = Group::new(Bytes::from_static(b"g"), StreamId::MIN, None);
        let (a, b) = (Bytes::from_static(b"a"), Bytes::from_static(b"b"));
        g.touch_consumer(&a, 1);
        g.touch_consumer(&b, 1);
        assert_eq!(g.assign(id(1, 1), &a, 1, 1), PENDING_BYTES);
        assert_eq!(g.assign(id(1, 1), &b, 2, 2), 0);
        assert!(g.consumers.get(&a).is_some_and(|c| c.pending.is_empty()));
        assert_eq!(g.delete_consumer(b"b").map(|d| d.0), Some(1));
        assert!(g.pending.is_empty());
    }
}
