//! Bounded store of out-of-order pieces of a byte stream (TCP segments) or of a datagram (IP
//! fragments), with a persona-driven policy deciding which bytes win where pieces overlap.
//!
//! Under the `first` and `last` policies the decision never depends on how pieces arrived, so
//! overlapping and adjacent pieces are merged into disjoint, non-adjacent ranges. Under
//! `rules` each piece remembers the range it arrived as (its origin), pieces are split where a
//! newer arrival wins part of them, and nothing is merged.

use std::collections::BTreeMap;

use crate::persona::{OverlapPolicy, OverlapWinner};

#[derive(Debug)]
struct Piece {
    end: u64,
    /// Range of the arrival these bytes came from.
    origin: (u64, u64),
    data: Vec<u8>,
}

/// What an insertion did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InsertOutcome {
    /// The bytes were taken in (some may have lost to older ones).
    pub stored: bool,
    /// The new piece overlapped bytes already held.
    pub overlapped: bool,
    /// Overlapping bytes differed.
    pub conflict: bool,
    /// The policy discards overlapping arrivals and this one was discarded.
    pub discarded: bool,
}

/// Out-of-order data keyed by offset.
#[derive(Debug, Default)]
pub(crate) struct Reassembler {
    pieces: BTreeMap<u64, Piece>,
    bytes: usize,
    policy: OverlapPolicy,
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn idx(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

impl Reassembler {
    /// An empty store deciding overlaps with `policy`.
    pub(crate) fn with_policy(policy: OverlapPolicy) -> Self {
        Reassembler {
            pieces: BTreeMap::new(),
            bytes: 0,
            policy,
        }
    }

    /// Bytes held.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Number of pieces held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pieces.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// Inserts `data` at `off`. Stores nothing (`stored: false`) when the result would hold
    /// more than `max_pieces` pieces or grow by more than `headroom` bytes, or when the policy
    /// discards the arrival.
    pub(crate) fn insert(
        &mut self,
        off: u64,
        data: &[u8],
        max_pieces: usize,
        headroom: usize,
    ) -> InsertOutcome {
        let mut o = InsertOutcome::default();
        if data.is_empty() {
            o.stored = true;
            return o;
        }
        let Some(end) = off.checked_add(len64(data.len())) else {
            return o;
        };
        if self.policy.origin_free() {
            self.insert_merged(off, end, data, max_pieces, headroom, &mut o);
        } else if self.policy == OverlapPolicy::DiscardPartial {
            self.insert_runs(off, end, data, max_pieces, headroom, &mut o);
        } else {
            self.insert_split(off, end, data, max_pieces, headroom, &mut o);
        }
        o
    }

    /// Keys of pieces overlapping `[off, end)` (or touching it when `adjacent`), ascending.
    fn affected(&self, off: u64, end: u64, adjacent: bool) -> Vec<u64> {
        let range = if adjacent {
            self.pieces.range(..=end)
        } else {
            self.pieces.range(..end)
        };
        let mut keys: Vec<u64> = range
            .rev()
            .take_while(|(_, p)| if adjacent { p.end >= off } else { p.end > off })
            .map(|(k, _)| *k)
            .collect();
        keys.reverse();
        keys
    }

    /// Records whether the bytes of `p` (at `start`) overlapping `[off, end)` differ from
    /// `data`.
    fn compare(start: u64, p: &Piece, off: u64, end: u64, data: &[u8], o: &mut InsertOutcome) {
        let os = start.max(off);
        let oe = p.end.min(end);
        if os >= oe {
            return;
        }
        o.overlapped = true;
        let old = p.data.get(idx(os - start)..idx(oe - start));
        let new = data.get(idx(os - off)..idx(oe - off));
        if old != new {
            o.conflict = true;
        }
    }

    fn insert_merged(
        &mut self,
        off: u64,
        end: u64,
        data: &[u8],
        max_pieces: usize,
        headroom: usize,
        o: &mut InsertOutcome,
    ) {
        let keys = self.affected(off, end, true);
        let mut start = off;
        let mut stop = end;
        let mut old_len = 0usize;
        for k in &keys {
            if let Some(p) = self.pieces.get(k) {
                Self::compare(*k, p, off, end, data, o);
                start = start.min(*k);
                stop = stop.max(p.end);
                old_len = old_len.saturating_add(p.data.len());
            }
        }
        let new_len = idx(stop - start);
        let growth = new_len.saturating_sub(old_len);
        let new_count = (self.pieces.len() + 1).saturating_sub(keys.len());
        if growth > headroom || new_count > max_pieces {
            return;
        }
        let mut merged = vec![0u8; new_len];
        let put = |merged: &mut Vec<u8>, at: u64, bytes: &[u8]| {
            let r = idx(at - start);
            if let Some(dst) = merged.get_mut(r..r.saturating_add(bytes.len())) {
                dst.copy_from_slice(bytes);
            }
        };
        let new_wins = self.policy == OverlapPolicy::Last;
        if !new_wins {
            put(&mut merged, off, data);
        }
        for k in &keys {
            if let Some(p) = self.pieces.remove(k) {
                put(&mut merged, *k, &p.data);
            }
        }
        if new_wins {
            put(&mut merged, off, data);
        }
        self.bytes = self.bytes.saturating_sub(old_len).saturating_add(new_len);
        self.pieces.insert(
            start,
            Piece {
                end: stop,
                origin: (start, stop),
                data: merged,
            },
        );
        o.stored = true;
    }

    /// `discard_partial`: each piece held is a run.
    fn insert_runs(
        &mut self,
        off: u64,
        end: u64,
        data: &[u8],
        max_pieces: usize,
        headroom: usize,
        o: &mut InsertOutcome,
    ) {
        let keys = self.affected(off, end, false);
        for k in &keys {
            if let Some(p) = self.pieces.get(k) {
                Self::compare(*k, p, off, end, data, o);
            }
        }
        if o.overlapped {
            let contained = keys.len() == 1
                && keys
                    .first()
                    .is_some_and(|k| *k <= off && self.pieces.get(k).is_some_and(|p| end <= p.end));
            o.stored = contained;
            o.discarded = !contained;
            return;
        }
        if data.len() > headroom {
            return;
        }
        let count = self.pieces.len();
        match self.pieces.iter_mut().next_back() {
            Some((_, tail)) if tail.end == off => {
                tail.data.extend_from_slice(data);
                tail.end = end;
            }
            _ => {
                if count >= max_pieces {
                    return;
                }
                self.pieces.insert(
                    off,
                    Piece {
                        end,
                        origin: (off, end),
                        data: data.to_vec(),
                    },
                );
            }
        }
        self.bytes = self.bytes.saturating_add(data.len());
        o.stored = true;
    }

    fn insert_split(
        &mut self,
        off: u64,
        end: u64,
        data: &[u8],
        max_pieces: usize,
        headroom: usize,
        o: &mut InsertOutcome,
    ) {
        let keys = self.affected(off, end, false);
        for k in &keys {
            if let Some(p) = self.pieces.get(k) {
                Self::compare(*k, p, off, end, data, o);
            }
        }
        if o.overlapped && self.policy == OverlapPolicy::Discard {
            o.discarded = true;
            return;
        }
        let fresh = |s: u64, e: u64| Piece {
            end: e,
            origin: (off, end),
            data: data.get(idx(s - off)..idx(e - off)).unwrap_or(&[]).to_vec(),
        };
        let mut parts: Vec<(u64, Piece)> = Vec::new();
        let mut cursor = off;
        let mut old_len = 0usize;
        for k in &keys {
            let Some(p) = self.pieces.get(k) else {
                continue;
            };
            let start = *k;
            old_len = old_len.saturating_add(p.data.len());
            let slice = |s: u64, e: u64| p.data.get(idx(s - start)..idx(e - start)).unwrap_or(&[]);
            if start < off {
                parts.push((
                    start,
                    Piece {
                        end: off,
                        origin: p.origin,
                        data: slice(start, off).to_vec(),
                    },
                ));
            }
            let os = start.max(off);
            let oe = p.end.min(end);
            if cursor < os {
                parts.push((cursor, fresh(cursor, os)));
            }
            let piece = match self.policy.winner((off, end), p.origin) {
                OverlapWinner::New => fresh(os, oe),
                OverlapWinner::Old => Piece {
                    end: oe,
                    origin: p.origin,
                    data: slice(os, oe).to_vec(),
                },
            };
            parts.push((os, piece));
            if p.end > end {
                parts.push((
                    end,
                    Piece {
                        end: p.end,
                        origin: p.origin,
                        data: slice(end, p.end).to_vec(),
                    },
                ));
            }
            cursor = cursor.max(oe);
        }
        if cursor < end {
            parts.push((cursor, fresh(cursor, end)));
        }
        let new_len: usize = parts.iter().map(|(_, p)| p.data.len()).sum();
        let growth = new_len.saturating_sub(old_len);
        let new_count = (self.pieces.len() + parts.len()).saturating_sub(keys.len());
        if growth > headroom || new_count > max_pieces {
            return;
        }
        for k in &keys {
            self.pieces.remove(k);
        }
        for (s, p) in parts {
            if !p.data.is_empty() {
                self.pieces.insert(s, p);
            }
        }
        self.bytes = self.bytes.saturating_sub(old_len).saturating_add(new_len);
        o.stored = true;
    }

    /// Removes and returns the bytes contiguous from `off`, discarding anything below `off`.
    pub(crate) fn take_from(&mut self, off: u64) -> Option<Vec<u8>> {
        let mut out: Option<Vec<u8>> = None;
        let mut at = off;
        loop {
            let Some((&k, p)) = self.pieces.iter().next() else {
                return out;
            };
            if k > at {
                return out;
            }
            let end = p.end;
            let Some(p) = self.pieces.remove(&k) else {
                return out;
            };
            self.bytes = self.bytes.saturating_sub(p.data.len());
            if end <= at {
                continue;
            }
            let skip = idx(at - k);
            out.get_or_insert_with(Vec::new)
                .extend_from_slice(p.data.get(skip..).unwrap_or(&[]));
            at = end;
        }
    }

    /// Offset of the first byte held.
    pub(crate) fn first_offset(&self) -> Option<u64> {
        self.pieces.keys().next().copied()
    }

    /// End of the bytes held contiguously from `from` (`from` itself when none is held there).
    pub(crate) fn covered_to(&self, from: u64) -> u64 {
        let mut at = from;
        for (k, p) in self.pieces.range(..) {
            if *k > at {
                break;
            }
            if p.end > at {
                at = p.end;
            }
        }
        at
    }

    /// The ranges held, adjacent pieces merged, ascending.
    pub(crate) fn ranges(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (k, p) in &self.pieces {
            match out.last_mut() {
                Some(last) if last.1 >= *k => last.1 = last.1.max(p.end),
                _ => out.push((*k, p.end)),
            }
        }
        out
    }

    /// Drops everything.
    pub(crate) fn clear(&mut self) {
        self.pieces.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_and_first_wins() {
        let mut r = Reassembler::default();
        assert!(r.insert(10, b"abc", 8, 100).stored);
        assert!(r.insert(20, b"xyz", 8, 100).stored);
        assert_eq!(r.len(), 2);
        let o = r.insert(12, b"QQQQQQQQ", 8, 100);
        assert!(o.stored && o.overlapped && o.conflict);
        assert_eq!(r.len(), 1);
        assert_eq!(r.bytes(), 13);
        assert_eq!(r.take_from(9), None);
        let got = r.take_from(10).expect("contiguous");
        assert_eq!(&got, b"abcQQQQQQQxyz");
        assert!(r.is_empty());
        assert_eq!(r.bytes(), 0);
    }

    #[test]
    fn bounded() {
        let mut r = Reassembler::default();
        assert!(r.insert(0, b"a", 2, 10).stored);
        assert!(r.insert(5, b"b", 2, 10).stored);
        assert!(!r.insert(9, b"c", 2, 10).stored);
        assert!(!r.insert(20, &[0; 20], 8, 10).stored);
        assert!(r.insert(1, b"x", 2, 10).stored);
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn take_skips_stale() {
        let mut r = Reassembler::default();
        assert!(r.insert(0, b"abcdef", 4, 100).stored);
        assert_eq!(r.take_from(4).expect("tail"), b"ef");
        assert!(r.insert(10, b"zz", 4, 100).stored);
        assert_eq!(r.take_from(20), None);
        assert!(r.is_empty());
    }
}
