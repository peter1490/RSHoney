//! Bounded store of out-of-order pieces of a byte stream (TCP segments) or of a datagram (IP
//! fragments), with a persona-driven policy deciding which bytes win where pieces overlap.
//!
//! Under the `first` and `last` policies the decision never depends on how pieces arrived, so
//! overlapping and adjacent pieces are merged into disjoint, non-adjacent ranges. Under
//! `rules` each piece remembers the range it arrived as (its origin), pieces are split where a
//! newer arrival wins part of them, and nothing is merged.

use std::collections::{BTreeMap, VecDeque};

use crate::persona::{OverlapPolicy, OverlapWinner};

#[derive(Debug)]
struct Piece {
    end: u64,
    /// Range of the arrival these bytes came from.
    origin: (u64, u64),
    /// A queue, so that a merged range grows at either end without moving what it holds.
    data: VecDeque<u8>,
}

/// Overwrites the bytes of `buf` from `at` with `bytes`; what would reach past its end is
/// left out.
fn overwrite(buf: &mut VecDeque<u8>, at: usize, bytes: &[u8]) {
    let (front, back) = buf.as_mut_slices();
    let in_front = front.len().saturating_sub(at).min(bytes.len());
    let (head, tail) = bytes.split_at(in_front);
    if let Some(dst) = front.get_mut(at..at.saturating_add(in_front)) {
        dst.copy_from_slice(head);
    }
    let at = at.saturating_sub(front.len()).saturating_add(0);
    let n = back.len().saturating_sub(at).min(tail.len());
    if let (Some(dst), Some(src)) = (back.get_mut(at..at.saturating_add(n)), tail.get(..n)) {
        dst.copy_from_slice(src);
    }
}

/// The bytes `from..to` of `buf`, as far as it has them.
fn copy_of(buf: &VecDeque<u8>, from: usize, to: usize) -> VecDeque<u8> {
    let to = to.min(buf.len());
    buf.range(from.min(to)..to).copied().collect()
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

/// A range of the result of a split insertion: of the piece at `of`, or of the arrival.
struct Part {
    from: u64,
    to: u64,
    origin: (u64, u64),
    of: Option<u64>,
}

impl Part {
    fn fresh(from: u64, to: u64, origin: (u64, u64)) -> Part {
        Part {
            from,
            to,
            origin,
            of: None,
        }
    }
}

/// Out-of-order data keyed by offset.
#[derive(Debug, Default)]
pub(crate) struct Reassembler {
    pieces: BTreeMap<u64, Piece>,
    bytes: usize,
    policy: OverlapPolicy,
    /// Bytes written into the buffers of pieces, to bound the work of merging.
    #[cfg(test)]
    moved: u64,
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
            #[cfg(test)]
            moved: 0,
        }
    }

    #[cfg(test)]
    fn count(&mut self, n: usize) {
        self.moved = self.moved.saturating_add(len64(n));
    }

    #[cfg(not(test))]
    fn count(&mut self, _: usize) {}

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
        let to = idx(oe - start).min(p.data.len());
        let old = p.data.range(idx(os - start).min(to)..to);
        let new = data.get(idx(os - off)..idx(oe - off)).unwrap_or(&[]);
        if !old.eq(new.iter()) {
            o.conflict = true;
        }
    }

    /// The longest piece touched keeps its buffer and the rest is written around it. A byte
    /// already held moves again only into a range at least twice the one it was in, so the
    /// work of a stream does not grow with the number of segments times the bytes held.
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
        let mut longest: Option<(u64, usize)> = None;
        for k in &keys {
            if let Some(p) = self.pieces.get(k) {
                Self::compare(*k, p, off, end, data, o);
                start = start.min(*k);
                stop = stop.max(p.end);
                old_len = old_len.saturating_add(p.data.len());
                if longest.is_none_or(|(_, n)| p.data.len() > n) {
                    longest = Some((*k, p.data.len()));
                }
            }
        }
        let new_len = idx(stop - start);
        let growth = new_len.saturating_sub(old_len);
        let new_count = (self.pieces.len() + 1).saturating_sub(keys.len());
        if growth > headroom || new_count > max_pieces {
            return;
        }
        let base = longest.and_then(|(k, _)| Some((k, self.pieces.remove(&k)?)));
        let (at, kept_end, mut merged) = match base {
            Some((k, p)) => (k, p.end, p.data),
            None => (off, off, VecDeque::new()),
        };
        let before = idx(at.saturating_sub(start));
        for _ in 0..before {
            merged.push_front(0);
        }
        let after = new_len.saturating_sub(merged.len());
        merged.resize(new_len, 0);
        self.count(before.saturating_add(after));
        let new_wins = self.policy == OverlapPolicy::Last;
        if !new_wins {
            // Around the bytes of the base, which stay.
            if off < at {
                let n = idx(at.min(end) - off);
                overwrite(&mut merged, idx(off - start), data.get(..n).unwrap_or(&[]));
                self.count(n);
            }
            if end > kept_end {
                let from = kept_end.max(off);
                let tail = data.get(idx(from - off)..).unwrap_or(&[]);
                overwrite(&mut merged, idx(from - start), tail);
                self.count(tail.len());
            }
        }
        for k in &keys {
            if let Some(p) = self.pieces.remove(k) {
                let (head, tail) = p.data.as_slices();
                let r = idx(*k - start);
                overwrite(&mut merged, r, head);
                overwrite(&mut merged, r.saturating_add(head.len()), tail);
                self.count(p.data.len());
            }
        }
        if new_wins {
            overwrite(&mut merged, idx(off - start), data);
            self.count(data.len());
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
                tail.data.extend(data);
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
                        data: data.iter().copied().collect(),
                    },
                );
            }
        }
        self.count(data.len());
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
        // The parts the result consists of, as ranges first: nothing is copied for an
        // arrival that the limits refuse.
        let mut parts: Vec<Part> = Vec::new();
        let mut cursor = off;
        let mut old_len = 0usize;
        for k in &keys {
            let Some(p) = self.pieces.get(k) else {
                continue;
            };
            let start = *k;
            old_len = old_len.saturating_add(p.data.len());
            let kept = |from: u64, to: u64| Part {
                from,
                to,
                origin: p.origin,
                of: Some(start),
            };
            if start < off {
                parts.push(kept(start, off));
            }
            let os = start.max(off);
            let oe = p.end.min(end);
            if cursor < os {
                parts.push(Part::fresh(cursor, os, (off, end)));
            }
            parts.push(match self.policy.winner((off, end), p.origin) {
                OverlapWinner::New => Part::fresh(os, oe, (off, end)),
                OverlapWinner::Old => kept(os, oe),
            });
            if p.end > end {
                parts.push(kept(end, p.end));
            }
            cursor = cursor.max(oe);
        }
        if cursor < end {
            parts.push(Part::fresh(cursor, end, (off, end)));
        }
        parts.retain(|part| part.to > part.from);
        let new_len: usize = parts.iter().map(|p| idx(p.to - p.from)).sum();
        let growth = new_len.saturating_sub(old_len);
        let new_count = (self.pieces.len() + parts.len()).saturating_sub(keys.len());
        if growth > headroom || new_count > max_pieces {
            return;
        }
        let built: Vec<(u64, Piece)> = parts
            .iter()
            .map(|part| {
                let held = part.of.and_then(|k| Some((k, self.pieces.get(&k)?)));
                let bytes = match held {
                    Some((k, p)) => copy_of(&p.data, idx(part.from - k), idx(part.to - k)),
                    None => data
                        .get(idx(part.from - off)..idx(part.to - off))
                        .unwrap_or(&[])
                        .iter()
                        .copied()
                        .collect(),
                };
                let piece = Piece {
                    end: part.to,
                    origin: part.origin,
                    data: bytes,
                };
                (part.from, piece)
            })
            .collect();
        for k in &keys {
            self.pieces.remove(k);
        }
        for (s, p) in built {
            self.count(p.data.len());
            self.pieces.insert(s, p);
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
            let skip = idx(at - k).min(p.data.len());
            match &mut out {
                None => {
                    let mut data = p.data;
                    data.drain(..skip);
                    out = Some(Vec::from(data));
                }
                Some(out) => out.extend(p.data.range(skip..)),
            }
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
    use crate::persona::OverlapRules;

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

    /// A hole left open and then one byte at a time behind it, forwards and backwards: what
    /// is written stays in proportion to what arrives, not to the arrivals times what is held.
    #[test]
    fn small_segments_behind_a_hole_do_not_move_what_is_held() {
        const N: u64 = 40_000;
        for policy in [OverlapPolicy::First, OverlapPolicy::Last] {
            for backwards in [false, true] {
                let mut r = Reassembler::with_policy(policy);
                for i in 0..N {
                    let at = if backwards { N - i } else { i + 1 };
                    assert!(r.insert(at, &[at as u8], 64, usize::MAX).stored);
                }
                assert_eq!(r.len(), 1);
                assert!(r.moved <= 4 * N, "{policy:?} {backwards}: {}", r.moved);
                // A repetition of a byte writes no more than itself.
                let before = r.moved;
                assert!(r.insert(N / 2, &[0], 64, 0).stored);
                assert!(r.moved - before <= 1);
                let got = r.take_from(1).expect("contiguous");
                assert_eq!(got.len() as u64, N);
                let at_half = if policy == OverlapPolicy::Last {
                    0
                } else {
                    (N / 2) as u8
                };
                assert_eq!(got.get((N / 2) as usize - 1), Some(&at_half));
                assert_eq!(got.first(), Some(&1));
                assert_eq!(got.last(), Some(&(N as u8)));
            }
        }
    }

    #[test]
    fn a_split_that_the_limits_refuse_copies_nothing() {
        // Bytes held always win, as a table: the pieces are split, not merged.
        let old = OverlapWinner::Old;
        let mut r = Reassembler::with_policy(OverlapPolicy::Rules(OverlapRules {
            new_starts_before: old,
            same_start_new_longer: old,
            same_start_new_not_longer: old,
            new_starts_after: old,
        }));
        let big = vec![7u8; 30_000];
        assert!(r.insert(10, &big, 1, usize::MAX).stored);
        let before = r.moved;
        for i in 0..1_000u64 {
            assert!(!r.insert(20 + i, b"x", 1, usize::MAX).stored);
        }
        assert_eq!(r.moved, before);
        assert_eq!(r.bytes(), big.len());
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
