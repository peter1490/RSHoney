//! A hash value: its fields, the expiry times of those that have one, and the order the
//! reference's compact encoding keeps them in (by expiry time, the fields without one last;
//! a field whose place is still right does not move).

use std::collections::{HashMap, HashSet};
use std::ops::{Deref, DerefMut};

use bytes::Bytes;

/// Bytes one expiry counts for in the store.
const EXPIRY_BYTES: usize = 24;

/// A hash as the engine keeps it. It dereferences to its `(field, value)` pairs.
#[derive(Clone, Debug, Default)]
pub(crate) struct HashValue {
    fields: Vec<(Bytes, Bytes)>,
    /// Expiry times in Unix milliseconds, of the fields that have one.
    expiry: HashMap<Bytes, u64>,
    /// The hash once took an expiry command: the compact form keeps a time beside each field.
    ex: bool,
    /// The hash once held a field with an expiry and has not lost the last one since:
    /// `INFO keyspace` counts it under `subexpiry`.
    listed: bool,
}

impl PartialEq for HashValue {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields && self.expiry == other.expiry
    }
}

impl Deref for HashValue {
    type Target = Vec<(Bytes, Bytes)>;

    fn deref(&self) -> &Self::Target {
        &self.fields
    }
}

impl DerefMut for HashValue {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.fields
    }
}

impl From<Vec<(Bytes, Bytes)>> for HashValue {
    fn from(fields: Vec<(Bytes, Bytes)>) -> Self {
        HashValue {
            fields,
            ..Default::default()
        }
    }
}

impl HashValue {
    /// The pairs alone.
    pub(crate) fn into_fields(self) -> Vec<(Bytes, Bytes)> {
        self.fields
    }

    /// Small enough for the compact form: at most `entries` fields, each name and value at
    /// most `value` bytes.
    pub(crate) fn fits(&self, entries: usize, value: usize) -> bool {
        self.fields.len() <= entries
            && self
                .fields
                .iter()
                .all(|(f, v)| f.len() <= value && v.len() <= value)
    }

    /// Bytes as the store counts them.
    pub(crate) fn size(&self) -> usize {
        let pairs: usize = self
            .fields
            .iter()
            .map(|(f, v)| f.len().saturating_add(v.len()).saturating_add(16))
            .fold(0, usize::saturating_add);
        pairs.saturating_add(self.expiry.len().saturating_mul(EXPIRY_BYTES))
    }

    /// The expiry of `field`, if it has one.
    pub(crate) fn expiry(&self, field: &[u8]) -> Option<u64> {
        self.expiry.get(field).copied()
    }

    /// Fields that have an expiry.
    pub(crate) fn expiring(&self) -> usize {
        self.expiry.len()
    }

    /// `(field, time)` of every field that expires, in field order.
    pub(crate) fn expiries(&self) -> Vec<(Bytes, u64)> {
        self.fields
            .iter()
            .filter_map(|(f, _)| Some((f.clone(), self.expiry(f)?)))
            .collect()
    }

    /// The earliest expiry of a field.
    pub(crate) fn next_expiry(&self) -> Option<u64> {
        self.expiry.values().copied().min()
    }

    /// The compact form keeps a time beside each field.
    pub(crate) fn has_times(&self) -> bool {
        self.ex
    }

    /// An expiry command was applied: from now on the compact form keeps times.
    pub(crate) fn keep_times(&mut self) {
        self.ex = true;
    }

    /// `INFO keyspace` counts this hash under `subexpiry`.
    pub(crate) fn listed(&self) -> bool {
        self.listed
    }

    /// Where the field at `at` belongs: it stays when the times around it allow `time`,
    /// otherwise it goes before the first field that expires no sooner (one without an expiry
    /// goes to the end).
    fn reorder(&mut self, at: usize, time: Option<u64>) {
        let want = time.unwrap_or(u64::MAX);
        let time_of = |i: usize| {
            self.fields
                .get(i)
                .map(|(f, _)| self.expiry(f).unwrap_or(u64::MAX))
        };
        let after_previous = at
            .checked_sub(1)
            .and_then(time_of)
            .is_none_or(|t| t <= want);
        let before_next = time_of(at.saturating_add(1)).is_none_or(|t| want <= t);
        if after_previous && before_next || at >= self.fields.len() {
            return;
        }
        let pair = self.fields.remove(at);
        let to = match time {
            None => self.fields.len(),
            Some(_) => self
                .fields
                .iter()
                .position(|(f, _)| self.expiry(f).unwrap_or(u64::MAX) >= want)
                .unwrap_or(self.fields.len()),
        };
        self.fields.insert(to, pair);
    }

    /// Sets or removes the expiry of the field at `at`. `ordered`: the hash is in its compact
    /// form, which keeps fields in order of expiry.
    pub(crate) fn set_expiry(&mut self, at: usize, time: Option<u64>, ordered: bool) {
        let Some((field, _)) = self.fields.get(at) else {
            return;
        };
        let field = field.clone();
        let had = match time {
            Some(t) => {
                self.ex = true;
                self.listed = true;
                self.expiry.insert(field, t).is_some()
            }
            None => self.expiry.remove(&field).is_some(),
        };
        if ordered && (had || time.is_some()) {
            self.reorder(at, time);
        }
    }

    /// Sets or removes the expiry of `field` without moving it (a large hash, whose order is
    /// not by expiry). The field must be one the hash holds.
    pub(crate) fn set_time(&mut self, field: &[u8], time: Option<u64>) {
        match time {
            Some(t) => {
                self.ex = true;
                self.listed = true;
                self.expiry.insert(Bytes::copy_from_slice(field), t);
            }
            None => {
                self.expiry.remove(field);
            }
        }
    }

    /// Keeps the pairs `keep` accepts, with their expiries; true if any went.
    pub(crate) fn retain(&mut self, keep: impl FnMut(&(Bytes, Bytes)) -> bool) -> bool {
        let before = self.fields.len();
        self.fields.retain(keep);
        if self.fields.len() == before {
            return false;
        }
        if !self.expiry.is_empty() {
            let left: HashSet<&Bytes> = self.fields.iter().map(|(f, _)| f).collect();
            self.expiry.retain(|f, _| left.contains(f));
        }
        if self.expiry.is_empty() {
            self.listed = false;
        }
        true
    }

    /// Removes the fields whose time has come.
    pub(crate) fn purge(&mut self, now: u64) {
        if self.expiry.values().all(|&t| t > now) {
            return;
        }
        let gone: HashSet<Bytes> = self
            .expiry
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(f, _)| f.clone())
            .collect();
        self.retain(|(f, _)| !gone.contains(f));
    }

    /// Gives back the expiries of `from` to the fields that are still here, after the pairs
    /// were rebuilt.
    pub(crate) fn adopt(&mut self, from: &HashValue) {
        self.ex = from.ex;
        if from.expiry.is_empty() {
            self.listed = from.listed;
            return;
        }
        let here: HashSet<&Bytes> = self.fields.iter().map(|(f, _)| f).collect();
        self.expiry = from
            .expiry
            .iter()
            .filter(|(f, _)| here.contains(f))
            .map(|(f, t)| (f.clone(), *t))
            .collect();
        self.listed = from.listed && !self.expiry.is_empty();
    }
}

/// Pairs written one after another into a hash, where a field written again loses its expiry
/// on the spot and, in the compact form, goes behind the fields that still have one. The
/// fields keep their positions until [`Rewrite::finish`], so an index over them stays good;
/// the order they end in is followed here.
pub(crate) struct Rewrite {
    next: Vec<usize>,
    prev: Vec<usize>,
    head: usize,
    tail: usize,
}

/// No position.
const END: usize = usize::MAX;

impl Rewrite {
    /// A hash of `len` fields about to be written.
    pub(crate) fn new(len: usize) -> Self {
        let mut order = Self {
            next: Vec::with_capacity(len),
            prev: Vec::with_capacity(len),
            head: END,
            tail: END,
        };
        for _ in 0..len {
            order.appended();
        }
        order
    }

    /// A field was pushed at the end of the hash.
    pub(crate) fn appended(&mut self) {
        let at = self.next.len();
        self.next.push(END);
        self.prev.push(END);
        self.link_last(at);
    }

    fn link_last(&mut self, at: usize) {
        if let Some(p) = self.prev.get_mut(at) {
            *p = self.tail;
        }
        if let Some(n) = self.next.get_mut(at) {
            *n = END;
        }
        match self.next.get_mut(self.tail) {
            Some(n) => *n = at,
            None => self.head = at,
        }
        self.tail = at;
    }

    fn unlink(&mut self, at: usize) {
        let prev = self.prev.get(at).copied().unwrap_or(END);
        let next = self.next.get(at).copied().unwrap_or(END);
        match self.next.get_mut(prev) {
            Some(n) => *n = next,
            None => self.head = next,
        }
        match self.prev.get_mut(next) {
            Some(p) => *p = prev,
            None => self.tail = prev,
        }
    }

    /// The field at `at` was written again: its expiry goes, and it moves to the end when
    /// what follows it expires.
    pub(crate) fn written_again(&mut self, h: &mut HashValue, at: usize) {
        let Some((field, _)) = h.fields.get(at) else {
            return;
        };
        if h.expiry.remove(field).is_none() {
            return;
        }
        let next = self.next.get(at).copied().unwrap_or(END);
        if h.fields
            .get(next)
            .is_some_and(|(f, _)| h.expiry.contains_key(f))
        {
            self.unlink(at);
            self.link_last(at);
        }
    }

    /// Puts the fields in the order followed, when the hash is compact (`ordered`).
    pub(crate) fn finish(self, h: &mut HashValue, ordered: bool) {
        if !ordered || self.next.len() != h.fields.len() {
            return;
        }
        let mut held: Vec<Option<(Bytes, Bytes)>> = h.fields.drain(..).map(Some).collect();
        let mut at = self.head;
        while let Some(pair) = held.get_mut(at) {
            h.fields.extend(pair.take());
            at = self.next.get(at).copied().unwrap_or(END);
        }
        // Nothing is left out by a whole order; nothing is lost if it were not.
        h.fields.extend(held.into_iter().flatten());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(fields: &[&'static str]) -> HashValue {
        fields
            .iter()
            .map(|f| (Bytes::from_static(f.as_bytes()), Bytes::from_static(b"v")))
            .collect::<Vec<_>>()
            .into()
    }

    fn set(h: &mut HashValue, field: &str, time: Option<u64>) {
        let at = h
            .iter()
            .position(|(f, _)| f.as_ref() == field.as_bytes())
            .unwrap();
        h.set_expiry(at, time, true);
    }

    fn order(h: &HashValue) -> String {
        h.iter()
            .map(|(f, _)| String::from_utf8_lossy(f).into_owned())
            .collect()
    }

    /// The order `HKEYS` of the reference showed after each step (S17 probes).
    #[test]
    fn fields_move_as_the_reference_moves_them() {
        let (t, later, sooner) = (100_000, 200_000, 1_000);
        let mut h = hash(&["a", "b", "c", "d"]);
        let steps: [(&[&str], Option<u64>, &str); 7] = [
            (&["c"], Some(t), "cabd"),
            (&["d"], Some(t), "dcab"),
            (&["a", "b"], Some(t), "dcab"),
            (&["c"], Some(t), "dcab"),
            (&["d"], Some(later), "cabd"),
            (&["a"], None, "cbda"),
            (&["c", "b"], None, "dacb"),
        ];
        for (fields, time, want) in steps {
            for f in fields {
                set(&mut h, f, time);
            }
            assert_eq!(order(&h), want, "{fields:?} {time:?}");
        }
        h.push((Bytes::from_static(b"e"), Bytes::from_static(b"v")));
        set(&mut h, "e", Some(sooner));
        assert_eq!(order(&h), "edacb");
    }

    #[test]
    fn expiries_leave_with_their_fields() {
        let mut h = hash(&["a", "b", "c"]);
        set(&mut h, "a", Some(10));
        set(&mut h, "b", Some(20));
        assert!(h.listed() && h.has_times());
        h.purge(10);
        assert_eq!((order(&h).as_str(), h.expiring()), ("bc", 1));
        assert!(h.retain(|(f, _)| f.as_ref() != b"b"));
        assert_eq!((h.expiring(), h.listed(), h.has_times()), (0, false, true));
    }
}
