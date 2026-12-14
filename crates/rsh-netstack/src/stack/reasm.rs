//! Bounded out-of-order segment store. Existing bytes win on overlap ("first" policy).

use std::collections::BTreeMap;

/// Out-of-order data keyed by stream offset. Entries are disjoint and never adjacent.
#[derive(Debug, Default)]
pub(crate) struct Reassembler {
    segs: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
}

impl Reassembler {
    /// Bytes held.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Number of disjoint ranges held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.segs.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    /// Inserts `data` at `off`. Returns false (and stores nothing) when the result would hold
    /// more than `max_segs` ranges or grow by more than `headroom` bytes.
    pub(crate) fn insert(
        &mut self,
        off: u64,
        data: &[u8],
        max_segs: usize,
        headroom: usize,
    ) -> bool {
        if data.is_empty() {
            return true;
        }
        let Some(end) = off.checked_add(u64::try_from(data.len()).unwrap_or(u64::MAX)) else {
            return false;
        };
        let mut start = off;
        let mut stop = end;
        let mut affected: Vec<u64> = Vec::new();
        for (k, v) in self.segs.range(..=end).rev() {
            let e = k.saturating_add(u64::try_from(v.len()).unwrap_or(u64::MAX));
            if e < off {
                break;
            }
            affected.push(*k);
            start = start.min(*k);
            stop = stop.max(e);
        }
        let new_len = usize::try_from(stop - start).unwrap_or(usize::MAX);
        let old_len: usize = affected
            .iter()
            .filter_map(|k| self.segs.get(k))
            .map(Vec::len)
            .sum();
        let growth = new_len.saturating_sub(old_len);
        let new_count = self.segs.len() + 1 - affected.len();
        if growth > headroom || new_count > max_segs {
            return false;
        }
        let mut merged = vec![0u8; new_len];
        let rel = usize::try_from(off - start).unwrap_or(0);
        if let Some(dst) = merged.get_mut(rel..rel.saturating_add(data.len())) {
            dst.copy_from_slice(data);
        }
        for k in &affected {
            if let Some(v) = self.segs.remove(k) {
                let r = usize::try_from(k - start).unwrap_or(0);
                if let Some(dst) = merged.get_mut(r..r.saturating_add(v.len())) {
                    dst.copy_from_slice(&v);
                }
            }
        }
        self.bytes = self.bytes - old_len + new_len;
        self.segs.insert(start, merged);
        true
    }

    /// Removes and returns the bytes contiguous from `off`, discarding anything below `off`.
    pub(crate) fn take_from(&mut self, off: u64) -> Option<Vec<u8>> {
        loop {
            let (&k, v) = self.segs.iter().next()?;
            let e = k.saturating_add(u64::try_from(v.len()).unwrap_or(u64::MAX));
            if k > off {
                return None;
            }
            let v = self.segs.remove(&k)?;
            self.bytes = self.bytes.saturating_sub(v.len());
            if e <= off {
                continue;
            }
            let skip = usize::try_from(off - k).unwrap_or(0);
            return Some(v.get(skip..).unwrap_or(&[]).to_vec());
        }
    }

    /// Drops everything.
    pub(crate) fn clear(&mut self) {
        self.segs.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_and_first_wins() {
        let mut r = Reassembler::default();
        assert!(r.insert(10, b"abc", 8, 100));
        assert!(r.insert(20, b"xyz", 8, 100));
        assert_eq!(r.len(), 2);
        assert!(r.insert(12, b"QQQQQQQQ", 8, 100));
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
        assert!(r.insert(0, b"a", 2, 10));
        assert!(r.insert(5, b"b", 2, 10));
        assert!(!r.insert(9, b"c", 2, 10));
        assert!(!r.insert(20, &[0; 20], 8, 10));
        assert!(r.insert(1, b"x", 2, 10));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn take_skips_stale() {
        let mut r = Reassembler::default();
        assert!(r.insert(0, b"abcdef", 4, 100));
        assert_eq!(r.take_from(4).expect("tail"), b"ef");
        assert!(r.insert(10, b"zz", 4, 100));
        assert_eq!(r.take_from(20), None);
        assert!(r.is_empty());
    }
}
