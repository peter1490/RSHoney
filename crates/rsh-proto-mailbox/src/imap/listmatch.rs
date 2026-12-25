//! LIST wildcard matching (RFC 3501 §6.3.8) in time bounded by the pattern and the name.
//!
//! Patterns and names come from the client, so the cost of a match must not grow faster
//! than the pattern length times the name length over 64. Runs of wildcards are collapsed,
//! a name with fewer bytes than the pattern has literals is refused at once, and each byte
//! of the pattern moves a bit set of name positions in one pass.

/// A LIST pattern, ready to be matched against many names.
pub(super) struct Pattern {
    /// The pattern with runs of wildcards collapsed: `*` next to any wildcard is one `*`,
    /// `%%` is one `%`.
    bytes: Vec<u8>,
    /// Bytes which are not wildcards: a shorter name cannot match.
    literals: usize,
}

impl Pattern {
    pub(super) fn new(pattern: &[u8]) -> Self {
        let mut bytes: Vec<u8> = Vec::with_capacity(pattern.len().min(4096));
        let mut literals = 0;
        for &c in pattern {
            let wild = c == b'*' || c == b'%';
            match bytes.last_mut() {
                Some(last) if wild && (*last == b'*' || *last == b'%') => {
                    if c == b'*' {
                        *last = b'*';
                    }
                }
                _ => {
                    literals += usize::from(!wild);
                    bytes.push(c);
                }
            }
        }
        Self { bytes, literals }
    }

    /// The length after collapsing.
    pub(super) fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// A mailbox name prepared for matching: for each byte it holds, the positions holding it.
pub(super) struct Name {
    len: usize,
    /// Words of a bit set over the positions `0..=len`.
    words: usize,
    /// Which row of `rows` belongs to each byte value; row 0 is empty.
    row: [u16; 256],
    rows: Vec<u64>,
    /// Positions which hold a byte other than the hierarchy delimiter.
    passable: Vec<u64>,
    /// Bytes at positions below this are matched without regard to case.
    fold: usize,
}

impl Name {
    /// `name` with the hierarchy delimiter `delim`; an `INBOX` which leads it is matched
    /// without regard to case (RFC 3501 §5.1), wherever the pattern's wildcards put its
    /// letters.
    pub(super) fn new(name: &[u8], delim: u8) -> Self {
        let inbox = name
            .get(..5)
            .is_some_and(|h| h.eq_ignore_ascii_case(b"INBOX"))
            && name.get(5).is_none_or(|&c| c == delim);
        let len = name.len();
        let words = len / 64 + 1;
        let mut row = [0u16; 256];
        let mut rows = vec![0u64; words];
        let mut passable = vec![0u64; words];
        for (j, &b) in name.iter().enumerate() {
            let slot = &mut row[usize::from(b)];
            if *slot == 0 {
                *slot = u16::try_from(rows.len() / words).unwrap_or(0);
                rows.resize(rows.len() + words, 0);
            }
            let at = usize::from(*slot) * words + j / 64;
            if let Some(w) = rows.get_mut(at) {
                *w |= 1 << (j % 64);
            }
            if b != delim
                && let Some(w) = passable.get_mut(j / 64)
            {
                *w |= 1 << (j % 64);
            }
        }
        Self {
            len,
            words,
            row,
            rows,
            passable,
            fold: if inbox { 5 } else { 0 },
        }
    }

    fn positions(&self, byte: u8) -> &[u64] {
        let at = usize::from(self.row[usize::from(byte)]) * self.words;
        self.rows.get(at..at + self.words).unwrap_or(&[])
    }

    /// Whether the whole name matches `pattern`.
    pub(super) fn matches(&self, pattern: &Pattern) -> bool {
        if pattern.literals > self.len {
            return false;
        }
        // Bit `j`: the pattern so far matches the first `j` bytes of the name.
        let mut state = vec![0u64; self.words];
        if let Some(first) = state.first_mut() {
            *first = 1;
        }
        for &c in &pattern.bytes {
            match c {
                b'*' => self.any_tail(&mut state),
                b'%' => self.within_level(&mut state),
                _ => self.literal(&mut state, c),
            }
            if state.iter().all(|&w| w == 0) {
                return false;
            }
        }
        state
            .get(self.len / 64)
            .is_some_and(|w| w & (1 << (self.len % 64)) != 0)
    }

    /// `*`: every position from the first one reached.
    fn any_tail(&self, state: &mut [u64]) {
        let mut reached = false;
        for w in state.iter_mut() {
            if reached {
                *w = u64::MAX;
            } else if *w != 0 {
                *w = !((*w & w.wrapping_neg()) - 1);
                reached = true;
            }
        }
        self.clip(state);
    }

    /// `%`: every position reachable without consuming a delimiter. Adding the reached
    /// positions to the set of passable ones carries through each run up to its end.
    fn within_level(&self, state: &mut [u64]) {
        let mut carry = 0;
        for (w, &pass) in state.iter_mut().zip(&self.passable) {
            let (sum, a) = pass.overflowing_add(*w & pass);
            let (sum, b) = sum.overflowing_add(carry);
            carry = u64::from(a | b);
            *w |= sum ^ pass;
        }
        self.clip(state);
    }

    fn literal(&self, state: &mut [u64], c: u8) {
        let exact = self.positions(c);
        let other = if c.is_ascii_lowercase() {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        };
        let folded = self.positions(other);
        let mut shifted_out = 0;
        for (i, w) in state.iter_mut().enumerate() {
            let mut here = exact.get(i).copied().unwrap_or(0);
            // Only the first word holds the positions of a leading INBOX.
            if i == 0 && self.fold > 0 && other != c {
                here |= folded.first().copied().unwrap_or(0) & ((1 << self.fold) - 1);
            }
            let taken = *w & here;
            *w = (taken << 1) | shifted_out;
            shifted_out = taken >> 63;
        }
        self.clip(state);
    }

    /// Drops positions behind the end of the name.
    fn clip(&self, state: &mut [u64]) {
        if let Some(last) = state.get_mut(self.len / 64) {
            *last &= u64::MAX >> (63 - self.len % 64);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn matches(pattern: &[u8], name: &[u8], delim: u8) -> bool {
        Name::new(name, delim).matches(&Pattern::new(pattern))
    }

    /// The definition, by trying every way: the reference for the bit sets.
    fn by_definition(pattern: &[u8], name: &[u8], delim: u8, at: usize, fold: usize) -> bool {
        match pattern.split_first() {
            None => at == name.len(),
            Some((&b'*', rest)) => {
                (at..=name.len()).any(|k| by_definition(rest, name, delim, k, fold))
            }
            Some((&b'%', rest)) => (at..=name.len())
                .take_while(|&k| k == at || name.get(k - 1) != Some(&delim))
                .any(|k| by_definition(rest, name, delim, k, fold)),
            Some((&c, rest)) => {
                name.get(at)
                    .is_some_and(|&x| x == c || (at < fold && x.eq_ignore_ascii_case(&c)))
                    && by_definition(rest, name, delim, at + 1, fold)
            }
        }
    }

    #[test]
    fn wildcards() {
        assert!(matches(b"*", b"Archive/2025", b'/'));
        assert!(matches(b"%", b"Archive", b'/'));
        assert!(!matches(b"%", b"Archive/2025", b'/'));
        assert!(matches(b"Archive/%", b"Archive/2025", b'/'));
        assert!(matches(b"A*5", b"Archive/2025", b'/'));
        assert!(!matches(b"A%5", b"Archive/2025", b'/'));
        assert!(matches(b"INBOX", b"INBOX", b'/'));
        assert!(matches(b"in%", b"INBOX", b'/'));
        assert!(matches(b"*box/a", b"INBOX/a", b'/'));
        assert!(!matches(b"inboxes", b"Inboxes", b'/'));
        assert!(!matches(b"", b"INBOX", b'/'));
        assert!(matches(b"", b"", b'/'));
        assert!(matches(b"%/%", b"a/b", b'/'));
        assert!(matches(&[b'*'; 1000], b"x", b'/'));
        assert!(matches(&[b'%'; 1000], b"x", b'/'));
        assert!(!matches(&[b'%'; 1000], b"x/y", b'/'));
        assert_eq!(Pattern::new(b"a%%%*%b%%c**").bytes, b"a*b%c*");
    }

    /// Names longer than one word of the bit set.
    #[test]
    fn long_names() {
        let mut name = vec![b'a'; 200];
        name.push(b'/');
        name.extend(vec![b'b'; 60]);
        assert!(matches(b"a%/b%", &name, b'/'));
        assert!(matches(b"%/%", &name, b'/'));
        assert!(!matches(b"%b", &name, b'/'));
        assert!(matches(b"*b", &name, b'/'));
        assert!(matches(b"a*/*bbbb", &name, b'/'));
        assert!(!matches(b"a*/a*", &name, b'/'));
        let mut pattern = name.clone();
        assert!(matches(&pattern, &name, b'/'));
        pattern.push(b'b');
        assert!(!matches(&pattern, &name, b'/'));
    }

    proptest! {
        #[test]
        fn as_defined(
            pattern in proptest::collection::vec(proptest::sample::select(b"*%/iInbox.a".to_vec()), 0..9),
            name in proptest::collection::vec(proptest::sample::select(b"/iInNbBoxX.a".to_vec()), 0..9),
        ) {
            let inbox = name.len() >= 5
                && name[..5].eq_ignore_ascii_case(b"INBOX")
                && name.get(5).is_none_or(|&c| c == b'/');
            let fold = if inbox { 5 } else { 0 };
            prop_assert_eq!(
                matches(&pattern, &name, b'/'),
                by_definition(&pattern, &name, b'/', 0, fold)
            );
        }

        #[test]
        fn long_as_defined(
            head in 60usize..70,
            pattern in proptest::collection::vec(proptest::sample::select(b"*%/ab".to_vec()), 0..6),
            tail in proptest::collection::vec(proptest::sample::select(b"/ab".to_vec()), 0..8),
        ) {
            let mut name = vec![b'a'; head];
            name.extend(&tail);
            let mut p = vec![b'a'; head.saturating_sub(2)];
            p.extend(&pattern);
            prop_assert_eq!(matches(&p, &name, b'/'), by_definition(&p, &name, b'/', 0, 0));
        }
    }
}
