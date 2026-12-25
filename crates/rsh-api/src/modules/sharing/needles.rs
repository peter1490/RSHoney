//! The protected names, arranged for looking them up: in a text (whole), and at the edges of
//! a value (a name cut in two between two values).
//!
//! The names are sorted once, when the filter is built. At a place of a text the names that
//! start there are narrowed one byte at a time by binary searches, and so are the questions
//! about the ends of a value: the work grows with the logarithm of the number of names, not
//! with their number, whatever the text.

use std::ops::Range;

/// The names of a filter, lower-cased (ASCII).
#[derive(Debug, Default)]
pub(super) struct Needles {
    /// In byte order, each once.
    sorted: Vec<Vec<u8>>,
    /// Each name read backwards, in byte order.
    reversed: Vec<Vec<u8>>,
    /// Where the names that start with each byte stand in `sorted`.
    starting: Vec<Range<usize>>,
    /// Bytes a name ends with.
    last: Vec<bool>,
    longest: usize,
}

#[cfg(test)]
thread_local! {
    /// Names compared with a text while matching, counted by the tests.
    static LOOKED_AT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One name compared with a text.
fn looked_at() {
    #[cfg(test)]
    LOOKED_AT.with(|n| n.set(n.get().saturating_add(1)));
}

fn marked(bytes: impl Iterator<Item = u8>) -> Vec<bool> {
    let mut out = vec![false; 256];
    for b in bytes {
        if let Some(slot) = out.get_mut(usize::from(b)) {
            *slot = true;
        }
    }
    out
}

impl Needles {
    /// Over `names`, which are lower-cased and at least two bytes long (shorter ones are left
    /// out).
    pub(super) fn new(names: Vec<Vec<u8>>) -> Self {
        let mut sorted: Vec<Vec<u8>> = names.into_iter().filter(|n| n.len() >= 2).collect();
        sorted.sort();
        sorted.dedup();
        let mut reversed: Vec<Vec<u8>> = sorted
            .iter()
            .map(|n| n.iter().rev().copied().collect())
            .collect();
        reversed.sort();
        let mut starting = vec![0..0; 256];
        for (i, n) in sorted.iter().enumerate() {
            if let Some(slot) = n.first().and_then(|b| starting.get_mut(usize::from(*b))) {
                if slot.end == 0 {
                    slot.start = i;
                }
                slot.end = i.saturating_add(1);
            }
        }
        let last = marked(sorted.iter().filter_map(|n| n.last().copied()));
        let longest = sorted.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            sorted,
            reversed,
            starting,
            last,
            longest,
        }
    }

    /// Whether there is no name.
    pub(super) fn is_empty(&self) -> bool {
        self.sorted.is_empty()
    }

    /// The names, in byte order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.sorted.iter().map(Vec::as_slice)
    }

    /// Length of the longest name.
    pub(super) fn longest(&self) -> usize {
        self.longest
    }

    /// Whether `word` (lower case) is one of the names.
    pub(super) fn contains(&self, word: &[u8]) -> bool {
        self.sorted
            .binary_search_by(|n| n.as_slice().cmp(word))
            .is_ok()
    }

    /// Every place a name stands in `text`, whatever its case there: the longest name at each
    /// place, the next place looked at being after it (as `rsh_publish::spellings`).
    pub(super) fn spans(&self, text: &str) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        if self.is_empty() {
            return out;
        }
        let lower = text.to_ascii_lowercase().into_bytes();
        let mut i = 0usize;
        while let Some(rest) = lower.get(i..).filter(|r| !r.is_empty()) {
            match self.longest_at(rest) {
                Some(len) => {
                    let end = i.saturating_add(len);
                    out.push(i..end);
                    i = end;
                }
                None => i = i.saturating_add(1),
            }
        }
        out
    }

    /// The names that start with the first byte of `text`, in byte order.
    fn starting_with(&self, text: &[u8]) -> &[Vec<u8>] {
        text.first()
            .and_then(|b| self.starting.get(usize::from(*b)))
            .and_then(|range| self.sorted.get(range.clone()))
            .unwrap_or_default()
    }

    /// Length of the longest name `text` starts with. The names that start with what has been
    /// read of `text` stand together, and each further byte narrows them.
    fn longest_at(&self, text: &[u8]) -> Option<usize> {
        let mut names = self.starting_with(text);
        let mut found = None;
        let mut read = 1usize;
        while let Some(first) = names.first() {
            // A name that ends here sorts before the longer ones.
            if first.len() == read {
                found = Some(read);
            }
            let Some(&next) = text.get(read) else {
                break;
            };
            let from = names.partition_point(|n| {
                looked_at();
                n.get(read).copied() < Some(next)
            });
            let rest = names.get(from..).unwrap_or_default();
            let to = rest.partition_point(|n| {
                looked_at();
                n.get(read) == Some(&next)
            });
            names = rest.get(..to).unwrap_or_default();
            read = read.saturating_add(1);
        }
        found
    }

    /// Whether `piece` (lower case) starts a longer name.
    pub(super) fn starts_a_name(&self, piece: &[u8]) -> bool {
        !self.starting_with(piece).is_empty() && longer_with_prefix(&self.sorted, piece)
    }

    /// Whether `piece` (lower case) ends a longer name.
    pub(super) fn ends_a_name(&self, piece: &[u8]) -> bool {
        piece
            .last()
            .is_some_and(|b| self.last.get(usize::from(*b)) == Some(&true))
            && {
                let back: Vec<u8> = piece.iter().rev().copied().collect();
                longer_with_prefix(&self.reversed, &back)
            }
    }
}

/// Whether `sorted` holds a word longer than `prefix` that starts with it. The words that
/// start with `prefix` follow it in byte order, the shortest of them (`prefix` itself) first.
fn longer_with_prefix(sorted: &[Vec<u8>], prefix: &[u8]) -> bool {
    let after = sorted.partition_point(|n| n.as_slice() <= prefix);
    sorted.get(after).is_some_and(|n| n.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn needles(names: &[&str]) -> Needles {
        Needles::new(names.iter().map(|n| n.as_bytes().to_vec()).collect())
    }

    #[test]
    fn finds_names_and_their_edges() {
        let n = needles(&["fs-paris-01", "vpn.decoy.example", "db1", "fs"]);
        assert_eq!(n.spans("x FS-Paris-01 y db1"), vec![2..13, 16..19]);
        assert_eq!(n.longest(), 17);
        assert!(n.contains(b"db1") && !n.contains(b"db") && !n.contains(b"db12"));
        for start in ["f", "fs-par", "vpn", "d", "db"] {
            assert!(n.starts_a_name(start.as_bytes()), "{start}");
        }
        for not in ["", "fs-paris-01", "vpn.decoy.example", "x", "s-par", "db1"] {
            assert!(!n.starts_a_name(not.as_bytes()), "{not}");
        }
        for end in ["1", "is-01", "decoy.example", "b1"] {
            assert!(n.ends_a_name(end.as_bytes()), "{end}");
        }
        for not in ["", "fs-paris-01", "x", "fs-par", "db1"] {
            assert!(!n.ends_a_name(not.as_bytes()), "{not}");
        }
        assert!(needles(&["a"]).is_empty());
        // The longest name at a place, also past a shorter one that is a start of it.
        let n = needles(&["ab", "abcd", "abcde", "bc"]);
        assert_eq!(n.spans("abcdx abcde abc"), vec![0..4, 6..11, 12..14]);
    }

    /// Decoy and host names share their first letters, and an attacker chooses the text: the
    /// work is counted in names compared, not in time.
    #[test]
    fn matching_does_not_cost_more_name_by_name() {
        let n = Needles::new(
            (0..3000)
                .flat_map(|i| [format!("srv-{i:05}"), format!("dcy_01jg4x{i:016}")])
                .map(String::into_bytes)
                .collect(),
        );
        // What starts like many names, or like one of them up to its last byte, and is none.
        for piece in ["s", "d", "srv-0", "dcy_01jg4x000000000000000_"] {
            let text = piece.repeat(20_000 / piece.len());
            LOOKED_AT.set(0);
            assert!(n.spans(&text).is_empty(), "{piece}");
            let looked = LOOKED_AT.get();
            assert!(
                looked <= 64 * text.len(),
                "{piece}: {looked} names compared for {} bytes",
                text.len()
            );
        }
        assert_eq!(n.spans("x srv-00017."), vec![2..11]);
    }

    proptest! {
        #[test]
        fn finds_what_the_publisher_finds(
            mut names in proptest::collection::vec("[ab.-]{2,6}", 0..12),
            text in "[abAB.\\- é]{0,40}",
        ) {
            // The publisher takes them longest first.
            names.sort_by(|x, y| y.len().cmp(&x.len()).then_with(|| x.cmp(y)));
            names.dedup();
            let n = Needles::new(names.iter().map(|x| x.as_bytes().to_vec()).collect());
            prop_assert_eq!(
                n.spans(&text),
                rsh_publish::spellings::needle_spans(&text, &names)
            );
        }

        #[test]
        fn edges_are_those_of_the_names(
            names in proptest::collection::vec("[ab]{3,6}", 0..6),
            piece in "[ab]{0,7}",
        ) {
            let n = Needles::new(names.iter().map(|x| x.as_bytes().to_vec()).collect());
            let starts = names.iter().any(|x| x.len() > piece.len() && x.starts_with(&piece));
            let ends = names.iter().any(|x| x.len() > piece.len() && x.ends_with(&piece));
            prop_assert_eq!(n.starts_a_name(piece.as_bytes()), starts && !piece.is_empty());
            prop_assert_eq!(n.ends_a_name(piece.as_bytes()), ends && !piece.is_empty());
        }
    }
}
