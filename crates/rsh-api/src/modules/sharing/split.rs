//! A protected name or decoy address cut in two between two strings of one object or array
//! (`{"a": "host FS-PAR", "b": "IS-01 up"}`, `["198.51.100", "10"]`).
//!
//! Each string is looked at once: the ends and starts of its readings that could be a piece of
//! a name or an address ([`Edges`]). Two strings are then compared by their pieces alone, so
//! that a large document costs no reading of its own for each pair. What is left is an encoded
//! or escaped value cut in the middle of its encoding ([`transformed_across`]), which has to be
//! read joined; the filter does that for strings that stand side by side only.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::ops::Range;

use rsh_publish::spellings::{Reading, address_spans};

use super::needles::Needles;

/// Longest end or start of a value taken as a piece of an address (an address with its
/// prefix, zone and port is shorter).
const MAX_ADDRESS_PIECE: usize = 64;
/// The same for a reverse or literal name (`…​.ip6.arpa`).
const MAX_NAME_PIECE: usize = 100;
/// Between the decoded stretches of a reading (`rsh_publish::spellings`).
const APART: char = '\u{1}';
/// Fewest letters of base64 and of hexadecimal text across a cut that can hold a name.
const BASE64_ACROSS: usize = 10;
const HEX_ACROSS: usize = 14;
/// How far from a cut an escape or a bracket can be cut by it.
const ESCAPE_REACH: usize = 8;

/// The pieces of one string that could be one side of a value cut in two.
#[derive(Debug, Default)]
pub(super) struct Edges {
    /// Ends of the string that start a name: the piece (lower case) and where it starts.
    tails: BTreeSet<(Vec<u8>, usize)>,
    /// Starts of the string that end a name: the piece and where it ends.
    heads: BTreeSet<(Vec<u8>, usize)>,
    /// Ends and starts that could be pieces of an address, and where they start or end.
    tail_runs: BTreeSet<(String, usize)>,
    head_runs: BTreeSet<(String, usize)>,
}

fn address_letter(b: u8) -> bool {
    b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'-' | b'_' | b'x' | b'X' | b'%')
}

/// Whether `run` can be a piece of an address: it has a digit or a colon, or is hexadecimal.
fn address_piece(run: &str) -> bool {
    !run.is_empty()
        && (run.bytes().any(|b| b.is_ascii_digit() || b == b':')
            || run.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn has_digit(run: &str) -> bool {
    run.bytes().any(|b| b.is_ascii_digit() || b == b':')
}

fn word_letter(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_')
}

/// Whether `rest` of a value says nothing more: blanks and punctuation only.
fn nothing_more(rest: &str) -> bool {
    !rest.bytes().any(|b| b.is_ascii_alphanumeric())
}

impl Edges {
    /// The pieces of `value` as `readings` read it, for `names` and, with `addresses`, for
    /// decoy addresses.
    pub(super) fn of(value: &str, readings: &[Reading], names: &Needles, addresses: bool) -> Self {
        let mut out = Self::default();
        for reading in readings {
            // What lies past the last decoded stretch and before the first is a separator.
            let text = reading.text();
            let from = text
                .len()
                .saturating_sub(text.trim_start_matches(APART).len());
            let text = text.trim_matches(APART);
            if text.is_empty() {
                continue;
            }
            // Where `range` of the trimmed text stands in the value, when it reaches the end
            // (`end`) or the start of it.
            let place = |range: Range<usize>, end: bool| -> Option<Range<usize>> {
                let origin = reading
                    .origin(range.start.saturating_add(from)..range.end.saturating_add(from))?;
                let rest = if end {
                    value.get(origin.end..)
                } else {
                    value.get(..origin.start)
                };
                rest.is_some_and(nothing_more).then_some(origin)
            };
            if !names.is_empty() {
                out.name_edges(text, names, &place);
            }
            if addresses {
                out.address_edges(text, &place);
            }
        }
        out
    }

    fn name_edges(
        &mut self,
        text: &str,
        names: &Needles,
        place: &dyn Fn(Range<usize>, bool) -> Option<Range<usize>>,
    ) {
        let lower = text.to_ascii_lowercase().into_bytes();
        let len = lower.len();
        for k in 1..=len.min(names.longest()) {
            let start = len.saturating_sub(k);
            let Some(piece) = lower.get(start..).filter(|_| text.is_char_boundary(start)) else {
                continue;
            };
            if names.starts_a_name(piece)
                && let Some(origin) = place(start..len, true)
            {
                self.tails.insert((piece.to_vec(), origin.start));
            }
        }
        for m in 1..=len.min(names.longest()) {
            let Some(piece) = lower.get(..m).filter(|_| text.is_char_boundary(m)) else {
                continue;
            };
            if names.ends_a_name(piece)
                && let Some(origin) = place(0..m, false)
            {
                self.heads.insert((piece.to_vec(), origin.end));
            }
        }
    }

    fn address_edges(
        &mut self,
        text: &str,
        place: &dyn Fn(Range<usize>, bool) -> Option<Range<usize>>,
    ) {
        let bytes = text.as_bytes();
        let tail = bytes
            .iter()
            .rev()
            .take(MAX_ADDRESS_PIECE)
            .take_while(|b| address_letter(**b))
            .count();
        let start = bytes.len().saturating_sub(tail);
        if let Some(run) = text.get(start..).filter(|r| address_piece(r))
            && let Some(origin) = place(start..bytes.len(), true)
        {
            self.tail_runs.insert((run.to_owned(), origin.start));
        }
        let head = bytes
            .iter()
            .take(MAX_ADDRESS_PIECE)
            .take_while(|b| address_letter(**b))
            .count();
        if let Some(run) = text.get(..head).filter(|r| address_piece(r))
            && let Some(origin) = place(0..head, false)
        {
            self.head_runs.insert((run.to_owned(), origin.end));
        }
        // The rest of a reverse or literal name holds letters no address has.
        let word = bytes
            .iter()
            .take(MAX_NAME_PIECE)
            .take_while(|b| word_letter(**b))
            .count();
        if let Some(run) = text.get(..word)
            && ["arpa", "literal"]
                .iter()
                .any(|w| run.to_ascii_lowercase().contains(w))
            && let Some(origin) = place(0..word, false)
        {
            self.head_runs.insert((run.to_owned(), origin.end));
        }
    }

    /// What `self` (the first) and `next` hold of a name or a decoy address cut in two between
    /// them: pairs of where it starts in the first and where it ends in the second.
    pub(super) fn cut_with(
        &self,
        next: &Edges,
        names: &Needles,
        is_decoy: &dyn Fn(IpAddr) -> bool,
    ) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut joined = Vec::new();
        for (tail, from) in &self.tails {
            for (head, to) in &next.heads {
                for separator in [&b""[..], b"."] {
                    joined.clear();
                    joined.extend_from_slice(tail);
                    joined.extend_from_slice(separator);
                    joined.extend_from_slice(head);
                    if names.contains(&joined) {
                        out.push((*from, *to));
                    }
                }
            }
        }
        for (tail, from) in &self.tail_runs {
            for (head, to) in &next.head_runs {
                if !has_digit(tail) && !has_digit(head) {
                    continue;
                }
                for separator in ["", "."] {
                    let joined = format!("{tail}{separator}{head}");
                    let second = tail.len().saturating_add(separator.len());
                    // Only a declared decoy address: two ordinary numbers side by side are
                    // no address.
                    let crosses = address_spans(&joined, &|address, prefix, _| {
                        prefix == if address.is_ipv4() { 32 } else { 128 } && is_decoy(address)
                    })
                    .iter()
                    .any(|s| s.start < tail.len() && s.end > second);
                    if crosses {
                        out.push((*from, *to));
                    }
                }
            }
        }
        out
    }
}

fn base64_letter(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

/// Whether the cut between `tail` and `head` could be in the middle of an encoding or an
/// escape: a long enough run of base64 or hexadecimal text goes on across it, or an escape,
/// a bracket or a character reference stands next to it.
pub(super) fn transformed_across(tail: &str, head: &str) -> bool {
    let (tail, head) = (tail.as_bytes(), head.as_bytes());
    let near = |b: &u8| {
        matches!(
            b,
            b'%' | b'\\' | b'&' | b'[' | b']' | b'(' | b')' | b'{' | b'}'
        )
    };
    if tail.iter().rev().take(ESCAPE_REACH).any(near) || head.iter().take(ESCAPE_REACH).any(near) {
        return true;
    }
    let before = tail.iter().rev().take_while(|b| base64_letter(**b)).count();
    let after = head.iter().take_while(|b| base64_letter(**b)).count();
    if before == 0 || after == 0 {
        return false;
    }
    let run = || {
        tail.iter()
            .skip(tail.len().saturating_sub(before))
            .chain(head.iter().take(after))
    };
    let len = before.saturating_add(after);
    (len >= HEX_ACROSS && run().all(u8::is_ascii_hexdigit))
        || (len >= BASE64_ACROSS
            && run().any(u8::is_ascii_uppercase)
            && run().any(u8::is_ascii_lowercase))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn edges(value: &str, names: &Needles) -> Edges {
        Edges::of(value, &Reading::read(value).readings, names, true)
    }

    #[test]
    fn pieces_are_those_at_the_ends_of_a_value() {
        let names = Needles::new(vec![b"fs-paris-01".to_vec()]);
        let a = edges("host FS-PAR", &names);
        assert!(a.tails.contains(&(b"fs-par".to_vec(), 5)), "{a:?}");
        // Not a piece in the middle of the value.
        assert!(edges("FS-PAR is up", &names).tails.is_empty());
        let b = edges("IS-01 up", &names);
        assert!(b.heads.contains(&(b"is-01".to_vec(), 5)), "{b:?}");
        assert_eq!(a.cut_with(&b, &names, &|_| false), vec![(5, 5)]);
        assert!(b.cut_with(&a, &names, &|_| false).is_empty());

        let decoy: IpAddr = [198, 51, 100, 10].into();
        let a = edges("see 198[.]51[.]100", &names);
        let b = edges("10 now", &names);
        assert_eq!(a.cut_with(&b, &names, &|x| x == decoy), vec![(4, 2)]);
        assert!(a.cut_with(&b, &names, &|_| false).is_empty());
    }

    #[test]
    fn an_encoding_cut_in_two_is_noticed() {
        assert!(transformed_across("x ZnMtcGFyaX", "MtMDE="));
        assert!(transformed_across("x 66732d7061", "7269732d303120"));
        assert!(transformed_across("x %2", "Dparis"));
        assert!(transformed_across("198[", ".]51"));
        assert!(!transformed_across("hello", " world"));
        assert!(!transformed_across("some", "words"));
        assert!(!transformed_across("", ""));
    }

    proptest! {
        #[test]
        fn any_values_are_compared_without_a_panic(a in any::<String>(), b in any::<String>()) {
            let names = Needles::new(vec![b"fs-paris-01".to_vec(), b"\xc3\xa9t".to_vec()]);
            let (x, y) = (edges(&a, &names), edges(&b, &names));
            for (from, to) in x.cut_with(&y, &names, &|_| true) {
                prop_assert!(from <= a.len() && to <= b.len());
                prop_assert!(a.is_char_boundary(from) && b.is_char_boundary(to));
            }
            let _ = transformed_across(&a, &b);
        }
    }
}
