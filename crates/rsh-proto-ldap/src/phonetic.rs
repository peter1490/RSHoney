//! Approximate matching by sound, word by word, as OpenLDAP 2.6 does it for `~=` on text
//! attributes: each word of the value and of the assertion is reduced to a Metaphone code of
//! at most four characters, and the assertion's words must all be found, in order, among the
//! value's. Selected by [`crate::eval::ApproxAlgorithm::MetaphoneWords`].
//!
//! Only the leading run of ASCII letters of a word is coded, so `jsmith1` sounds like
//! `jsmith`, and every word that starts with a digit sounds like every other one.

/// Longest code of one word.
const CODE: usize = 4;
/// Letters of a word that are looked at.
const LETTERS: usize = 31;
/// Padding before and after the letters, so that the rules may look around them.
const PAD: usize = 4;

/// Whether `x` ends the letters of a word: anything that is not an ASCII letter.
fn ends_word(x: u8) -> bool {
    !x.is_ascii_alphabetic()
}

fn class(x: u8) -> u8 {
    // A  B  C  D  E  F  G  H  I  J  K  L  M  N  O  P  Q  R  S  T  U  V  W  X  Y  Z
    const CODES: [u8; 26] = [
        1, 16, 4, 16, 9, 2, 4, 16, 9, 2, 0, 2, 2, 2, 1, 4, 0, 2, 4, 4, 1, 0, 0, 0, 8, 0,
    ];
    x.checked_sub(b'A')
        .and_then(|i| CODES.get(usize::from(i)).copied())
        .unwrap_or(0)
}

fn vowel(x: u8) -> bool {
    class(x) & 1 != 0
}

/// F J L M N R: kept as they are.
fn same(x: u8) -> bool {
    class(x) & 2 != 0
}

/// C G P S T: an H after one of these is silent.
fn varson(x: u8) -> bool {
    class(x) & 4 != 0
}

/// E I Y.
fn front(x: u8) -> bool {
    class(x) & 8 != 0
}

/// B D H: no F from a GH two letters after one of these.
fn no_ghf(x: u8) -> bool {
    class(x) & 16 != 0
}

/// The code of the word that `word` starts with (C. Gazette Metaphone as slapd carries it).
pub(crate) fn code(word: &[u8]) -> Vec<u8> {
    let mut t = [0u8; PAD + LETTERS + PAD];
    let mut end = PAD;
    for &b in word {
        if ends_word(b) || end >= PAD + LETTERS {
            break;
        }
        if let Some(slot) = t.get_mut(end) {
            *slot = b.to_ascii_uppercase();
        }
        end += 1;
    }
    let mut out = Vec::with_capacity(CODE + 1);
    if end == PAD {
        return out;
    }
    let at = |t: &[u8], i: usize| t.get(i).copied().unwrap_or(0);
    // PN, KN, GN, AE, WR, WH and X at the start.
    let mut start = PAD;
    let drop_first = |t: &mut [u8], start: &mut usize| {
        if let Some(slot) = t.get_mut(*start) {
            *slot = 0;
        }
        *start += 1;
    };
    let second = at(&t, PAD + 1);
    match at(&t, PAD) {
        b'P' | b'K' | b'G' if second == b'N' => drop_first(&mut t, &mut start),
        b'A' if second == b'E' => drop_first(&mut t, &mut start),
        b'W' if second == b'R' => drop_first(&mut t, &mut start),
        b'W' if second == b'H' => {
            if let Some(slot) = t.get_mut(PAD + 1) {
                *slot = b'W';
            }
            drop_first(&mut t, &mut start);
        }
        b'X' => {
            if let Some(slot) = t.get_mut(PAD) {
                *slot = b'S';
            }
        }
        _ => {}
    }
    let mut ks = false;
    let mut n = start;
    while n <= end && out.len() < CODE {
        let c = at(&t, n);
        let prev = at(&t, n.wrapping_sub(1));
        let next = at(&t, n + 1);
        let after = at(&t, n + 2);
        if ks {
            ks = false;
            out.push(b'S');
        } else if prev == c && c != b'C' {
            // A doubled letter sounds once.
        } else if same(c) || (n == start && vowel(c)) {
            out.push(c);
        } else {
            match c {
                // Silent except as the last letter, and then not after M.
                b'B' if n + 1 == end && prev != b'M' => out.push(c),
                b'C' if prev != b'S' || !front(next) => {
                    out.push(if next == b'I' && after == b'A' {
                        b'X'
                    } else if front(next) {
                        b'S'
                    } else if next == b'H' {
                        if (n == start && !vowel(after)) || prev == b'S' {
                            b'K'
                        } else {
                            b'X'
                        }
                    } else {
                        b'K'
                    });
                }
                b'D' => out.push(if next == b'G' && front(after) {
                    b'J'
                } else {
                    b'T'
                }),
                b'G' => {
                    let heard = (next != b'J' || vowel(after))
                        && (next != b'N'
                            || (n + 1 < end && (after != b'E' || at(&t, n + 3) != b'D')))
                        && (prev != b'D' || !front(next));
                    if heard {
                        out.push(if front(next) && after != b'G' {
                            b'G'
                        } else {
                            b'K'
                        });
                    } else if next == b'H'
                        && !no_ghf(at(&t, n.wrapping_sub(3)))
                        && at(&t, n.wrapping_sub(4)) != b'H'
                    {
                        out.push(b'F');
                    }
                }
                b'H' if !varson(prev) && (!vowel(prev) || vowel(next)) => out.push(b'H'),
                b'K' if prev != b'C' => out.push(b'K'),
                b'P' => out.push(if next == b'H' { b'F' } else { b'P' }),
                b'Q' => out.push(b'K'),
                b'S' => out.push(
                    if next == b'H' || (next == b'I' && (after == b'O' || after == b'A')) {
                        b'X'
                    } else {
                        b'S'
                    },
                ),
                b'T' => {
                    if next == b'I' && (after == b'O' || after == b'A') {
                        out.push(b'X');
                    } else if next == b'H' {
                        out.push(b'0');
                    } else if next != b'C' || after != b'H' {
                        out.push(b'T');
                    }
                }
                b'V' => out.push(b'F'),
                b'W' | b'Y' if vowel(next) => out.push(c),
                b'X' => {
                    if n == start {
                        out.push(b'S');
                    } else {
                        out.push(b'K');
                        ks = true;
                    }
                }
                b'Z' => out.push(b'S'),
                _ => {}
            }
        }
        n += 1;
    }
    out.truncate(CODE);
    out
}

/// The codes of the words of `text`, split at single spaces.
pub(crate) fn words(text: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    text.split(|b| *b == b' ').map(code)
}

/// The codes of the words of an assertion, the empty ones left out.
pub(crate) fn asserted(text: &[u8]) -> Vec<Vec<u8>> {
    text.split(|b| *b == b' ')
        .filter(|w| !w.is_empty())
        .map(code)
        .collect()
}

/// Whether the codes of the asserted words are all found, in order, among the codes of a
/// value's words. An assertion without words matches nothing.
pub(crate) fn matches(value_codes: &[Vec<u8>], asserted: &[Vec<u8>]) -> bool {
    let mut next = 0usize;
    for wanted in asserted {
        let found = value_codes
            .iter()
            .enumerate()
            .skip(next)
            .find(|(_, v)| *v == wanted);
        match found {
            Some((i, _)) => next = i + 1,
            None => return false,
        }
    }
    next > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn c(w: &str) -> String {
        String::from_utf8(code(w.as_bytes())).unwrap()
    }

    #[test]
    fn codes() {
        assert_eq!(c("Smith"), "SM0");
        assert_eq!(c("smyth"), "SM0");
        assert_eq!(c("Schmidt"), "SKMT");
        assert_eq!(c("jsmith1"), "JSM0");
        assert_eq!(c("123"), "");
        assert_eq!(c(""), "");
    }

    #[test]
    fn words_match_in_order() {
        let v: Vec<Vec<u8>> = words(b"John Smith").collect();
        assert!(matches(&v, &asserted(b"Jon Smyth")));
        assert!(matches(&v, &asserted(b"smith")));
        assert!(!matches(&v, &asserted(b"Smith John")));
        assert!(!matches(&v, &asserted(b"")));
        assert!(!matches(&v, &asserted(b"   ")));
    }

    proptest! {
        #[test]
        fn any_bytes_code_to_at_most_four(word in proptest::collection::vec(any::<u8>(), 0..80)) {
            prop_assert!(code(&word).len() <= CODE);
        }
    }
}
