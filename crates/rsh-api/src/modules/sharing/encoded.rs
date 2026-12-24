//! What a text carries encoded in the ways [`rsh_publish::spellings`] does not read: base64 in
//! the URL alphabet or broken into lines, an encoding inside an encoding, and gzip bodies
//! (decoded, or written as characters in a text that holds bytes).
//!
//! These functions only say what is where; the opsec filter decides what must not leave.
//! Everything is bounded: the depth of encodings, the bytes decoded for one text, the size a
//! gzip body expands to. A filter treats what goes past a bound as protected.

use std::io::Read as _;
use std::ops::Range;

use base64::Engine as _;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use flate2::bufread::GzDecoder;

/// Encodings read inside one another.
pub(super) const DEPTH: usize = 3;
/// Most bytes decoded for one text.
pub(super) const DECODE_BUDGET: usize = 8 << 20;
/// Most bytes one gzip body expands to.
pub(super) const MAX_INFLATED: usize = 1 << 20;
/// Most gzip bodies looked for among the characters of one text.
const MAX_GZIP_BODIES: usize = 16;
/// Fewest letters read as base64, and as hexadecimal digits.
const MIN_BASE64: usize = 8;
const MIN_HEX: usize = 12;
/// Most blanks at the start of a continuation line.
const MAX_INDENT: usize = 8;

const fn config() -> GeneralPurposeConfig {
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
}
const STANDARD: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, config());
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, config());

/// An encoded stretch of a text and what it decodes to.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Stretch {
    pub range: Range<usize>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alphabet {
    Standard,
    Url,
    Hex,
}

impl Alphabet {
    fn has(self, b: u8) -> bool {
        match self {
            Self::Standard => b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'),
            Self::Url => b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'),
            Self::Hex => b.is_ascii_hexdigit(),
        }
    }

    /// Letters that decode to whole bytes together.
    fn quantum(self) -> usize {
        match self {
            Self::Standard | Self::Url => 4,
            Self::Hex => 2,
        }
    }

    fn fewest(self) -> usize {
        match self {
            Self::Standard | Self::Url => MIN_BASE64,
            Self::Hex => MIN_HEX,
        }
    }

    fn decode(self, letters: &[u8]) -> Option<Vec<u8>> {
        // What does not fill a byte at the end says nothing.
        let whole = match self {
            Self::Standard | Self::Url => letters.len() - usize::from(letters.len() % 4 == 1),
            Self::Hex => letters.len() - letters.len() % 2,
        };
        let letters = letters.get(..whole)?;
        match self {
            Self::Standard => STANDARD.decode(letters).ok(),
            Self::Url => URL_SAFE.decode(letters).ok(),
            Self::Hex => hex::decode(letters).ok(),
        }
    }
}

/// Where the next run of the alphabet starts when only a line break stands between it and a run
/// that ends at `end`.
fn continued(bytes: &[u8], alphabet: Alphabet, end: usize) -> Option<usize> {
    let mut i = end;
    let mut broken = false;
    while matches!(bytes.get(i), Some(b'\r' | b'\n')) && i.saturating_sub(end) < 4 {
        broken = true;
        i = i.saturating_add(1);
    }
    let mut indent = 0usize;
    while broken && matches!(bytes.get(i), Some(b' ' | b'\t')) && indent < MAX_INDENT {
        indent = indent.saturating_add(1);
        i = i.saturating_add(1);
    }
    (broken && bytes.get(i).is_some_and(|b| alphabet.has(*b))).then_some(i)
}

/// The runs of one alphabet, those that follow one another over line breaks together.
fn groups(bytes: &[u8], alphabet: Alphabet) -> Vec<Vec<Range<usize>>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes.get(i).is_some_and(|b| alphabet.has(*b)) {
            i = i.saturating_add(1);
            continue;
        }
        let mut group = Vec::new();
        let mut start = i;
        loop {
            let mut end = start;
            while bytes.get(end).is_some_and(|b| alphabet.has(*b)) {
                end = end.saturating_add(1);
            }
            group.push(start..end);
            i = end;
            match continued(bytes, alphabet, end) {
                Some(next) => start = next,
                None => break,
            }
        }
        out.push(group);
    }
    out
}

/// The encoded stretches of `text`.
pub(super) fn stretches(text: &str) -> Vec<Stretch> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for alphabet in [Alphabet::Standard, Alphabet::Url, Alphabet::Hex] {
        for group in groups(bytes, alphabet) {
            // The URL alphabet differs from the standard one only where it has its own letters
            // or the standard one broke the run.
            let own = alphabet != Alphabet::Url
                || group.len() > 1
                || group.first().is_some_and(|r| {
                    bytes
                        .get(r.clone())
                        .is_some_and(|run| run.iter().any(|b| matches!(b, b'-' | b'_')))
                });
            if !own {
                continue;
            }
            // Words before an encoded block join its first line. Reading from each place the
            // alignment differs covers every start: later ones decode to a part of these.
            let mut aligned = [false; 4];
            let mut before = 0usize;
            for (index, run) in group.iter().enumerate() {
                let residue = before % alphabet.quantum();
                before = before.saturating_add(run.len());
                let Some(seen) = aligned.get_mut(residue) else {
                    continue;
                };
                if *seen {
                    continue;
                }
                *seen = true;
                let rest = group.get(index..).unwrap_or_default();
                let letters: Vec<u8> = rest
                    .iter()
                    .filter_map(|r| bytes.get(r.clone()))
                    .flatten()
                    .copied()
                    .collect();
                if letters.len() < alphabet.fewest() {
                    continue;
                }
                let mut end = rest.last().map_or(run.end, |r| r.end);
                // The padding belongs to the block it closes.
                let padding = match (alphabet, letters.len() % 4) {
                    (Alphabet::Hex, _) | (_, 0 | 1) => 0,
                    (_, n) => 4 - n,
                };
                for _ in 0..padding {
                    if bytes.get(end) == Some(&b'=') {
                        end = end.saturating_add(1);
                    }
                }
                if let Some(decoded) = alphabet.decode(&letters) {
                    out.push(Stretch {
                        range: run.start..end,
                        bytes: decoded,
                    });
                }
            }
        }
    }
    out
}

/// A gzip body that expands past [`MAX_INFLATED`].
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLarge;

/// When `bytes` start with a gzip member: its content (as far as it reads, for a member cut
/// short or damaged) and how many of `bytes` it takes.
pub(super) fn inflate(bytes: &[u8]) -> Option<Result<(Vec<u8>, usize), TooLarge>> {
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let mut decoder = GzDecoder::new(bytes);
    let mut content = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                content.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if content.len() > MAX_INFLATED {
                    return Some(Err(TooLarge));
                }
            }
        }
    }
    let taken = bytes.len().saturating_sub(decoder.into_inner().len());
    Some(Ok((content, taken)))
}

/// How a text writes bytes.
#[derive(Clone, Copy)]
enum Written {
    /// `\xNN` and `\\`, as a lossless text of a request does; other characters are themselves.
    Backslash,
    /// `%NN` (and `+` for a blank), as a form body does.
    Percent,
    /// One character a byte.
    Characters,
}

fn digit_pair(bytes: &[u8], at: usize) -> Option<u8> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    let mut out = [0u8; 1];
    hex::decode_to_slice(pair, &mut out).ok()?;
    out.first().copied()
}

/// The bytes `text` writes from `from`, each with where it ends in the text.
fn written(text: &str, from: usize, how: Written) -> (Vec<u8>, Vec<usize>) {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut ends = Vec::new();
    let mut at = from;
    while at < bytes.len() && out.len() < MAX_INFLATED {
        let Some(c) = text.get(at..).and_then(|t| t.chars().next()) else {
            break;
        };
        let escaped = match how {
            Written::Backslash if c == '\\' => match bytes.get(at.saturating_add(1)) {
                Some(b'\\') => Some((b'\\', 2)),
                Some(b'x') => digit_pair(bytes, at.saturating_add(2)).map(|b| (b, 4)),
                _ => None,
            },
            Written::Percent if c == '%' => digit_pair(bytes, at.saturating_add(1)).map(|b| (b, 3)),
            Written::Percent if c == '+' => Some((b' ', 1)),
            _ => None,
        };
        let (byte, used) = match escaped {
            Some(x) => x,
            None => match u8::try_from(u32::from(c)) {
                Ok(b) => (b, c.len_utf8()),
                Err(_) => break,
            },
        };
        at = at.saturating_add(used);
        out.push(byte);
        ends.push(at);
    }
    (out, ends)
}

/// Where a gzip body stands in a text, and its content.
pub(super) type GzipBody = (Range<usize>, Result<Vec<u8>, TooLarge>);

/// The gzip bodies `text` holds as characters, raw or escaped: where each stands and its
/// content ([`TooLarge`] for one that expands too far).
pub(super) fn gzip_bodies(text: &str) -> Vec<GzipBody> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for (magic, how) in [
        ("\\x1f\\x8b", Written::Backslash),
        ("%1f%8b", Written::Percent),
        ("\u{1f}\u{8b}", Written::Characters),
    ] {
        let mut past = 0usize;
        for (start, _) in lower.match_indices(magic).take(MAX_GZIP_BODIES) {
            if start < past {
                continue;
            }
            let (bytes, ends) = written(text, start, how);
            let Some(inflated) = inflate(&bytes) else {
                continue;
            };
            let (content, end) = match inflated {
                Ok((content, taken)) => {
                    let end = taken
                        .checked_sub(1)
                        .and_then(|i| ends.get(i))
                        .copied()
                        .unwrap_or(text.len());
                    (Ok(content), end)
                }
                Err(e) => (Err(e), text.len()),
            };
            past = end;
            out.push((start..end, content));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use proptest::prelude::*;

    use super::*;

    pub(crate) fn gzip(content: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(content).unwrap();
        e.finish().unwrap()
    }

    fn found(text: &str, needle: &[u8]) -> bool {
        stretches(text)
            .iter()
            .any(|s| s.bytes.windows(needle.len()).any(|w| w == needle))
    }

    #[test]
    fn url_alphabet_and_line_broken_base64_are_read() {
        let secret = b"??>fs-paris-01>>?";
        let url = URL_SAFE.encode(secret);
        assert!(url.contains(['-', '_']), "{url}");
        assert!(found(&format!("x={url}"), secret));
        let lines: Vec<String> = STANDARD
            .encode(secret)
            .as_bytes()
            .chunks(5)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        for join in ["\n", "\r\n", "\r\n\t", "\n  "] {
            assert!(found(&lines.join(join), secret), "{join:?}");
            // Words on the line before the block do not put it out of step.
            for words in ["a", "ab", "abc", "abcd", "see below"] {
                let text = format!("{words}\n{}", lines.join(join));
                assert!(found(&text, secret), "{words:?} {join:?}");
            }
        }
    }

    #[test]
    fn a_gzip_body_is_found_in_text_and_bytes() {
        let body = gzip(b"host fs-paris-01 here");
        assert_eq!(
            inflate(&body).unwrap().unwrap(),
            (b"host fs-paris-01 here".to_vec(), body.len())
        );
        let lossless = super::super::ports::lossless_text(&body);
        let text = format!("POST / HTTP/1.1\n\n{lossless} trailing");
        let got = gzip_bodies(&text);
        assert_eq!(got.len(), 1, "{text}");
        assert_eq!(got[0].1.as_deref().unwrap(), b"host fs-paris-01 here");
        assert_eq!(&text[got[0].0.clone()], lossless);
        let percent: String = body.iter().map(|b| format!("%{b:02X}")).collect();
        assert_eq!(gzip_bodies(&percent).len(), 1);
        // Cut short, what reads is still looked at.
        let cut = &body[..body.len() - 6];
        assert!(!inflate(cut).unwrap().unwrap().0.is_empty());
    }

    #[test]
    fn a_body_that_expands_too_far_is_said_so() {
        let bomb = gzip(&vec![0u8; MAX_INFLATED + 1]);
        assert_eq!(inflate(&bomb), Some(Err(TooLarge)));
        assert!(inflate(b"plain").is_none());
    }

    proptest! {
        #[test]
        fn any_text_is_read_without_a_panic(text in any::<String>()) {
            for s in stretches(&text) {
                prop_assert!(text.get(s.range).is_some());
            }
            for (range, _) in gzip_bodies(&text) {
                prop_assert!(text.get(range).is_some());
            }
        }

        #[test]
        fn any_bytes_after_a_gzip_magic_are_read_without_a_panic(
            rest in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut bytes = vec![0x1f, 0x8b];
            bytes.extend(rest);
            let text = super::super::ports::lossless_text(&bytes);
            let _ = inflate(&bytes);
            let _ = gzip_bodies(&text);
        }
    }
}
