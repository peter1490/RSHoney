//! What a text holds that only another reading of it shows: base64 broken into lines or in the
//! URL alphabet, gzip bodies, UTF-16, punycode, capitals of other alphabets and a value cut
//! by blanks or line breaks.

use std::io::Read as _;
use std::ops::Range;

use flate2::bufread::GzDecoder;

use super::{Reading, nul};

/// Most gzip bodies looked for among the characters of one text.
const MAX_GZIP_BODIES: usize = 16;
/// Most blanks at the start of a continuation line.
const MAX_INDENT: usize = 8;
/// Fewest letters of a line that another line continues.
const MIN_WRAPPED: usize = 4;
/// Fewest code units of a stretch of UTF-16, and how many of them are ASCII or Latin-1.
const MIN_WIDE: usize = 3;
const MIN_WIDE_LOW: usize = 2;

/// The two base64 alphabets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Alphabet {
    Standard,
    Url,
}

impl Alphabet {
    pub(super) fn has(self, b: u8) -> bool {
        match self {
            Alphabet::Standard => b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'),
            Alphabet::Url => b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'),
        }
    }
}

/// Where the next run of the alphabet starts when only a line break (and the indent of a
/// continuation line) stands between it and a run that ends at `end`.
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
pub(super) fn groups(bytes: &[u8], alphabet: Alphabet) -> Vec<Vec<Range<usize>>> {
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
                Some(next) if end.saturating_sub(start) >= MIN_WRAPPED => start = next,
                _ => break,
            }
        }
        out.push(group);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------------------------

/// A gzip body that expands past the bound.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLarge;

/// When `bytes` start with a gzip member: its content (as far as it reads, for a member cut
/// short or damaged) and how many of `bytes` it takes.
pub(super) fn inflate(bytes: &[u8], most: usize) -> Option<Result<(Vec<u8>, usize), TooLarge>> {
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
                if content.len() > most {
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
    /// `\xNN`, `\u00NN` and `\\`; other characters are themselves.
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

/// The bytes `text` writes from `from`, at most `most`, each with where it ends in the text.
fn written(text: &str, from: usize, how: Written, most: usize) -> (Vec<u8>, Vec<usize>) {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut ends = Vec::new();
    let mut at = from;
    while at < bytes.len() && out.len() < most {
        let Some(c) = text.get(at..).and_then(|t| t.chars().next()) else {
            break;
        };
        let escaped = match how {
            Written::Backslash if c == '\\' => match bytes.get(at.saturating_add(1)) {
                Some(b'\\') => Some((b'\\', 2)),
                Some(b'x') => digit_pair(bytes, at.saturating_add(2)).map(|b| (b, 4)),
                Some(b'u')
                    if bytes.get(at.saturating_add(2)..at.saturating_add(4)) == Some(b"00") =>
                {
                    digit_pair(bytes, at.saturating_add(4)).map(|b| (b, 6))
                }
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

/// Where a gzip body stands among the characters of a text, and its content.
pub(super) type Body = (Range<usize>, Result<Vec<u8>, TooLarge>);

/// The gzip bodies `text` holds as characters, raw or escaped.
pub(super) fn gzip_bodies(text: &str, most: usize) -> Vec<Body> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for (magic, how) in [
        ("\\x1f\\x8b", Written::Backslash),
        ("\\u001f\\u008b", Written::Backslash),
        ("%1f%8b", Written::Percent),
        ("\u{1f}\u{8b}", Written::Characters),
    ] {
        let mut past = 0usize;
        for (start, _) in lower.match_indices(magic).take(MAX_GZIP_BODIES) {
            if start < past {
                continue;
            }
            // A compressed member is not much larger than what it holds.
            let (bytes, ends) = written(text, start, how, most.saturating_add(1024));
            let Some(inflated) = inflate(&bytes, most) else {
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

// ---------------------------------------------------------------------------------------------
// UTF-16
// ---------------------------------------------------------------------------------------------

/// The UTF-16 text `decoded` holds, read at both byte offsets and in both orders: only the
/// stretches that are text, so that what is none costs nothing further.
pub(super) fn wide(decoded: &[u8]) -> Vec<String> {
    if decoded.iter().filter(|b| **b == 0).count() < MIN_WIDE_LOW {
        return Vec::new();
    }
    // Big-endian text at the second offset reads as little-endian at the first.
    [(0, false), (1, false), (0, true)]
        .into_iter()
        .filter_map(|(from, big)| stretches(decoded.get(from..)?, big))
        .collect()
}

/// A code unit that text is written with: printable ASCII, line breaks and tabs, and the
/// letters of the Latin, Greek, Cyrillic, Armenian, Hebrew and Arabic scripts.
fn in_text(unit: u16) -> bool {
    matches!(
        unit,
        0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0x024f | 0x0370..=0x06ff | 0x1e00..=0x206f
    )
}

/// The stretches of text among the code units of `bytes`, a blank after each.
fn stretches(bytes: &[u8], big: bool) -> Option<String> {
    let units = bytes.chunks_exact(2).map(|p| match p {
        [a, b] if big => u16::from_be_bytes([*a, *b]),
        [a, b] => u16::from_le_bytes([*a, *b]),
        _ => 0,
    });
    let mut out = String::new();
    let mut run = Vec::new();
    let mut low = 0usize;
    // A unit no text holds ends the last stretch.
    for unit in units.chain([0]) {
        if in_text(unit) {
            run.push(unit);
            low = low.saturating_add(usize::from(unit < 0x100));
            continue;
        }
        if run.len() >= MIN_WIDE && low >= MIN_WIDE_LOW {
            out.extend(char::decode_utf16(run.iter().copied()).filter_map(Result::ok));
            out.push(' ');
        }
        run.clear();
        low = 0;
    }
    (!out.is_empty()).then_some(out)
}

/// Whether `text` holds a stretch of UTF-16: a NUL after or before each of a few characters,
/// written as NULs or escaped.
fn holds_wide(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    // Characters seen between NULs, one after the other.
    let mut pattern = 0usize;
    let mut after_nul = false;
    while i < bytes.len() {
        if let Some(used) = nul(bytes.get(i..).unwrap_or_default()) {
            pattern = if after_nul {
                0
            } else {
                pattern.saturating_add(1)
            };
            if pattern >= 3 {
                return true;
            }
            after_nul = true;
            i = i.saturating_add(used.max(1));
        } else {
            if !after_nul {
                pattern = 0;
            }
            after_nul = false;
            i = i.saturating_add(1);
        }
    }
    false
}

/// `reading` with every NUL (written or escaped) left out, when it holds UTF-16.
pub(super) fn without_nuls(reading: &Reading) -> Option<Reading> {
    if !holds_wide(&reading.text) {
        return None;
    }
    let bytes = reading.text.as_bytes();
    let mut b = Builder::new(reading);
    let mut i = 0usize;
    while i < bytes.len() {
        match nul(bytes.get(i..).unwrap_or_default()) {
            Some(used) => i = i.saturating_add(used.max(1)),
            None => {
                b.copy(i);
                i = i.saturating_add(1);
            }
        }
    }
    b.finish()
}

// ---------------------------------------------------------------------------------------------
// Punycode, capitals and cut values
// ---------------------------------------------------------------------------------------------

/// Builds a reading from another one.
struct Builder<'a> {
    source: &'a Reading,
    text: Vec<u8>,
    from: Vec<(usize, usize)>,
    changed: bool,
}

impl<'a> Builder<'a> {
    fn new(source: &'a Reading) -> Self {
        Self {
            source,
            text: Vec::new(),
            from: Vec::new(),
            changed: false,
        }
    }

    /// Takes over byte `i` of the source.
    fn copy(&mut self, i: usize) {
        if let Some(b) = self.source.text.as_bytes().get(i) {
            self.text.push(*b);
            self.from.push(self.source.source(i));
        }
    }

    /// Writes `with` for the bytes `range` of the source.
    fn replace(&mut self, range: Range<usize>, with: &str) {
        let start = self.source.source(range.start).0;
        let end = self.source.source(range.end.saturating_sub(1)).1;
        self.text.extend_from_slice(with.as_bytes());
        self.from
            .extend(std::iter::repeat_n((start, end), with.len()));
        self.changed = true;
    }

    fn finish(mut self) -> Option<Reading> {
        self.changed |= self.text.len() != self.source.text.len();
        if !self.changed {
            return None;
        }
        String::from_utf8(self.text).ok().map(|text| Reading {
            text,
            from: Some(self.from),
        })
    }
}

/// The labels of host names in `text`: stretches of letters, digits and hyphens.
fn labels(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut at = 0usize;
    text.split_inclusive(|c: char| !(c.is_alphanumeric() || c == '-'))
        .filter_map(move |piece| {
            let start = at;
            at = at.saturating_add(piece.len());
            let label = piece.trim_end_matches(|c: char| !(c.is_alphanumeric() || c == '-'));
            (!label.is_empty()).then_some((start, label))
        })
}

fn relabel(reading: &Reading, with: impl Fn(&str) -> Option<String>) -> Option<Reading> {
    let mut b = Builder::new(reading);
    let mut at = 0usize;
    for (start, label) in labels(&reading.text) {
        let Some(new) = with(label) else {
            continue;
        };
        for i in at..start {
            b.copy(i);
        }
        at = start.saturating_add(label.len());
        b.replace(start..at, &new);
    }
    for i in at..reading.text.len() {
        b.copy(i);
    }
    b.finish()
}

/// `reading` with its `xn--` labels as the names they stand for.
pub(super) fn punycode_read(reading: &Reading) -> Option<Reading> {
    if !reading.text.to_ascii_lowercase().contains("xn--") {
        return None;
    }
    relabel(reading, |label| {
        let encoded = label
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("xn--"))
            .and_then(|_| label.get(4..))?;
        idna::punycode::decode_to_string(&encoded.to_ascii_lowercase())
    })
}

/// `reading` with its labels of other alphabets as `xn--` labels.
pub(super) fn punycode_written(reading: &Reading) -> Option<Reading> {
    if reading.text.is_ascii() {
        return None;
    }
    relabel(reading, |label| {
        if label.is_ascii() || label.len() > 63 {
            return None;
        }
        idna::punycode::encode_str(&label.to_lowercase()).map(|e| format!("xn--{e}"))
    })
}

/// `reading` in lower case, when it has capitals past ASCII (ASCII ones are matched anyway).
pub(super) fn lowercased(reading: &Reading) -> Option<Reading> {
    if reading.text.is_ascii()
        || !reading
            .text
            .chars()
            .any(|c| !c.is_ascii() && c.is_uppercase())
    {
        return None;
    }
    let mut b = Builder::new(reading);
    let mut i = 0usize;
    for c in reading.text.chars() {
        let end = i.saturating_add(c.len_utf8());
        if !c.is_ascii() && c.is_uppercase() {
            let lower: String = c.to_lowercase().collect();
            b.replace(i..end, &lower);
        } else {
            for k in i..end {
                b.copy(k);
            }
        }
        i = end;
    }
    b.finish()
}

/// `reading` with what cuts a value in two taken out: line breaks (and the soft ones of
/// quoted-printable), and blanks next to a separator of names and addresses.
pub(super) fn joined(reading: &Reading) -> Option<Reading> {
    let bytes = reading.text.as_bytes();
    let blank = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let separator = |b: Option<&u8>| matches!(b, Some(b'.' | b'-' | b'_' | b':' | b'@'));
    if !bytes.iter().any(|b| blank(*b)) {
        return None;
    }
    let mut b = Builder::new(reading);
    let mut i = 0usize;
    while i < bytes.len() {
        let soft = bytes.get(i) == Some(&b'=')
            && matches!(bytes.get(i.saturating_add(1)), Some(b'\r' | b'\n'));
        let start = if soft { i.saturating_add(1) } else { i };
        let mut end = start;
        while bytes.get(end).is_some_and(|c| blank(*c)) {
            end = end.saturating_add(1);
        }
        if end == start {
            b.copy(i);
            i = i.saturating_add(1);
            continue;
        }
        let breaks = bytes
            .get(start..end)
            .is_some_and(|run| run.iter().any(|c| matches!(c, b'\r' | b'\n')));
        let next_to_separator =
            i.checked_sub(1).is_some_and(|p| separator(bytes.get(p))) || separator(bytes.get(end));
        if soft || breaks || next_to_separator {
            i = end;
        } else {
            for k in i..end {
                b.copy(k);
            }
            i = end;
        }
    }
    b.finish()
}
