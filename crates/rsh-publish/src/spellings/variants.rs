//! What a text holds that only another reading of it shows: base64 broken into lines or in the
//! URL alphabet, gzip bodies, UTF-16, punycode, capitals of other alphabets and a value cut
//! by blanks or line breaks.

use std::io::{BufRead, Read as _};
use std::ops::Range;

use flate2::bufread::GzDecoder;

use super::{Reading, nul};

/// Longest label of a host name, in bytes (RFC 1035).
const MAX_LABEL: usize = 63;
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

/// What starts every gzip member read here: the magic number and deflate, the one method
/// defined.
pub(super) const GZIP_START: [u8; 3] = [0x1f, 0x8b, 0x08];

/// A gzip body that expands past the bound.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLarge;

/// Reads the gzip member `input` starts with, as far as it reads (a member may be cut short,
/// damaged or no member at all), and takes from `input` what it read. `Err` when it expands
/// past `most`.
pub(super) fn member<R: BufRead>(input: &mut R, most: usize) -> Result<Vec<u8>, TooLarge> {
    let mut decoder = GzDecoder::new(input);
    let mut content = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) | Err(_) => return Ok(content),
            Ok(n) => {
                content.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if content.len() > most {
                    return Err(TooLarge);
                }
            }
        }
    }
}

/// How a text writes bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Written {
    /// Backslash escapes ([`escaped`]); other characters are themselves.
    Backslash,
    /// `%NN` (and `+` for a blank), as a form body does.
    Percent,
    /// One character a byte.
    Characters,
}

/// How the first byte of a gzip member (`1f`) is written, lower-cased, and how the rest of it
/// is then read. Whether it is a member is for the first three bytes to say, which may be
/// written any way the form allows: JSON writes `\u001f`, U+008B as itself or as `\u008b`,
/// and then `\b`.
const GZIP_MARKS: [(&str, Written); 5] = [
    ("\\x1f", Written::Backslash),
    ("\\u001f", Written::Backslash),
    ("\\u{1f}", Written::Backslash),
    ("%1f", Written::Percent),
    ("\u{1f}", Written::Characters),
];

/// Where `lower` (a text in lower case, which keeps every byte where it is) writes what may be
/// the start of a gzip member, and how: each of them, also the ones that stand inside what
/// another one starts.
pub(super) fn gzip_starts(lower: &str) -> impl Iterator<Item = (usize, Written)> + '_ {
    // A text of characters may also escape some of what follows (a raw U+001F before `\b`).
    let mixed = lower.contains('\\');
    let raw = (mixed.then_some(("\u{1f}", Written::Backslash))).into_iter();
    GZIP_MARKS
        .into_iter()
        .chain(raw)
        .flat_map(move |(mark, how)| lower.match_indices(mark).map(move |(at, _)| (at, how)))
}

fn digit_pair(bytes: &[u8], at: usize) -> Option<u8> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    let mut out = [0u8; 1];
    hex::decode_to_slice(pair, &mut out).ok()?;
    out.first().copied()
}

/// The byte the backslash escape that `s` follows the backslash of stands for, and how many
/// bytes the escape takes with its backslash. Python's `repr` of bytes, Rust's `escape_ascii`
/// and `{:?}` of a text and JSON write these (`\/` is JSON's too); `\a`, `\e` and `\v` are
/// what other languages add.
fn escaped(s: &[u8]) -> Option<(u8, usize)> {
    let short = |byte| Some((byte, 2));
    match *s.first()? {
        b'x' => digit_pair(s, 1).map(|b| (b, 4)),
        b'u' if s.get(1) == Some(&b'{') => braced(s.get(2..)?),
        b'u' if s.get(1..3) == Some(b"00") => digit_pair(s, 3).map(|b| (b, 6)),
        b'n' => short(b'\n'),
        b'r' => short(b'\r'),
        b't' => short(b'\t'),
        b'b' => short(0x08),
        b'f' => short(0x0c),
        b'v' => short(0x0b),
        b'a' => short(0x07),
        b'e' => short(0x1b),
        b'0' => short(0),
        quoted @ (b'\\' | b'"' | b'\'' | b'/') => short(quoted),
        _ => None,
    }
}

/// The byte of the `\u{…}` escape whose digits `s` starts with.
fn braced(s: &[u8]) -> Option<(u8, usize)> {
    // No byte takes more than two digits.
    let digits = s.iter().take(3).position(|b| *b == b'}')?;
    let value = std::str::from_utf8(s.get(..digits)?).ok()?;
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u8::from_str_radix(value, 16).ok()?;
    // The backslash, `u`, `{` and `}`.
    Some((value, digits.checked_add(4)?))
}

/// Most bytes decoded at once, the first time and later.
const FIRST_CHUNK: usize = 16;
const LAST_CHUNK: usize = 4096;

/// The bytes `text` writes from one place on, decoded only as far as they are read.
pub(super) struct WrittenBytes<'a> {
    text: &'a str,
    how: Written,
    /// The next character of the text to decode.
    at: usize,
    /// Bytes that may still be decoded.
    left: usize,
    size: usize,
    /// Decoded bytes not yet given up, each with where it ends in the text.
    chunk: Vec<u8>,
    ends: Vec<usize>,
    used: usize,
    /// Bytes taken, and where the last of them ends in the text.
    taken: usize,
    end: usize,
}

impl<'a> WrittenBytes<'a> {
    /// At most `most` bytes written from `from`.
    pub(super) fn new(text: &'a str, from: usize, how: Written, most: usize) -> Self {
        Self {
            text,
            how,
            at: from,
            left: most,
            size: FIRST_CHUNK,
            chunk: Vec::new(),
            ends: Vec::new(),
            used: 0,
            taken: 0,
            end: from,
        }
    }

    /// Whether they start as a gzip member does. Takes nothing.
    pub(super) fn starts_member(&mut self) -> bool {
        self.fill_buf()
            .is_ok_and(|bytes| bytes.starts_with(&GZIP_START))
    }

    /// Bytes taken so far.
    pub(super) fn taken(&self) -> usize {
        self.taken
    }

    /// Where the last byte taken ends in the text.
    pub(super) fn end(&self) -> usize {
        self.end
    }

    /// Whether the reader was refused more: the bound is used up, every byte decoded has been
    /// taken and the text goes on. What a member holds past that was not looked at.
    pub(super) fn cut_short(&self) -> bool {
        self.left == 0 && self.used >= self.chunk.len() && self.at < self.text.len()
    }

    /// The next byte the text writes and where it ends; `None` at its end, at a character that
    /// is no byte, or at the bound.
    fn next_byte(&mut self) -> Option<(u8, usize)> {
        if self.left == 0 {
            return None;
        }
        let bytes = self.text.as_bytes();
        let c = self.text.get(self.at..)?.chars().next()?;
        let read = match self.how {
            Written::Backslash if c == '\\' => {
                escaped(bytes.get(self.at.saturating_add(1)..).unwrap_or_default())
            }
            Written::Percent if c == '%' => {
                digit_pair(bytes, self.at.saturating_add(1)).map(|b| (b, 3))
            }
            Written::Percent if c == '+' => Some((b' ', 1)),
            _ => None,
        };
        let (byte, used) = match read {
            Some(x) => x,
            None => (u8::try_from(u32::from(c)).ok()?, c.len_utf8()),
        };
        self.at = self.at.saturating_add(used);
        self.left = self.left.saturating_sub(1);
        Some((byte, self.at))
    }
}

impl std::io::Read for WrittenBytes<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), available.get(..n)) {
            to.copy_from_slice(from);
        }
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for WrittenBytes<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.used >= self.chunk.len() {
            self.chunk.clear();
            self.ends.clear();
            self.used = 0;
            while self.chunk.len() < self.size {
                let Some((byte, end)) = self.next_byte() else {
                    break;
                };
                self.chunk.push(byte);
                self.ends.push(end);
            }
            self.size = self.size.saturating_mul(4).min(LAST_CHUNK);
        }
        Ok(self.chunk.get(self.used..).unwrap_or_default())
    }

    fn consume(&mut self, amount: usize) {
        let amount = amount.min(self.chunk.len().saturating_sub(self.used));
        if amount == 0 {
            return;
        }
        self.used = self.used.saturating_add(amount);
        self.taken = self.taken.saturating_add(amount);
        if let Some(end) = self.ends.get(self.used.saturating_sub(1)) {
            self.end = *end;
        }
    }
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
        // Decoding costs the square of the length, and no name has a longer label.
        if label.len() > MAX_LABEL {
            return None;
        }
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
        if label.is_ascii() || label.len() > MAX_LABEL {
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
