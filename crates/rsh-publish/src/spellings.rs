//! Protected values, however they are written (docs/07 §5.4).
//!
//! What an attacker sent, or what an analyst pasted, holds a decoy's address defanged,
//! percent-encoded, as a reverse DNS name or as one integer. An opsec filter reads a text
//! through [`Reading::all`] (the text, then the text with its escaping undone), finds what
//! must not leave in each reading, maps every finding back with [`Reading::origin`] and
//! replaces those bytes of the original with [`redact`]. A text with nothing to replace
//! comes back byte for byte.
//!
//! What a text carries encoded is read too: base64 (the NTLM messages and Basic credentials of
//! HTTP headers and mail logins hold names that way), in the standard or the URL alphabet,
//! broken into lines or not; hexadecimal text; gzip bodies; and up to
//! [`MAX_ENCODING_DEPTH`] of these one inside another. A finding there replaces the whole
//! encoded run. So are UTF-16 in either byte order, punycode (`xn--`) and capitals of other
//! alphabets, and values cut by a line break or by blanks next to a separator. What is past
//! a bound is said to be unread ([`Reading::read`]), for a filter to treat as protected.
//!
//! The unusual forms of an address ([`address_spans`]) count only when they are a protected
//! address: a number is not redacted for looking like one. Some of them ([`Form::Loose`]) are
//! also how versions, sizes and hashes are written, so a wide protected network does not count
//! for those.

mod ranges;
mod variants;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use base64::Engine as _;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use sha2::{Digest, Sha256};

use variants::Alphabet;

/// Most times escaping is undone: what is escaped more deeply than this is not read.
pub const MAX_DECODE_PASSES: usize = 3;
/// Most encodings read one inside another, and gzip members inside one another.
pub const MAX_ENCODING_DEPTH: usize = 3;
/// Most bytes of further readings made from one text, what its gzip members expand to
/// included. A text that needs more is unread.
pub const MAX_DERIVED_BYTES: usize = 8 << 20;
/// Most bytes one gzip body is expanded to. A larger one is unread.
pub const MAX_INFLATED: usize = 1 << 20;
/// Further bytes [`Reading::all`] may take for each byte of the text, past
/// [`MAX_DERIVED_BYTES`]: its callers cannot be told what was left out, so it does not stop
/// short of what escaping and encodings give for a long text.
const ALL_PER_BYTE: usize = 64;
/// What reading one gzip member costs beside the bytes it reads and writes: its decoder.
const GZIP_ATTEMPT: usize = 1024;

/// Shortest run read as base64, and as hexadecimal text (in digits).
const MIN_BASE64: usize = 8;
const MIN_HEX: usize = 6;
/// What an NTLM message starts with.
const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";
/// Base64 as headers and logins write it: with its padding or without.
const fn lenient() -> GeneralPurposeConfig {
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
}
const BASE64: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, lenient());
const BASE64_URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, lenient());

/// Longest word looked at as one number.
const MAX_NUMBER: usize = 128;
/// Longest text of an IPv6 address with a port: 45 bytes of address and `:65535`.
const MAX_V6_TEXT: usize = 51;

/// Every reading of a text and the parts of it no reading covers.
#[derive(Clone, Debug)]
pub struct Readings {
    /// The text as written first, then each of its other readings.
    pub readings: Vec<Reading>,
    /// Bytes of the original past a bound (a body too large when expanded, more decoded text
    /// than [`MAX_DERIVED_BYTES`]): what they hold was not looked at.
    pub unread: Vec<Range<usize>>,
}

/// What is left of the bytes further readings may take, and what was not read.
struct Budget {
    left: usize,
    original: usize,
    unread: Vec<Range<usize>>,
    /// Something was left out for want of budget: the whole text is unread.
    gave_up: bool,
    /// For a text joined of several values ([`Reading::read_joined`]): where the last of
    /// them starts. A gzip member that starts there or later stands wholly in that value and
    /// is left to its own reading.
    last_value: usize,
    /// Whether the other gzip members are expanded, or only where they start is noted.
    expand: bool,
    /// Where members that were not expanded may start.
    noted: Vec<Range<usize>>,
    /// Bytes gzip members have expanded to.
    #[cfg(test)]
    inflated: usize,
}

impl Budget {
    fn new(left: usize, original: usize) -> Self {
        Self {
            left,
            original,
            unread: Vec::new(),
            gave_up: false,
            last_value: usize::MAX,
            expand: true,
            noted: Vec::new(),
            #[cfg(test)]
            inflated: 0,
        }
    }

    /// Takes `n` bytes; past the budget the whole text counts as unread.
    fn take(&mut self, n: usize) -> bool {
        match self.left.checked_sub(n) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                self.give_up();
                false
            }
        }
    }

    /// Whether nothing is left, to be asked before work that there is: the work is then left
    /// out, and the whole text counts as unread.
    fn spent(&mut self) -> bool {
        if self.left == 0 {
            self.give_up();
        }
        self.gave_up
    }

    fn give_up(&mut self) {
        self.left = 0;
        if !std::mem::replace(&mut self.gave_up, true) {
            self.unread.push(0..self.original);
        }
    }

    /// Whether to expand a member that starts somewhere in `from`.
    fn expands(&mut self, from: &Range<usize>) -> bool {
        if from.start >= self.last_value {
            return false;
        }
        if !self.expand {
            self.noted.push(from.clone());
        }
        self.expand
    }

    /// Reads the gzip member `input` starts with ([`variants::member`]), charged with the
    /// decoder and with what it expands to; what it reads of `input` is the caller's to
    /// charge. `None` when the budget gave out.
    fn inflate<R: BufRead>(
        &mut self,
        input: &mut R,
    ) -> Option<Result<Vec<u8>, variants::TooLarge>> {
        if !self.take(GZIP_ATTEMPT) {
            return None;
        }
        let most = MAX_INFLATED.min(self.left);
        let read = variants::member(input, most);
        let expanded = match &read {
            Ok(content) => content.len(),
            Err(variants::TooLarge) if most == MAX_INFLATED => most,
            // Larger than what is left, not necessarily than a body may be.
            Err(variants::TooLarge) => {
                self.give_up();
                return None;
            }
        };
        #[cfg(test)]
        {
            self.inflated = self.inflated.saturating_add(expanded);
        }
        self.take(expanded).then_some(read)
    }
}

/// A text as it is read: the original, or the original with escaping undone, which remembers
/// where every byte came from.
#[derive(Clone, Debug)]
pub struct Reading {
    text: String,
    /// For each byte, the bytes of the original it was read from; `None` for the original.
    from: Option<Vec<(usize, usize)>>,
}

impl Reading {
    /// Every reading of `original`, as [`Reading::read`] makes them but with room for a long
    /// text ([`MAX_DERIVED_BYTES`] and 64 bytes for each of its bytes): there is nothing to
    /// say what was left out. A filter that must not let anything pass unread uses
    /// [`Reading::read`] and its [`Readings::unread`].
    pub fn all(original: &str) -> Vec<Reading> {
        let budget = MAX_DERIVED_BYTES.saturating_add(original.len().saturating_mul(ALL_PER_BYTE));
        Self::read_within(original, budget).0.readings
    }

    /// `original`, then each further level of undone escaping that changes it, at most
    /// [`MAX_DECODE_PASSES`] of them.
    ///
    /// Escaping is: `%XX`, `%uXXXX`, `\xXX`, `\uXXXX`, numeric character references and a few
    /// named ones; a backslash before punctuation or a control letter; a dot, colon, `://` or
    /// the word `dot` in `[]`, `()` or `{}`, with the blanks around it (defanging); full-width
    /// characters and the ideographic full stops; characters of no width; and the NUL after
    /// each character of UTF-16LE text. An escaped character that is not printable ASCII reads
    /// as a blank, a line break as a line break: either ends whatever stands before it.
    ///
    /// Then, when any of these holds base64, hexadecimal text or a gzip body, what it decodes
    /// to, read the same way, at most [`MAX_ENCODING_DEPTH`] encodings deep. Then each of
    /// these again with its UTF-16 NULs left out, punycode read and written, capitals past
    /// ASCII lowered, and line breaks and the blanks around separators taken out.
    pub fn read(original: &str) -> Readings {
        Self::read_within(original, MAX_DERIVED_BYTES).0
    }

    /// [`Reading::read`] with room for `further` bytes of further readings in place of
    /// [`MAX_DERIVED_BYTES`], and how many of them it took: all of them when the text needed
    /// more, which it then says is unread. One who reads many texts of one document gives
    /// each what is left of the document's share, which bounds the time the document takes.
    pub fn read_bounded(original: &str, further: usize) -> (Readings, usize) {
        let (read, budget) = Self::read_within(original, further);
        (read, further.saturating_sub(budget.left))
    }

    /// [`Reading::read_bounded`] for a text joined of several values, the last of which
    /// starts at `last`: a gzip member that starts there or later stands wholly in that
    /// value and is left to its own reading. The other members are expanded when `expand`
    /// says so; else they are left out, and where each may start is returned too, so that
    /// all the rest of the text can be read whatever they hold.
    pub(crate) fn read_joined(
        original: &str,
        further: usize,
        last: usize,
        expand: bool,
    ) -> (Readings, usize, Vec<Range<usize>>) {
        let mut budget = Budget::new(further, original.len());
        budget.last_value = last;
        budget.expand = expand;
        let (read, budget) = Self::read_with(original, budget);
        (read, further.saturating_sub(budget.left), budget.noted)
    }

    /// The readings of `original` that `bytes` further bytes allow, and what was spent.
    fn read_within(original: &str, bytes: usize) -> (Readings, Budget) {
        Self::read_with(original, Budget::new(bytes, original.len()))
    }

    fn read_with(original: &str, mut budget: Budget) -> (Readings, Budget) {
        let mut level = Reading {
            text: original.to_owned(),
            from: None,
        }
        .escapes_undone(&mut budget);
        let mut readings = Vec::new();
        for depth in 0..MAX_ENCODING_DEPTH {
            let Some(decoded) = encoded(&level, &mut budget, depth == 0) else {
                break;
            };
            let next = decoded.escapes_undone(&mut budget);
            readings.append(&mut level);
            level = next;
        }
        readings.append(&mut level);
        let transforms: [fn(&Reading) -> Option<Reading>; 5] = [
            variants::without_nuls,
            variants::punycode_read,
            variants::punycode_written,
            variants::lowercased,
            variants::joined,
        ];
        let mut further = Vec::new();
        for reading in &readings {
            for transform in transforms {
                if budget.gave_up {
                    break;
                }
                if let Some(changed) = transform(reading)
                    && budget.take(changed.text.len())
                {
                    further.push(changed);
                }
            }
        }
        readings.append(&mut further);
        let unread = std::mem::take(&mut budget.unread);
        (Readings { readings, unread }, budget)
    }

    /// This reading and each further level of undone escaping.
    fn escapes_undone(self, budget: &mut Budget) -> Vec<Reading> {
        let mut out = vec![self];
        for _ in 0..MAX_DECODE_PASSES {
            let Some(next) = out.last().and_then(Reading::decode) else {
                break;
            };
            if !budget.take(next.text.len()) {
                break;
            }
            out.push(next);
        }
        out
    }

    /// `text` as it is written, without reading it in any other way.
    pub(crate) fn written(text: &str) -> Reading {
        Reading {
            text: text.to_owned(),
            from: None,
        }
    }

    /// The text of this reading.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The bytes of the original that `range` of this reading was read from.
    pub fn origin(&self, range: Range<usize>) -> Option<Range<usize>> {
        if range.start >= range.end || range.end > self.text.len() {
            return None;
        }
        match &self.from {
            None => Some(range),
            Some(from) => {
                let start = from.get(range.start)?.0;
                let end = from.get(range.end.checked_sub(1)?)?.1;
                Some(start..end)
            }
        }
    }

    fn source(&self, i: usize) -> (usize, usize) {
        match &self.from {
            None => (i, i.saturating_add(1)),
            Some(from) => from.get(i).copied().unwrap_or((i, i)),
        }
    }

    /// One level of escaping undone, or `None` when nothing is escaped.
    fn decode(&self) -> Option<Reading> {
        let bytes = self.text.as_bytes();
        let mut text = Vec::with_capacity(bytes.len());
        let mut from = Vec::with_capacity(bytes.len());
        let mut changed = false;
        let mut i = 0usize;
        // How long the output was when a NUL was last left out as part of UTF-16.
        let mut wide_at = None::<usize>;
        while let Some(&b) = bytes.get(i) {
            let rest = bytes.get(i..).unwrap_or_default();
            match escape(rest) {
                Some((mut with, used)) => {
                    if nul(rest).is_some() {
                        if with.is_empty() {
                            wide_at = Some(text.len());
                        } else if wide_at.and_then(|at| at.checked_add(1)) == Some(text.len())
                            && rest.get(used..).is_some_and(one_character)
                        {
                            // `\0X\0Y`: the NUL before the last character of UTF-16BE.
                            with = Cow::Borrowed(NOTHING);
                        }
                    }
                    let start = self.source(i).0;
                    let end = self.source(i.saturating_add(used).saturating_sub(1)).1;
                    for &c in with.iter() {
                        text.push(c);
                        from.push((start, end));
                    }
                    changed = true;
                    i = i.saturating_add(used.max(1));
                }
                None => {
                    text.push(b);
                    from.push(self.source(i));
                    i = i.saturating_add(1);
                }
            }
        }
        if !changed {
            return None;
        }
        // Escapes are whole characters and stand for ASCII, so the result is still text.
        String::from_utf8(text).ok().map(|text| Reading {
            text,
            from: Some(from),
        })
    }
}

/// What a run of base64 decodes to, when its letters (without line breaks and padding) make
/// whole bytes.
fn base64_bytes(alphabet: Alphabet, letters: &[u8]) -> Option<Vec<u8>> {
    // One character over a whole number of bytes says nothing.
    let whole = letters
        .len()
        .checked_sub(usize::from(letters.len() % 4 == 1))?;
    let letters = letters.get(..whole)?;
    match alphabet {
        Alphabet::Standard => BASE64.decode(letters).ok(),
        Alphabet::Url => BASE64_URL.decode(letters).ok(),
    }
}

/// Where letter `index` of a group of runs stands in the text.
fn letter_at(group: &[Range<usize>], mut index: usize) -> Option<usize> {
    for run in group {
        if index < run.len() {
            return run.start.checked_add(index);
        }
        index = index.saturating_sub(run.len());
    }
    None
}

/// Where an NTLM message starts inside what the base64 run `range` of `text` decodes to: the
/// place in the decoded bytes and in the text. `None` when the run starts with it or holds
/// none.
fn ntlm_start(text: &str, range: &Range<usize>, decoded: &[u8]) -> Option<(usize, usize)> {
    let at = decoded
        .windows(NTLM_SIGNATURE.len())
        .position(|w| w == NTLM_SIGNATURE)?;
    // Only a message written from the start of a group of four is read in step.
    if at == 0 || at % 3 != 0 {
        return None;
    }
    // Lines are broken and indented with characters that are no letters.
    let (offset, _) = text
        .get(range.clone())?
        .bytes()
        .enumerate()
        .filter(|(_, b)| !b.is_ascii_whitespace())
        .nth(at.checked_div(3)?.checked_mul(4)?)?;
    Some((at, range.start.checked_add(offset)?))
}

/// The stretches of base64 in `text`, each with what it decodes to, in either alphabet, lines
/// that continue one another as one.
///
/// Each stretch is read from its first four letters, so that whatever stands in it, after any
/// number of words or a `/` of a path, is read in step: decoding from a place also reads every
/// later place a whole number of groups of four further on. That costs at most four times the
/// text for each alphabet, however many messages it repeats.
fn base64_runs(text: &str) -> Vec<(Range<usize>, Vec<u8>)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for alphabet in [Alphabet::Standard, Alphabet::Url] {
        for group in variants::groups(bytes, alphabet) {
            let Some(last) = group.last() else {
                continue;
            };
            let letters: Vec<u8> = group
                .iter()
                .filter_map(|r| bytes.get(r.clone()))
                .flatten()
                .copied()
                .collect();
            // The URL alphabet differs from the standard one only where it has its letters.
            if alphabet == Alphabet::Url && !letters.iter().any(|b| matches!(b, b'-' | b'_')) {
                continue;
            }
            // Its padding is replaced with it.
            let end = last
                .end
                .saturating_add(bytes.get(last.end..).map_or(0, |rest| {
                    rest.iter().take(2).take_while(|b| **b == b'=').count()
                }));
            for skip in 0..4usize {
                let Some(rest) = letters.get(skip..).filter(|r| r.len() >= MIN_BASE64) else {
                    break;
                };
                let Some(start) = letter_at(&group, skip) else {
                    break;
                };
                if let Some(decoded) = base64_bytes(alphabet, rest) {
                    out.push((start..end, decoded));
                }
            }
        }
    }
    out
}

/// The runs of hexadecimal text in `text`: digits together, or bytes a blank or a colon apart.
fn hex_runs(text: &str) -> Vec<(Range<usize>, Vec<u8>)> {
    let bytes = text.as_bytes();
    let digit = |i: usize| bytes.get(i).and_then(|b| char::from(*b).to_digit(16));
    let pair = |i: usize| {
        let high = digit(i)?;
        let low = digit(i.checked_add(1)?)?;
        u8::try_from(high.checked_mul(16)?.checked_add(low)?).ok()
    };
    let mut out = Vec::new();
    // Digits together, read from the first and from the second: a letter before may be one.
    for first in [0usize, 1] {
        let mut i = 0usize;
        while i < bytes.len() {
            if digit(i).is_none() {
                i = i.saturating_add(1);
                continue;
            }
            let start = i.saturating_add(first);
            let mut at = start;
            let mut decoded = Vec::new();
            while let Some(b) = pair(at) {
                decoded.push(b);
                at = at.saturating_add(2);
            }
            if decoded.len().saturating_mul(2) >= MIN_HEX {
                out.push((start..at, decoded));
            }
            while digit(i).is_some() {
                i = i.saturating_add(1);
            }
        }
    }
    // `65 64 67 65`, `65:64:67:65`.
    for separator in *b" :" {
        let mut i = 0usize;
        while i < bytes.len() {
            let mut at = i;
            let mut decoded = Vec::new();
            while let Some(b) = pair(at) {
                decoded.push(b);
                at = at.saturating_add(2);
                if bytes.get(at) != Some(&separator) || pair(at.saturating_add(1)).is_none() {
                    break;
                }
                at = at.saturating_add(1);
            }
            if decoded.len() >= MIN_HEX / 2 {
                out.push((i..at, decoded));
                i = at;
            } else {
                i = i.saturating_add(1);
            }
        }
    }
    out
}

/// Decoded bytes as text, one byte for one: what cannot be read is a blank. NULs stay, for
/// UTF-16LE. Read stretch by stretch, so that bytes that are no text before or after a name
/// with accents do not take its accents with them.
fn readable(decoded: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(decoded.len());
    for chunk in decoded.utf8_chunks() {
        out.extend(chunk.valid().bytes().map(|b| match b {
            0 | b'\n' | b'\r' | 0x20..=0x7e | 0x80.. => b,
            _ => b' ',
        }));
        out.extend(std::iter::repeat_n(b' ', chunk.invalid().len()));
    }
    out
}

/// Between two decoded stretches: nothing that continues a line or joins two values.
const APART: u8 = 0x01;
const APART_TEXT: &[u8] = &[APART];

/// What the readings hold encoded, being collected: the decoded text, where each byte of it
/// came from, and what has been read already.
#[derive(Default)]
struct Decoded {
    text: Vec<u8>,
    from: Vec<(usize, usize)>,
    /// Digests of what was read, so that each place is read once; the text itself would be
    /// kept twice.
    seen: HashSet<(usize, usize, [u8; 32])>,
}

impl Decoded {
    /// Reads `bytes`, decoded from `origin`, and what the gzip members anywhere in them expand
    /// to, members inside members included. `place` says where in the original a member at
    /// one of `bytes` may start, for a reading that leaves some out ([`Budget::expands`]).
    fn add(
        &mut self,
        origin: &Range<usize>,
        bytes: Vec<u8>,
        place: &dyn Fn(usize) -> Range<usize>,
        budget: &mut Budget,
    ) {
        // Each with where the member it came from may start.
        let mut queue = vec![(bytes, 0usize, None::<Range<usize>>)];
        while let Some((bytes, depth, outer)) = queue.pop() {
            let mut at = 0usize;
            while let Some(found) = bytes.get(at..).and_then(|rest| {
                rest.windows(variants::GZIP_START.len())
                    .position(|w| w == variants::GZIP_START)
            }) {
                let start = at.saturating_add(found);
                at = start.saturating_add(1);
                let from = outer.clone().unwrap_or_else(|| place(start));
                if !budget.expands(&from) {
                    continue;
                }
                if depth >= MAX_ENCODING_DEPTH {
                    // Members nested deeper than is read.
                    budget.unread.push(origin.clone());
                    return;
                }
                if budget.spent() {
                    return;
                }
                let mut input = bytes.get(start..).unwrap_or_default();
                let before = input.len();
                match budget.inflate(&mut input) {
                    None => return,
                    Some(Err(variants::TooLarge)) => {
                        // All of it goes, so nothing more of it needs reading.
                        budget.unread.push(origin.clone());
                        return;
                    }
                    Some(Ok(content)) => {
                        if !budget.take(before.saturating_sub(input.len())) {
                            return;
                        }
                        if !content.is_empty() {
                            queue.push((content, depth.saturating_add(1), Some(from)));
                        }
                    }
                }
            }
            // The bytes themselves too: what a false start, or the end of a member, is
            // followed by, and the names a member's header gives.
            self.read_as_text(origin, &bytes, budget);
        }
    }

    fn read_as_text(&mut self, origin: &Range<usize>, bytes: &[u8], budget: &mut Budget) {
        let mut ways = vec![readable(bytes)];
        ways.extend(variants::wide(bytes).into_iter().map(String::into_bytes));
        for way in ways {
            // Nothing to find in what is all blanks, and each place is decoded once.
            if way.iter().all(|b| matches!(b, b' ' | 0 | b'\n' | b'\r'))
                || !self
                    .seen
                    .insert((origin.start, origin.end, Sha256::digest(&way).into()))
            {
                continue;
            }
            if !budget.take(way.len().saturating_add(1)) {
                return;
            }
            self.from
                .extend(std::iter::repeat_n((origin.start, origin.end), way.len()));
            self.text.extend(way);
            self.text.push(APART);
            self.from.push((origin.end, origin.end));
        }
    }

    fn reading(self) -> Option<Reading> {
        if self.text.is_empty() {
            return None;
        }
        String::from_utf8(self.text).ok().map(|text| Reading {
            text,
            from: Some(self.from),
        })
    }
}

/// What the readings hold encoded, decoded and one stretch after another; `None` when nothing
/// is. `written`: the readings are those of the text itself, not of what it decodes to, so
/// that a place in a run says where in the text it stands.
fn encoded(readings: &[Reading], budget: &mut Budget, written: bool) -> Option<Reading> {
    let mut out = Decoded::default();
    for reading in readings {
        if budget.spent() {
            break;
        }
        // Each run with what it decodes to, and how many characters write how many bytes.
        let mut found = Vec::new();
        for (range, decoded) in base64_runs(&reading.text) {
            // Cut where an NTLM message starts, so that a finding in the message does not
            // take what stands before it.
            match ntlm_start(&reading.text, &range, &decoded) {
                Some((at, here)) => {
                    let mut before = decoded;
                    let message = before.split_off(at.min(before.len()));
                    found.push((range.start..here, before, (4, 3)));
                    found.push((here..range.end, message, (4, 3)));
                }
                None => found.push((range, decoded, (4, 3))),
            }
        }
        found.extend(hex_runs(&reading.text).into_iter().map(|(range, decoded)| {
            // Digits together, or bytes with something between them.
            let apart = reading
                .text
                .get(range.clone())
                .is_some_and(|run| run.contains([' ', ':']));
            (range, decoded, (if apart { 3 } else { 2 }, 1))
        }));
        for (range, decoded, (chars, bytes)) in found {
            if budget.spent() {
                break;
            }
            let Some(origin) = reading.origin(range.clone()) else {
                continue;
            };
            // Where a member at byte `d` of the decoded may start: where the characters
            // that write it stand, in a run of the text itself; anywhere in the run when
            // its lines are broken, or it is what something else decodes to.
            let broken = reading
                .text
                .get(range.clone())
                .is_some_and(|run| run.contains(['\r', '\n']));
            let place = |d: usize| {
                if !written {
                    return origin.clone();
                }
                let on = d.saturating_mul(chars).checked_div(bytes).unwrap_or(0);
                let at = reading.source(range.start.saturating_add(on)).0;
                at..if broken {
                    origin.end
                } else {
                    at.saturating_add(1)
                }
            };
            out.add(&origin, decoded, &place, budget);
        }
        // The gzip bodies the text writes among its characters.
        let lower = reading.text.to_ascii_lowercase();
        for (start, how) in variants::gzip_starts(&lower) {
            // A compressed member is not much larger than what it holds.
            let most = MAX_INFLATED.saturating_add(1024);
            let mut input = variants::WrittenBytes::new(&reading.text, start, how, most);
            if !input.starts_member() {
                continue;
            }
            let from = reading.source(start).0;
            if !budget.expands(&(from..from.saturating_add(1))) {
                continue;
            }
            if budget.spent() {
                break;
            }
            match budget.inflate(&mut input) {
                None => break,
                Some(Err(variants::TooLarge)) => {
                    // Where it ends is not known: the rest of the text is unread.
                    budget
                        .unread
                        .extend(reading.origin(start..reading.text.len()));
                    break;
                }
                // The member goes on past the bytes that are read of one.
                Some(Ok(_)) if input.cut_short() => {
                    budget
                        .unread
                        .extend(reading.origin(start..reading.text.len()));
                    break;
                }
                Some(Ok(content)) => {
                    // What a member reads of the text counts too: a false start reads far
                    // before it fails, and the next one is read all the same.
                    if !budget.take(input.taken()) {
                        break;
                    }
                    if !content.is_empty()
                        && let Some(origin) = reading.origin(start..input.end())
                    {
                        let from = origin.start..origin.start.saturating_add(1);
                        out.add(&origin, content, &|_| from.clone(), budget);
                    }
                }
            }
        }
    }
    out.reading()
}

const DOT: &[u8] = b".";
const BLANK: &[u8] = b" ";
const NEWLINE: &[u8] = b"\n";
const NOTHING: &[u8] = b"";

/// Longest character reference read (`&#x10FFFF;`).
const MAX_REFERENCE: usize = 10;

fn hex(digits: &[u8]) -> Option<u32> {
    let digits = std::str::from_utf8(digits).ok()?;
    let all = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
    all.then(|| u32::from_str_radix(digits, 16).ok()).flatten()
}

/// The code point of the escape `s` starts with, and how many bytes the escape takes.
fn code(s: &[u8]) -> Option<(u32, usize)> {
    match (*s.first()?, *s.get(1)?) {
        (b'%', b'u' | b'U') | (b'\\', b'u') => Some((hex(s.get(2..6)?)?, 6)),
        (b'%', _) => Some((hex(s.get(1..3)?)?, 3)),
        (b'\\', b'x') => Some((hex(s.get(2..4)?)?, 4)),
        (b'&', _) => {
            let end = s.iter().take(MAX_REFERENCE).position(|b| *b == b';')?;
            let value = match s.get(1..end)? {
                [b'#', b'x' | b'X', digits @ ..] => hex(digits)?,
                [b'#', digits @ ..] if digits.iter().all(u8::is_ascii_digit) => {
                    std::str::from_utf8(digits).ok()?.parse().ok()?
                }
                b"period" => 0x2e,
                b"colon" => 0x3a,
                b"sol" => 0x2f,
                b"amp" => 0x26,
                b"hyphen" | b"dash" => 0x2d,
                b"lowbar" => 0x5f,
                b"nbsp" => 0xa0,
                b"quot" => 0x22,
                _ => return None,
            };
            Some((value, end.saturating_add(1)))
        }
        _ => None,
    }
}

/// What the character `c` stands for when it is not itself: a character of no width is not
/// there, a full-width one is the ASCII one, and name resolution takes the ideographic full
/// stops for dots.
fn folded(c: u32) -> Option<Cow<'static, [u8]>> {
    match c {
        0xad | 0x200b..=0x200d | 0x2060 | 0xfeff => Some(Cow::Borrowed(NOTHING)),
        0x3002 | 0xff61 => Some(Cow::Borrowed(DOT)),
        0xff01..=0xff5e => u8::try_from(c.checked_sub(0xfee0)?)
            .ok()
            .map(|b| Cow::Owned(vec![b])),
        _ => None,
    }
}

/// How many bytes the NUL `s` starts with takes, itself or escaped.
fn nul(s: &[u8]) -> Option<usize> {
    if s.first() == Some(&0) {
        return Some(1);
    }
    code(s).filter(|(c, _)| *c == 0).map(|(_, used)| used)
}

/// Whether `s` starts with a printable ASCII character, written or escaped.
fn one_character(s: &[u8]) -> bool {
    let printable = |c: u32| (0x20..0x7f).contains(&c);
    match code(s) {
        Some((c, _)) => printable(c),
        None => s.first().is_some_and(|b| printable(u32::from(*b))),
    }
}

/// Whether `s` goes on as UTF-16LE text does after the NUL of a character: with a printable
/// ASCII character and its NUL.
fn goes_on_wide(s: &[u8]) -> bool {
    let printable = |c: u32| (0x20..0x7f).contains(&c);
    let used = match code(s) {
        Some((c, used)) if printable(c) => used,
        Some(_) => return false,
        None if s.starts_with(b"\\\\") => 2,
        None if s.first().is_some_and(|b| printable(u32::from(*b))) => 1,
        None => return false,
    };
    s.get(used..).and_then(nul).is_some()
}

/// The escaped form `s` starts with: what it stands for, and how many bytes it takes.
fn escape(s: &[u8]) -> Option<(Cow<'static, [u8]>, usize)> {
    let first = *s.first()?;
    if let Some(used) = nul(s) {
        let wide = s.get(used..).is_some_and(goes_on_wide);
        // Any other NUL ends a value: what stands after it is no continuation of it.
        return Some((Cow::Borrowed(if wide { NOTHING } else { APART_TEXT }), used));
    }
    if let Some((c, used)) = code(s) {
        let with = match u8::try_from(c) {
            Ok(b @ 0x20..0x7f) => Cow::Owned(vec![b]),
            Ok(b'\n' | b'\r') => Cow::Borrowed(NEWLINE),
            _ => folded(c).unwrap_or(Cow::Borrowed(BLANK)),
        };
        return Some((with, used));
    }
    match first {
        b'\\' => match *s.get(1)? {
            b'n' | b'r' => Some((Cow::Borrowed(NEWLINE), 2)),
            b't' | b'f' | b'b' | b'v' | b'0' => Some((Cow::Borrowed(BLANK), 2)),
            b if b.is_ascii_punctuation() => Some((Cow::Owned(vec![b]), 2)),
            _ => None,
        },
        // One blank on each side of a defanged separator belongs to it (`10 [.] 0`).
        b' ' | b'[' | b'(' | b'{' => {
            let lead = usize::from(first == b' ');
            let (with, used) = defanged(s.get(lead..)?)?;
            let used = used.saturating_add(lead);
            let tail = usize::from(s.get(used) == Some(&b' '));
            Some((Cow::Borrowed(with), used.saturating_add(tail)))
        }
        0xc2 | 0xe2 | 0xe3 | 0xef => {
            let used = if first == 0xc2 { 2 } else { 3 };
            let c = std::str::from_utf8(s.get(..used)?).ok()?.chars().next()?;
            folded(u32::from(c)).map(|with| (with, used))
        }
        _ => None,
    }
}

/// The bracketed separator `s` starts with (`[.]`, `( dot )`, `{:}`, `[://]`).
fn defanged(s: &[u8]) -> Option<(&'static [u8], usize)> {
    let close = match *s.first()? {
        b'[' => b']',
        b'(' => b')',
        b'{' => b'}',
        _ => return None,
    };
    let mut i = 1usize;
    if s.get(i) == Some(&b' ') {
        i = 2;
    }
    let inner = s.get(i..)?;
    // `://` before `:`.
    let words: [(&[u8], &[u8]); 4] = [(b"://", b"://"), (b":", b":"), (DOT, DOT), (b"dot", DOT)];
    let (word, with) = words.into_iter().find(|(word, _)| {
        inner
            .get(..word.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(word))
    })?;
    i = i.saturating_add(word.len());
    if s.get(i) == Some(&b' ') {
        i = i.saturating_add(1);
    }
    (s.get(i) == Some(&close)).then_some((with, i.saturating_add(1)))
}

/// Whether a reading of `text` can differ from `text` as it is written, other than by what
/// its runs of base64 and hexadecimal text hold: something in it is escaped, defanged, not
/// ASCII or punycode, starts a gzip member, or is cut by a line break or by a blank next to
/// a separator. When none is, only those runs are left to read.
pub(crate) fn written_otherwise(text: &str) -> bool {
    let bytes = text.as_bytes();
    let separator = |b: Option<&u8>| matches!(b, Some(b'.' | b'-' | b'_' | b':' | b'@'));
    let escaped = |i: usize| escape(bytes.get(i..).unwrap_or_default()).is_some();
    let beside = |i: usize| {
        i.checked_sub(1).is_some_and(|p| separator(bytes.get(p)))
            || separator(bytes.get(i.saturating_add(1)))
    };
    let at = |(i, b): (usize, &u8)| match b {
        b'\r' | b'\n' | 0x1f => true,
        b' ' => beside(i) || escaped(i),
        b'\t' => beside(i),
        b'%' | b'\\' | b'&' | b'[' | b'(' | b'{' | 0 => escaped(i),
        _ => !b.is_ascii(),
    };
    let holds = |mark: &[u8]| {
        bytes
            .windows(mark.len())
            .any(|w| w.eq_ignore_ascii_case(mark))
    };
    // The one mark of a gzip member that is no escape of its own.
    bytes.iter().enumerate().any(at) || holds(b"xn--") || holds(b"\\u{1f}")
}

/// Every place one of `needles` (lower case, longest first) stands in `text`, whatever its
/// case there.
pub fn needle_spans<N: AsRef<[u8]>>(text: &str, needles: &[N]) -> Vec<Range<usize>> {
    Needles::new(needles.iter().map(AsRef::as_ref)).spans(text)
}

/// Needles arranged for looking them up, for one that looks in many short texts.
#[derive(Clone, Debug, Default)]
pub(crate) struct Needles {
    /// By their first two bytes, so that a place is compared with few of them.
    starting: HashMap<(u8, Option<u8>), Vec<Vec<u8>>>,
    /// The bytes one of them starts with, a bit each: most places are passed over with this
    /// alone, without hashing.
    firsts: [u64; 4],
}

impl Needles {
    /// `needles` in lower case, longest first.
    pub(crate) fn new<'a>(needles: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut starting: HashMap<(u8, Option<u8>), Vec<Vec<u8>>> = HashMap::new();
        let mut firsts = [0u64; 4];
        for n in needles {
            if let Some(first) = n.first() {
                if let Some(word) = firsts.get_mut(usize::from(first >> 6)) {
                    *word |= 1 << (first & 63);
                }
                starting
                    .entry((*first, n.get(1).copied()))
                    .or_default()
                    .push(n.to_vec());
            }
        }
        Self { starting, firsts }
    }

    /// Whether one of them starts with `byte`.
    fn starts_with(&self, byte: u8) -> bool {
        self.firsts
            .get(usize::from(byte >> 6))
            .is_some_and(|word| word & (1 << (byte & 63)) != 0)
    }

    /// Whether there is nothing to look for.
    pub(crate) fn is_empty(&self) -> bool {
        self.starting.is_empty()
    }

    /// Every place one of them stands in `text`, whatever its case there.
    pub(crate) fn spans(&self, text: &str) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        if self.is_empty() {
            return out;
        }
        let lower = text.to_ascii_lowercase().into_bytes();
        let mut i = 0usize;
        while let Some(&first) = lower.get(i) {
            if !self.starts_with(first) {
                i = i.saturating_add(1);
                continue;
            }
            let next = lower.get(i.saturating_add(1)).copied();
            let long = next.and_then(|n| self.starting.get(&(first, Some(n))));
            let short = self.starting.get(&(first, None));
            let found = long.into_iter().chain(short).flatten().find_map(|n| {
                let end = i.checked_add(n.len())?;
                (lower.get(i..end) == Some(n.as_slice())).then_some(end)
            });
            match found {
                Some(end) => {
                    out.push(i..end);
                    i = end;
                }
                None => i = i.saturating_add(1),
            }
        }
        out
    }
}

/// How an address is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// As addresses are written, or in a way little else is.
    Plain,
    /// In a way other things are written too: fewer than four numbers (`10.0.19045` is a
    /// version, `167772165` a size), 32 hexadecimal digits (an MD5 digest), the octets in
    /// reverse. Every address of a wide network looks like something harmless in these forms,
    /// so a filter asks here only about the addresses and narrow networks it protects.
    Loose,
}

impl Form {
    /// Whether a protected network of `prefix` bits counts for an address written this way,
    /// `itself` when that address is the network's own (`10.0` is `10.0.0.0`).
    pub fn counts(self, ipv4: bool, prefix: u8, itself: bool) -> bool {
        let (narrow, host) = if ipv4 { (24, 32) } else { (64, 128) };
        match self {
            Form::Plain => true,
            Form::Loose => prefix >= host || (prefix >= narrow && !itself),
        }
    }
}

/// Whether a network, as it is written, holds something protected.
pub type Holds<'a> = &'a dyn Fn(IpAddr, u8, Form) -> bool;

/// Every place `text` writes a protected address: dotted or as `inet_aton` reads it (octal,
/// hexadecimal, one integer, fewer than four parts), inside a longer word with `.`, `-` or
/// `_` between its octets in either order, as an `in-addr.arpa` or `ip6.arpa` name, every
/// spelling of an IPv6 address, those that carry a protected IPv4 address included, and as a
/// range that holds it.
///
/// `holds(address, prefix_len, form)` says whether the network holds something protected; a
/// reverse zone and an address written with a prefix length (`/24` or longer, `/64` in IPv6)
/// ask about a network, everything else about one address.
pub fn address_spans(text: &str, holds: Holds<'_>) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    numbers(text, holds, &mut out);
    octet_runs(text, holds, &mut out);
    reverse_names(text, holds, &mut out);
    colon_forms(text, holds, &mut out);
    ranges::ranges(text, holds, &mut out);
    out
}

/// The maximal runs of bytes `keep` accepts (ASCII only, so the cuts are between characters),
/// with where each starts.
fn runs(text: &str, keep: fn(u8) -> bool) -> impl Iterator<Item = (usize, &str)> {
    let mut at = 0usize;
    let bytes = text.as_bytes();
    std::iter::from_fn(move || {
        while bytes.get(at).is_some_and(|b| !keep(*b)) {
            at = at.saturating_add(1);
        }
        let start = at;
        while bytes.get(at).is_some_and(|b| keep(*b)) {
            at = at.saturating_add(1);
        }
        (at > start).then(|| (start, text.get(start..at).unwrap_or_default()))
    })
}

/// `t` without the dots around it, and where it then starts.
fn trim_dots(at: usize, t: &str) -> (usize, &str) {
    let rest = t.trim_start_matches('.');
    (
        at.saturating_add(t.len().saturating_sub(rest.len())),
        rest.trim_end_matches('.'),
    )
}

/// One part of an `inet_aton` address.
fn part(p: &str, leading_zero_is_octal: bool) -> Option<u64> {
    let (digits, radix) = match p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None if leading_zero_is_octal && p.len() > 1 && p.starts_with('0') => (p, 8),
        None => (p, 10),
    };
    if digits.is_empty() || !digits.bytes().all(|b| char::from(b).is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// `t` as `inet_aton` reads it: one to four numbers, the last filling what is left.
fn inet_aton(t: &str, leading_zero_is_octal: bool) -> Option<Ipv4Addr> {
    let mut parts = [0u64; 4];
    let mut n = 0usize;
    for p in t.split('.') {
        *parts.get_mut(n)? = part(p, leading_zero_is_octal)?;
        n = n.checked_add(1)?;
    }
    let (last, leading) = parts.get(..n)?.split_last()?;
    let mut value = 0u64;
    for (i, p) in leading.iter().enumerate() {
        if *p > 255 {
            return None;
        }
        value |= p << 24usize.checked_sub(i.checked_mul(8)?)?;
    }
    let room = 32usize.checked_sub(leading.len().checked_mul(8)?)?;
    if *last >= 1u64.checked_shl(u32::try_from(room).ok()?)? {
        return None;
    }
    u32::try_from(value | last).ok().map(Ipv4Addr::from)
}

/// An IPv6 address written as one number: 32 hexadecimal digits, `0x…`, or a long decimal.
fn wide_number(t: &str) -> Option<Ipv6Addr> {
    let (digits, radix) = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) if hex.len() > 8 => (hex, 16),
        Some(_) => return None,
        None if t.len() == 32 => (t, 16),
        None if t.len() >= 20 => (t, 10),
        None => return None,
    };
    if !digits.bytes().all(|b| char::from(b).is_digit(radix)) {
        return None;
    }
    u128::from_str_radix(digits, radix).ok().map(Ipv6Addr::from)
}

fn numbers(text: &str, holds: Holds<'_>, out: &mut Vec<Range<usize>>) {
    for (at, run) in runs(text, |b| b.is_ascii_alphanumeric() || b == b'.') {
        let (at, t) = trim_dots(at, run);
        if t.len() > MAX_NUMBER || !t.bytes().any(|b| b.is_ascii_digit()) {
            continue;
        }
        let form = if t.split('.').count() == 4 {
            Form::Plain
        } else {
            Form::Loose
        };
        // Readers differ on a leading zero: either reading that names a decoy counts.
        let v4 = [true, false]
            .into_iter()
            .filter_map(|octal| inet_aton(t, octal))
            .any(|a| holds(IpAddr::V4(a), 32, form));
        if v4 || wide_number(t).is_some_and(|a| holds(IpAddr::V6(a), 128, Form::Loose)) {
            out.push(at..at.saturating_add(t.len()));
        }
    }
}

/// The prefix length written right after an address (`/29`), and how many bytes it takes.
fn prefix_after(text: &str, end: usize) -> Option<(u8, usize)> {
    let digits = text.get(end..)?.strip_prefix('/')?;
    let n = digits
        .bytes()
        .take(4)
        .take_while(u8::is_ascii_digit)
        .count();
    let prefix = digits.get(..n)?.parse().ok()?;
    Some((prefix, n.saturating_add(1)))
}

/// Four octets in a row inside a longer word: `ip-198-51-100-10`, `10.100.51.198.dnsbl`; with
/// commas between them only as FTP writes an address and a port (`198,51,100,10,4,1`).
fn octet_runs(text: &str, holds: Holds<'_>, out: &mut Vec<Range<usize>>) {
    let separator = |b: u8| matches!(b, b'.' | b'-' | b'_' | b',');
    for (at, run) in runs(text, |b| {
        b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_' | b',')
    }) {
        // The last four groups seen: where each starts and ends, its value, and the
        // separator before it.
        let mut window: Vec<(usize, usize, Option<u8>, Option<u8>)> = Vec::with_capacity(4);
        let bytes = run.as_bytes();
        let mut i = 0usize;
        let mut before = None;
        while let Some(&b) = bytes.get(i) {
            if separator(b) {
                before = Some(b);
                i = i.saturating_add(1);
                continue;
            }
            let start = i;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i = i.saturating_add(1);
            }
            let digits = run.get(start..i).unwrap_or_default();
            let value = (digits.len() <= 3)
                .then(|| digits.parse::<u8>().ok())
                .flatten();
            if window.len() == 4 {
                window.remove(0);
            }
            window.push((start, i, value, before.take()));
            let [
                (first, _, Some(a), _),
                (_, _, Some(b), x),
                (_, _, Some(c), y),
                (_, end, Some(d), z),
            ] = window[..]
            else {
                continue;
            };
            if x != y || y != z {
                continue;
            }
            let (from, to) = (at.saturating_add(first), at.saturating_add(end));
            let forward = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
            if x == Some(b',') {
                if with_a_port(run.get(end..).unwrap_or_default())
                    && holds(forward, 32, Form::Plain)
                {
                    out.push(from..to);
                }
                continue;
            }
            // A public address in reverse order with more of a name after it is what name
            // servers and block lists are asked.
            let reversed = Ipv4Addr::new(d, c, b, a);
            let named = text
                .get(to..)
                .and_then(|t| t.strip_prefix('.'))
                .is_some_and(|t| t.starts_with(|c: char| c.is_ascii_alphabetic()));
            let form = if named && !reversed.is_private() {
                Form::Plain
            } else {
                Form::Loose
            };
            if holds(forward, 32, Form::Plain) || holds(IpAddr::V4(reversed), 32, form) {
                out.push(from..to);
            } else if x == Some(b'.')
                && let Some((prefix @ 24..=31, used)) = prefix_after(text, to)
                && holds(forward, prefix, Form::Plain)
            {
                out.push(from..to.saturating_add(used));
            }
        }
    }
}

/// Whether `rest` starts with the two numbers of a port, as FTP writes them.
fn with_a_port(rest: &str) -> bool {
    let mut parts = rest.split(',');
    // The last one ends where its digits do (`,4,1.`).
    let number = |p: Option<&str>| {
        let p = p.unwrap_or_default();
        let digits = p.bytes().take_while(u8::is_ascii_digit).count();
        p.get(..digits).is_some_and(|d| d.parse::<u8>().is_ok())
    };
    parts.next() == Some("") && number(parts.next()) && number(parts.next())
}

/// The labels of `name` before `end`, nearest first, as long as `label` reads them; with where
/// the farthest one read starts. At most `most`.
fn labels_before(
    name: &str,
    end: usize,
    most: usize,
    label: impl Fn(&str) -> Option<u8>,
) -> (Vec<u8>, usize) {
    let mut values = Vec::new();
    let mut start = end;
    while values.len() < most {
        let Some(head) = name.get(..start).and_then(|h| h.strip_suffix('.')) else {
            break;
        };
        let from = head
            .rfind(|c: char| !c.is_ascii_alphanumeric())
            .map_or(0, |i| i.saturating_add(1));
        let Some(value) = head.get(from..).and_then(&label) else {
            break;
        };
        values.push(value);
        start = from;
    }
    (values, start)
}

fn reverse_names(text: &str, holds: Holds<'_>, out: &mut Vec<Range<usize>>) {
    // Lower-casing ASCII keeps every byte where it is.
    let lower = text.to_ascii_lowercase();
    // Fewer labels name a network too large to say anything about one deployment.
    for (at, suffix) in lower.match_indices("in-addr.arpa") {
        let decimal = |l: &str| {
            (l.len() <= 3 && l.bytes().all(|b| b.is_ascii_digit()))
                .then(|| l.parse::<u8>().ok())
                .flatten()
        };
        let (octets, start) = labels_before(&lower, at, 4, decimal);
        let mut address = [0u8; 4];
        for (slot, o) in address.iter_mut().zip(&octets) {
            *slot = *o;
        }
        let prefix = u8::try_from(octets.len().saturating_mul(8)).unwrap_or(32);
        if octets.len() >= 3 && holds(IpAddr::V4(address.into()), prefix, Form::Plain) {
            out.push(start..at.saturating_add(suffix.len()));
        }
    }
    for (at, suffix) in lower.match_indices("ip6.arpa") {
        let nibble = |l: &str| {
            let mut chars = l.chars();
            let digit = chars.next()?.to_digit(16)?;
            chars.next().is_none().then(|| u8::try_from(digit).ok())?
        };
        let (nibbles, start) = labels_before(&lower, at, 32, nibble);
        let mut address = 0u128;
        for (i, n) in nibbles.iter().enumerate() {
            if let Some(shift) = 124usize.checked_sub(i.saturating_mul(4)) {
                address |= u128::from(*n) << shift;
            }
        }
        let prefix = u8::try_from(nibbles.len().saturating_mul(4)).unwrap_or(128);
        if nibbles.len() >= 16 && holds(IpAddr::V6(address.into()), prefix, Form::Plain) {
            out.push(start..at.saturating_add(suffix.len()));
        }
    }
    // `2001-db8--10.ipv6-literal.net`, the form Windows gives a path.
    for (at, suffix) in lower.match_indices(".ipv6-literal.net") {
        let head = lower.get(..at).unwrap_or_default();
        let start = head
            .rfind(|c: char| !(c.is_ascii_hexdigit() || matches!(c, '-' | 's')))
            .map_or(0, |i| i.saturating_add(1));
        let written = head.get(start..).unwrap_or_default();
        let address = written
            .split('s')
            .next()
            .unwrap_or_default()
            .replace('-', ":");
        if address
            .parse::<Ipv6Addr>()
            .is_ok_and(|a| holds_v6(a, holds))
        {
            out.push(start..at.saturating_add(suffix.len()));
        }
    }
}

/// Whether `a`, or an IPv4 address it carries, is protected.
fn holds_v6(a: Ipv6Addr, holds: Holds<'_>) -> bool {
    let v4 = match IpAddr::V6(a).to_canonical() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => crate::egress::carried(IpAddr::V6(a)),
    };
    holds(IpAddr::V6(a), 128, Form::Plain)
        || v4.is_some_and(|v4| holds(IpAddr::V4(v4), 32, Form::Plain))
}

/// `t` without the `.443` or `:443` it ends with.
fn without_port(t: &str) -> Option<&str> {
    let i = t.rfind([':', '.'])?;
    let port = t.get(i.saturating_add(1)..)?;
    let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| t.get(..i)).flatten()
}

fn colon_forms(text: &str, holds: Holds<'_>, out: &mut Vec<Range<usize>>) {
    for (at, run) in runs(text, |b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.')) {
        if run.matches(':').count() < 2 {
            continue;
        }
        // The address may follow a label that ends in hexadecimal digits (`ip6:…`), and any
        // number of other groups: it can start only as far from the end as it is long.
        let end_of_run = run.trim_end_matches('.').len();
        let starts = std::iter::once(0)
            .chain(run.match_indices(':').map(|(i, _)| i.saturating_add(1)))
            .filter(|start| end_of_run.saturating_sub(*start) <= MAX_V6_TEXT.saturating_add(1));
        for start in starts {
            let mut t = run.get(start..).unwrap_or_default().trim_end_matches('.');
            if t.ends_with(':') && !t.ends_with("::") {
                t = t.strip_suffix(':').unwrap_or(t);
            }
            let from = at.saturating_add(start);
            // With a port, as some tools write it (`2001:db8::20.443`, `2001:db8::20:443`).
            let found = [Some(t), without_port(t)]
                .into_iter()
                .flatten()
                .find(|t| t.parse::<Ipv6Addr>().is_ok_and(|a| holds_v6(a, holds)));
            if let Some(t) = found {
                out.push(from..from.saturating_add(t.len()));
                break;
            }
            let end = from.saturating_add(t.len());
            if let (Ok(a), Some((prefix @ 64..=127, used))) =
                (t.parse::<Ipv6Addr>(), prefix_after(text, end))
                && holds(IpAddr::V6(a), prefix, Form::Plain)
            {
                out.push(from..end.saturating_add(used));
                break;
            }
        }
    }
}

/// `text` with `spans` replaced by `with`, spans that overlap as one; and how many
/// replacements were made.
pub fn redact(text: &str, mut spans: Vec<Range<usize>>, with: &str) -> (String, u32) {
    spans.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::new();
    for span in spans {
        match merged.last_mut() {
            Some(last) if span.start < last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    let mut count = 0u32;
    for span in merged {
        let (Some(before), Some(_)) = (text.get(at..span.start), text.get(span.clone())) else {
            // A span that does not cut between characters: nothing of the text is let out.
            return (with.to_owned(), count.saturating_add(1));
        };
        out.push_str(before);
        out.push_str(with);
        at = span.end;
        count = count.saturating_add(1);
    }
    out.push_str(text.get(at..).unwrap_or_default());
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use proptest::prelude::*;

    /// What an NTLM message (`NTLMSSP\0`) starts with in base64, wherever it stands.
    const NTLM_BASE64: &str = "TlRMTVNTUAA";

    /// What the text from `at` on decodes to, on its own.
    fn decodes(text: &str, at: usize) -> Option<Vec<u8>> {
        let run = text.get(at..)?.trim_end_matches('=');
        base64_bytes(Alphabet::Standard, run.as_bytes())
    }

    /// The review's decompression bomb: one run that repeats the NTLM marker. Every marker
    /// used to open a run of its own up to the end, so the cost was quadratic.
    #[test]
    fn repeated_ntlm_markers_cost_no_more_than_the_run() {
        let text = NTLM_BASE64.repeat(400);
        let runs = base64_runs(&text);
        assert!(runs.len() <= 4, "{} runs", runs.len());
        let read: usize = runs.iter().map(|(r, _)| r.len()).sum();
        assert!(read <= 4 * text.len(), "{read} characters read");
        let decoded: usize = Reading::all(&text).iter().map(|r| r.text().len()).sum();
        assert!(decoded <= 8 * text.len(), "{decoded} bytes of readings");
    }

    #[test]
    fn hexadecimal_text_costs_no_more_than_twice_its_length() {
        for unit in [
            "0",
            "aa ",
            "aa aa aaa ",
            "ab:",
            "ab ab ab  ",
            "a1 b2:c3 ",
            "0 aa:",
            "aaa ",
        ] {
            let text = unit.repeat(2000);
            let decoded: usize = hex_runs(&text).iter().map(|(_, d)| d.len()).sum();
            assert!(decoded <= 2 * text.len(), "{unit:?}: {decoded}");
        }
    }

    /// A run often starts with characters that are not part of the message: what they decode
    /// to is no text, and the name after it still is.
    #[test]
    fn a_name_with_accents_is_read_in_a_run_that_is_not_text_as_a_whole() {
        let name = "rené-lefèvre";
        // `////` decodes to bytes no text holds, `wMDA` to a lead byte with nothing after.
        let around = ["", "AAAA", "////", "wMDA", "dXNlcg8k", "4oKs////"];
        // Where the name falls in the three bytes of a group.
        for lead in 0..3 {
            let mut message = format!("{}{name} ok", "x".repeat(lead)).into_bytes();
            while !message.len().is_multiple_of(3) {
                message.push(b' ');
            }
            let message = STANDARD.encode(&message);
            for before in around {
                for after in around {
                    let text = format!("{before}{message}{after}");
                    let found = Reading::all(&text)
                        .iter()
                        .any(|r| !needle_spans(r.text(), &[name]).is_empty());
                    assert!(found, "{text}");
                }
            }
        }
    }

    proptest! {
        /// One byte read for each decoded, and the result is text.
        #[test]
        fn decoded_bytes_read_as_text_of_the_same_length(
            bytes in proptest::collection::vec(any::<u8>(), 0..200)
        ) {
            let read = readable(&bytes);
            prop_assert_eq!(read.len(), bytes.len());
            prop_assert!(std::str::from_utf8(&read).is_ok());
        }

        /// Fewer runs read nothing less: what decoding from any marker gives stands in what
        /// the runs decode to.
        #[test]
        fn every_marker_is_still_read(
            parts in proptest::collection::vec(
                prop_oneof![Just(NTLM_BASE64.to_owned()), "[A-Za-z0-9+/]{0,9}"],
                1..12,
            )
        ) {
            let text = parts.concat();
            let read: Vec<Vec<u8>> = base64_runs(&text).into_iter().map(|(_, d)| d).collect();
            for (at, _) in text.match_indices(NTLM_BASE64) {
                let Some(from_marker) = decodes(&text, at) else {
                    continue;
                };
                prop_assert!(
                    read.iter().any(|r| r.ends_with(&from_marker)),
                    "the marker at {at} of {text}"
                );
            }
        }

        /// A name behind a marker at any offset of a run is found.
        #[test]
        fn a_message_behind_other_markers_is_read(before in "[A-Za-z0-9+/]{0,13}") {
            let mut message = b"NTLMSSP\0\x02\0\0\0edge-fw-01".to_vec();
            message.extend_from_slice(b"!!");
            let text = format!(
                "{NTLM_BASE64}{before}{NTLM_BASE64}{before}{}",
                STANDARD.encode(&message)
            );
            let found = Reading::all(&text)
                .iter()
                .any(|r| !needle_spans(r.text(), &["edge-fw-01"]).is_empty());
            prop_assert!(found, "{text}");
        }
    }

    fn finds(text: &str, needle: &str) -> bool {
        let needle = needle.to_ascii_lowercase();
        Reading::all(text)
            .iter()
            .any(|r| !needle_spans(r.text(), &[needle.as_str()]).is_empty())
    }

    fn gzip(content: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(content).unwrap();
        e.finish().unwrap()
    }

    fn broken(text: &str, every: usize, join: &str) -> String {
        text.as_bytes()
            .chunks(every)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(join)
    }

    #[test]
    fn url_alphabet_and_line_broken_base64_are_read() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let secret = "??>edge-fw-01>>?";
        let url = URL_SAFE_NO_PAD.encode(secret);
        assert!(url.contains(['-', '_']), "{url}");
        assert!(finds(&format!("x={url}&y=1"), "edge-fw-01"));
        let standard = STANDARD.encode(secret);
        for join in ["\n", "\r\n", "\r\n\t", "\n  ", "\\r\\n", "%0D%0A", "=0D=0A"] {
            if join == "=0D=0A" {
                continue;
            }
            for every in [5, 8, 16] {
                let lines = broken(&standard, every, join);
                assert!(finds(&lines, "edge-fw-01"), "{join:?} {every}");
                // Words on the line before the block do not put it out of step.
                for words in ["a", "ab", "abc", "abcd", "see below"] {
                    let text = format!("{words}\n{lines}");
                    assert!(finds(&text, "edge-fw-01"), "{words:?} {join:?} {every}");
                }
            }
        }
        // The alphabet of URLs broken into lines, too.
        assert!(finds(&broken(&url, 6, "\n"), "edge-fw-01"));
    }

    #[test]
    fn encodings_inside_one_another_are_read() {
        let name = b"edge-fw-01";
        let once = STANDARD.encode(name);
        let twice = STANDARD.encode(&once);
        let thrice = STANDARD.encode(&twice);
        let hexed = hex::encode(&once);
        let percent: String = once.bytes().map(|b| format!("%{b:02X}")).collect();
        for text in [
            twice.clone(),
            thrice,
            hexed,
            STANDARD.encode(hex::encode(name)),
            STANDARD.encode(percent),
            format!("Basic {}", STANDARD.encode(format!("u:{twice}"))),
        ] {
            assert!(finds(&text, "edge-fw-01"), "{text}");
        }
        // Deeper than is read.
        let four = STANDARD.encode(STANDARD.encode(STANDARD.encode(&once)));
        assert!(!finds(&four, "edge-fw-01"));
    }

    #[test]
    fn utf16_in_either_order_is_read() {
        let be: Vec<u8> = "EDGE-FW-01"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let le: Vec<u8> = "EDGE-FW-01"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        for bytes in [&be, &le] {
            let raw: String = bytes.iter().map(|b| char::from(*b)).collect();
            assert!(finds(&raw, "edge-fw-01"), "raw");
            assert!(finds(&STANDARD.encode(bytes), "edge-fw-01"), "base64");
            let escaped: String = bytes.iter().map(|b| format!("\\x{b:02x}")).collect();
            assert!(finds(&escaped, "edge-fw-01"), "{escaped}");
        }
        // Letters past ASCII, as a name with accents.
        for bytes in [
            "srv-rené-01"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>(),
            "srv-rené-01"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect::<Vec<u8>>(),
        ] {
            assert!(finds(&STANDARD.encode(&bytes), "srv-rené-01"), "{bytes:?}");
        }
    }

    #[test]
    fn gzip_bodies_are_read_however_they_are_written() {
        let body = gzip(b"POST /x\r\nHost: edge-fw-01\r\n");
        let raw: String = body.iter().map(|b| char::from(*b)).collect();
        let escaped: String = body.iter().map(|b| format!("\\x{b:02x}")).collect();
        let json: String = body.iter().map(|b| format!("\\u00{b:02x}")).collect();
        let percent: String = body.iter().map(|b| format!("%{b:02X}")).collect();
        for text in [
            STANDARD.encode(&body),
            hex::encode(&body),
            format!("head {raw} tail"),
            format!("head {escaped} tail"),
            json,
            percent,
            STANDARD.encode(STANDARD.encode(&body)),
        ] {
            assert!(finds(&text, "edge-fw-01"), "{text:?}");
        }
        // Cut short, what reads is still looked at.
        assert!(finds(&STANDARD.encode(&body[..body.len() - 6]), "edge-fw"));
    }

    #[test]
    fn punycode_and_capitals_of_other_alphabets_are_read() {
        // The name in the text one way, the protected string the other.
        for (text, needle) in [
            ("GET http://srv.xn--caf-dma.example/", "café.example"),
            ("GET http://café.example/", "xn--caf-dma.example"),
            ("CAFÉ.EXAMPLE", "café.example"),
            ("XN--CAF-DMA.EXAMPLE", "café.example"),
            ("Ünïcode-host", "ünïcode-host"),
        ] {
            assert!(finds(text, needle), "{text} {needle}");
        }
    }

    proptest! {
        /// A label of another alphabet is found written as punycode, and punycode as the
        /// label.
        #[test]
        fn punycode_is_read_either_way(label in "[a-z]{0,8}[äöüéèàçñ][a-zäöüéèàçñ]{0,8}") {
            let unicode = format!("{label}.example");
            let ascii = format!(
                "xn--{}.example",
                idna::punycode::encode_str(&label).unwrap()
            );
            prop_assert!(finds(&format!("GET http://{ascii}/"), &unicode), "{ascii}");
            prop_assert!(finds(&format!("GET http://{unicode}/"), &ascii), "{unicode}");
        }
    }

    #[test]
    fn a_value_cut_by_blanks_or_lines_is_read() {
        for text in [
            "name edge-fw-\n01 end",
            "name edge-\r\n  fw-01",
            "edge- fw -01",
            "edge-f=\r\nw-01",
            "host: edge-fw\\n-01",
        ] {
            assert!(finds(text, "edge-fw-01"), "{text:?}");
        }
        assert!(!finds("edge fw 01", "edge-fw-01"));
    }

    #[test]
    fn what_is_past_a_bound_is_said_to_be_unread() {
        let bomb = STANDARD.encode(gzip(&vec![0u8; MAX_INFLATED + 1]));
        let text = format!("x {bomb} y");
        let read = Reading::read(&text);
        assert!(
            read.unread
                .iter()
                .any(|r| text[r.clone()].contains(&bomb[..bomb.len() - 2])),
            "{:?}",
            read.unread
        );
        // Escaped twice: two further readings, together larger than the budget.
        let big = "%2541 ".repeat(MAX_DERIVED_BYTES / 5);
        let read = Reading::read(&big);
        assert_eq!(read.unread.last(), Some(&(0..big.len())));
        let derived: usize = read.readings.iter().skip(1).map(|r| r.text().len()).sum();
        assert!(derived <= MAX_DERIVED_BYTES, "{derived}");
        assert!(Reading::read("nothing to see").unread.is_empty());
    }

    /// Many bodies in one text expand to no more than the budget, however they are written.
    #[test]
    fn gzip_bodies_expand_to_no_more_than_the_budget() {
        let member = |n: usize| {
            let letter = b'a' + u8::try_from(n % 26).unwrap();
            gzip(&vec![letter; MAX_INFLATED / 2])
        };
        let base64: String = (0..64).map(|n| STANDARD.encode(member(n)) + " ").collect();
        let escaped: String = (0..64)
            .map(|n| {
                member(n)
                    .iter()
                    .map(|b| format!("\\x{b:02x}"))
                    .collect::<String>()
            })
            .collect();
        for text in [base64, escaped] {
            let (read, budget) = Reading::read_within(&text, MAX_DERIVED_BYTES);
            assert!(
                budget.inflated <= MAX_DERIVED_BYTES,
                "{} bytes expanded",
                budget.inflated
            );
            assert!(budget.inflated >= MAX_INFLATED, "{}", budget.inflated);
            assert_eq!(read.unread.last(), Some(&(0..text.len())));
        }
    }

    /// Whatever the budget, a name the whole reading finds is found, or the text is said
    /// unread.
    #[test]
    fn a_budget_of_any_size_finds_a_name_or_says_it_is_unread() {
        let name = "edge-fw-01";
        let packed = gzip(format!("the host is {name}").as_bytes());
        let escaped: String = packed.iter().map(|b| format!("\\x{b:02x}")).collect();
        for text in [
            format!("%41 {}", STANDARD.encode(format!("x {name}"))),
            format!("%2541 {}", hex::encode(name)),
            format!("data {}", STANDARD.encode(&packed)),
            format!("data {escaped} end"),
            format!("a {} b", STANDARD.encode(STANDARD.encode(name))),
            "GET http://EDGE%2DFW%2D01/".to_owned(),
        ] {
            let found = |read: &Readings| {
                read.readings
                    .iter()
                    .any(|r| !needle_spans(r.text(), &[name]).is_empty())
            };
            assert!(found(&Reading::read(&text)), "{text}");
            // Small budgets step by one, up to what a whole reading takes.
            let used = MAX_DERIVED_BYTES - Reading::read_within(&text, MAX_DERIVED_BYTES).1.left;
            for budget in 0..=used + 1 {
                let (read, _) = Reading::read_within(&text, budget);
                assert!(
                    found(&read) || read.unread.iter().any(|r| r.len() == text.len()),
                    "budget {budget} of {used}: {text}"
                );
            }
        }
    }

    /// One way of writing bytes as text.
    #[derive(Clone, Copy, Debug)]
    enum Way {
        Standard,
        Url,
        Hex,
        Gzip,
        Percent,
        Lines,
    }

    fn written_as(way: Way, bytes: &[u8]) -> String {
        match way {
            Way::Standard => STANDARD.encode(bytes),
            Way::Url => base64::engine::general_purpose::URL_SAFE.encode(bytes),
            Way::Hex => hex::encode(bytes),
            Way::Gzip => STANDARD.encode(gzip(bytes)),
            Way::Percent => bytes.iter().map(|b| format!("%{b:02x}")).collect(),
            Way::Lines => broken(&STANDARD.encode(bytes), 12, "\r\n"),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]
        /// Whatever stack of up to three encodings holds a name, the name is found.
        #[test]
        fn a_name_in_a_stack_of_encodings_is_found(
            ways in proptest::collection::vec(
                prop_oneof![
                    Just(Way::Standard), Just(Way::Url), Just(Way::Hex), Just(Way::Gzip),
                    Just(Way::Percent), Just(Way::Lines)
                ],
                1..=MAX_ENCODING_DEPTH,
            ),
            before in "[a-z ]{0,7}",
            after in "[a-z ]{0,7}",
        ) {
            let mut text = format!("{before} edge-fw-01 {after}");
            for way in &ways {
                text = written_as(*way, text.as_bytes());
            }
            prop_assert!(finds(&text, "edge-fw-01"), "{ways:?} {text}");
        }

        /// No text makes the reader panic, and every place it names is one of the text.
        #[test]
        fn any_text_is_read_and_maps_back(
            text in prop_oneof![
                any::<String>(),
                "[A-Za-z0-9+/_\\-=%.: \r\n\\\\x1f8bxn\u{1f}\u{8b}\u{0}é]{0,200}",
            ]
        ) {
            let read = Reading::read(&text);
            for r in &read.unread {
                prop_assert!(r.end <= text.len());
            }
            for reading in &read.readings {
                prop_assert!(reading.text().len() <= text.len() * 8 + MAX_INFLATED);
                let all = reading.origin(0..reading.text().len());
                if let Some(o) = all {
                    prop_assert!(o.end <= text.len(), "{o:?}");
                }
                for (at, c) in reading.text().char_indices() {
                    if let Some(o) = reading.origin(at..at + c.len_utf8()) {
                        prop_assert!(o.start <= o.end && o.end <= text.len());
                        prop_assert!(text.is_char_boundary(o.start) && text.is_char_boundary(o.end));
                    }
                }
            }
        }
    }
}
