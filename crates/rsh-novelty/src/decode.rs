//! Bounded decoders that remember where every decoded byte came from.
//!
//! Each decoded byte carries the raw offset of the escape that produced it, so evidence found
//! in a decoded view maps back to a span of the original request. Every decoder is linear in
//! its input and never grows it (percent-decoding, overlong normalisation and `%uXXXX` all
//! shrink), so memory stays proportional to the scanned bytes.

use serde::{Deserialize, Serialize};

use crate::span::Span;

/// Decoded bytes and their origins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    /// Decoded bytes.
    pub bytes: Vec<u8>,
    /// `origin[i]` is the raw offset of the escape (or byte) that produced `bytes[i]`.
    pub origin: Vec<u32>,
}

impl View {
    /// Identity view of `bytes` located at `base` in the raw request.
    pub fn identity(bytes: &[u8], base: usize) -> Self {
        let mut origin = Vec::with_capacity(bytes.len());
        for i in 0..bytes.len() {
            origin.push(to_u32(base.saturating_add(i)));
        }
        Self {
            bytes: bytes.to_vec(),
            origin,
        }
    }

    /// Raw span covering decoded positions `[start, end)`, given the raw end of the field
    /// (`field_end`) for the position after the last decoded byte.
    pub fn raw_span(&self, start: usize, end: usize, field_end: usize) -> Span {
        let s = self
            .origin
            .get(start)
            .map(|&o| o as usize)
            .unwrap_or(field_end);
        let e = self
            .origin
            .get(end)
            .map(|&o| o as usize)
            .unwrap_or(field_end);
        // The byte at `end - 1` may come from an escape: extend to its full width by using the
        // origin of the next decoded byte (or the field end).
        Span::new(s, e.max(s.saturating_add(usize::from(end > start))))
    }

    /// Number of decoded bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// True when nothing was decoded.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

fn to_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

/// What a decoding pass encountered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeStats {
    /// `%XX` escapes decoded.
    pub percent: u32,
    /// `%XX` escapes of unreserved characters (letters, digits, `-._~`): needless encoding.
    pub unreserved: u32,
    /// `%uXXXX` escapes (a non-standard, IIS-style encoding).
    pub u_escapes: u32,
    /// `%` not followed by a valid escape.
    pub invalid: u32,
    /// Overlong UTF-8 sequences normalised to ASCII.
    pub overlong: u32,
    /// Unicode look-alikes of `/`, `\` and `.` normalised to ASCII.
    pub unicode_separators: u32,
    /// `+` decoded as a space.
    pub plus: u32,
}

impl DecodeStats {
    fn add(&mut self, o: &DecodeStats) {
        self.percent = self.percent.saturating_add(o.percent);
        self.unreserved = self.unreserved.saturating_add(o.unreserved);
        self.u_escapes = self.u_escapes.saturating_add(o.u_escapes);
        self.invalid = self.invalid.saturating_add(o.invalid);
        self.overlong = self.overlong.saturating_add(o.overlong);
        self.unicode_separators = self.unicode_separators.saturating_add(o.unicode_separators);
        self.plus = self.plus.saturating_add(o.plus);
    }
}

/// Successive decoding layers of one field.
#[derive(Clone, Debug, Default)]
pub struct Layers {
    /// `layers[0]` is the raw field; `layers[k]` is `k` rounds of decoding.
    pub layers: Vec<View>,
    /// Statistics of the round that produced `layers[k]` (`stats[0]` is all zero).
    pub stats: Vec<DecodeStats>,
    /// Raw offset one past the field's end.
    pub field_end: usize,
    /// True when decoding still changed the bytes at the layer cap.
    pub hit_cap: bool,
}

impl Layers {
    /// The most decoded view.
    pub fn last(&self) -> Option<&View> {
        self.layers.last()
    }

    /// Sum of all rounds' statistics.
    pub fn total(&self) -> DecodeStats {
        let mut t = DecodeStats::default();
        for s in &self.stats {
            t.add(s);
        }
        t
    }

    /// Number of decoding rounds that changed the bytes.
    pub fn depth(&self) -> usize {
        self.layers.len().saturating_sub(1)
    }
}

/// Decodes a field repeatedly (percent-escapes, `%uXXXX`, overlong UTF-8, Unicode look-alike
/// separators) until nothing changes or `max_layers` rounds have run.
///
/// `plus_as_space` applies to the first round only (form and query encoding).
pub fn decode_layers(field: &[u8], base: usize, max_layers: usize, plus_as_space: bool) -> Layers {
    let first = View::identity(field, base);
    let field_end = base.saturating_add(field.len());
    let mut layers = vec![first];
    let mut stats = vec![DecodeStats::default()];
    let mut hit_cap = false;
    for round in 0..max_layers.min(16) {
        let Some(prev) = layers.last() else { break };
        let (next, st) = decode_round(prev, plus_as_space && round == 0);
        if next.bytes == prev.bytes {
            break;
        }
        layers.push(next);
        stats.push(st);
        if round.saturating_add(1) == max_layers.min(16) {
            // One more round would still change something?
            if let Some(l) = layers.last() {
                let (probe, _) = decode_round(l, false);
                hit_cap = probe.bytes != l.bytes;
            }
        }
    }
    Layers {
        layers,
        stats,
        field_end,
        hit_cap,
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// One round: percent-decoding then overlong/look-alike normalisation.
fn decode_round(input: &View, plus_as_space: bool) -> (View, DecodeStats) {
    let mut st = DecodeStats::default();
    let src = &input.bytes;
    let n = src.len();
    let mut out = View {
        bytes: Vec::with_capacity(n),
        origin: Vec::with_capacity(n),
    };
    let org = |i: usize| input.origin.get(i).copied().unwrap_or(u32::MAX);
    let at = |i: usize| src.get(i).copied();
    let mut i = 0usize;
    while i < n {
        let b = at(i).unwrap_or(0);
        if b == b'%' {
            if let (Some(h), Some(l)) = (at(i + 1).and_then(hex_val), at(i + 2).and_then(hex_val)) {
                let v = (h << 4) | l;
                st.percent = st.percent.saturating_add(1);
                if is_unreserved(v) {
                    st.unreserved = st.unreserved.saturating_add(1);
                }
                out.bytes.push(v);
                out.origin.push(org(i));
                i += 3;
                continue;
            }
            if matches!(at(i + 1), Some(b'u' | b'U')) {
                let digits: Option<Vec<u8>> = (2..6).map(|k| at(i + k).and_then(hex_val)).collect();
                if let Some(d) = digits {
                    let cp = d.iter().fold(0u32, |acc, &x| (acc << 4) | u32::from(x));
                    st.u_escapes = st.u_escapes.saturating_add(1);
                    push_codepoint(&mut out, cp, org(i), &mut st);
                    i += 6;
                    continue;
                }
            }
            st.invalid = st.invalid.saturating_add(1);
            out.bytes.push(b);
            out.origin.push(org(i));
            i += 1;
        } else if b == b'+' && plus_as_space {
            st.plus = st.plus.saturating_add(1);
            out.bytes.push(b' ');
            out.origin.push(org(i));
            i += 1;
        } else {
            out.bytes.push(b);
            out.origin.push(org(i));
            i += 1;
        }
    }
    let normalised = normalise_utf8(&out, &mut st);
    (normalised, st)
}

/// ASCII equivalents of Unicode look-alike separators used to evade path filters.
fn lookalike(cp: u32) -> Option<u8> {
    match cp {
        0x2215 | 0xFF0F | 0x2044 => Some(b'/'),
        0x2216 | 0xFF3C | 0xFE68 => Some(b'\\'),
        0xFF0E | 0x2024 => Some(b'.'),
        _ => None,
    }
}

fn push_codepoint(out: &mut View, cp: u32, origin: u32, st: &mut DecodeStats) {
    if cp < 0x80 {
        out.bytes.push(u8::try_from(cp).unwrap_or(b'?'));
        out.origin.push(origin);
    } else if let Some(a) = lookalike(cp) {
        st.unicode_separators = st.unicode_separators.saturating_add(1);
        out.bytes.push(a);
        out.origin.push(origin);
    } else {
        let c = char::from_u32(cp).unwrap_or('\u{fffd}');
        let mut buf = [0u8; 4];
        for &x in c.encode_utf8(&mut buf).as_bytes() {
            out.bytes.push(x);
            out.origin.push(origin);
        }
    }
}

/// Normalises overlong UTF-8 encodings of ASCII and Unicode look-alike separators.
fn normalise_utf8(v: &View, st: &mut DecodeStats) -> View {
    let src = &v.bytes;
    let n = src.len();
    let mut out = View {
        bytes: Vec::with_capacity(n),
        origin: Vec::with_capacity(n),
    };
    let at = |i: usize| src.get(i).copied().unwrap_or(0);
    let org = |i: usize| v.origin.get(i).copied().unwrap_or(u32::MAX);
    let cont = |b: u8| (0x80..=0xBF).contains(&b);
    let mut i = 0usize;
    while i < n {
        let b0 = at(i);
        // Two-byte overlong: C0/C1 lead.
        if (b0 == 0xC0 || b0 == 0xC1) && i + 1 < n && cont(at(i + 1)) {
            let cp = (u32::from(b0 & 0x1F) << 6) | u32::from(at(i + 1) & 0x3F);
            st.overlong = st.overlong.saturating_add(1);
            out.bytes.push(u8::try_from(cp & 0x7F).unwrap_or(b'?'));
            out.origin.push(org(i));
            i += 2;
            continue;
        }
        if (0xE0..=0xEF).contains(&b0) && i + 2 < n && cont(at(i + 1)) && cont(at(i + 2)) {
            let cp = (u32::from(b0 & 0x0F) << 12)
                | (u32::from(at(i + 1) & 0x3F) << 6)
                | u32::from(at(i + 2) & 0x3F);
            if b0 == 0xE0 && cp < 0x80 {
                st.overlong = st.overlong.saturating_add(1);
                out.bytes.push(u8::try_from(cp).unwrap_or(b'?'));
                out.origin.push(org(i));
                i += 3;
                continue;
            }
            if let Some(a) = lookalike(cp) {
                st.unicode_separators = st.unicode_separators.saturating_add(1);
                out.bytes.push(a);
                out.origin.push(org(i));
                i += 3;
                continue;
            }
        }
        if b0 == 0xF0 && i + 3 < n && cont(at(i + 1)) && cont(at(i + 2)) && cont(at(i + 3)) {
            let cp = (u32::from(at(i + 1) & 0x3F) << 12)
                | (u32::from(at(i + 2) & 0x3F) << 6)
                | u32::from(at(i + 3) & 0x3F);
            if cp < 0x80 {
                st.overlong = st.overlong.saturating_add(1);
                out.bytes.push(u8::try_from(cp).unwrap_or(b'?'));
                out.origin.push(org(i));
                i += 4;
                continue;
            }
        }
        out.bytes.push(b0);
        out.origin.push(org(i));
        i += 1;
    }
    out
}

/// Maximal runs of bytes satisfying `pred` with at least `min_len` bytes, at most `max_runs`.
pub fn runs(
    bytes: &[u8],
    min_len: usize,
    max_runs: usize,
    pred: impl Fn(u8) -> bool,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if pred(b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min_len
        {
            out.push((s, i));
            if out.len() >= max_runs {
                return out;
            }
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= min_len
        && out.len() < max_runs
    {
        out.push((s, bytes.len()));
    }
    out
}

/// Base64 alphabet, standard and URL-safe, plus padding.
pub fn is_b64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Tolerant base64 decoding (standard or URL-safe, padding optional) of at most `max_out`
/// output bytes. Returns `None` if a byte outside the alphabet appears before the cut.
pub fn base64_decode_prefix(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let max_in = max_out.saturating_mul(4) / 3 + 4;
    let input = input.get(..input.len().min(max_in)).unwrap_or(&[]);
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let mut acc = 0u32;
    let mut nbits = 0u32;
    for &b in input {
        if b == b'=' {
            break;
        }
        let v = b64_val(b)?;
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push(u8::try_from((acc >> nbits) & 0xFF).unwrap_or(0));
            if out.len() >= max_out {
                break;
            }
        }
        acc &= (1u32 << nbits) - 1;
    }
    Some(out)
}

/// Hex decoding of at most `max_out` bytes from an even-length run of hex digits.
pub fn hex_decode_prefix(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let take = input.len().min(max_out.saturating_mul(2)) & !1;
    let mut out = Vec::with_capacity(take / 2);
    let mut i = 0usize;
    while i + 1 < take {
        let h = hex_val(*input.get(i)?)?;
        let l = hex_val(*input.get(i + 1)?)?;
        out.push((h << 4) | l);
        i += 2;
    }
    Some(out)
}

/// Shannon entropy in bits per byte of `bytes`.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        if let Some(c) = counts.get_mut(usize::from(b)) {
            *c = c.saturating_add(1);
        }
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Printable-string view of binary data: runs of printable ASCII and UTF-16LE text of at least
/// `min_len` characters, separated by `\n`, at most `max_out` bytes.
pub fn strings_view(raw: &[u8], base: usize, min_len: usize, max_out: usize) -> View {
    let mut out = View::default();
    let printable = |b: u8| (0x20..0x7f).contains(&b) || b == b'\t';
    // ASCII runs.
    for (s, e) in runs(raw, min_len, usize::MAX, printable) {
        for i in s..e {
            if out.bytes.len() >= max_out {
                return out;
            }
            out.bytes.push(raw.get(i).copied().unwrap_or(0));
            out.origin.push(to_u32(base.saturating_add(i)));
        }
        out.bytes.push(b'\n');
        out.origin.push(to_u32(base.saturating_add(e)));
    }
    // UTF-16LE runs: printable byte followed by zero, repeated.
    let mut i = 0usize;
    let n = raw.len();
    while i + 1 < n {
        let mut j = i;
        while j + 1 < n && raw.get(j + 1) == Some(&0) && raw.get(j).is_some_and(|&b| printable(b)) {
            j += 2;
        }
        let chars = (j - i) / 2;
        if chars >= min_len {
            let mut k = i;
            while k < j {
                if out.bytes.len() >= max_out {
                    return out;
                }
                out.bytes.push(raw.get(k).copied().unwrap_or(0));
                out.origin.push(to_u32(base.saturating_add(k)));
                k += 2;
            }
            out.bytes.push(b'\n');
            out.origin.push(to_u32(base.saturating_add(j)));
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_layers_and_keeps_origins() {
        let raw = b"a%252e%252e%252fb";
        let l = decode_layers(raw, 10, 4, false);
        assert_eq!(l.layers.len(), 3);
        assert_eq!(l.layers[1].bytes, b"a%2e%2e%2fb");
        assert_eq!(l.layers[2].bytes, b"a../b");
        // '.' at decoded position 1 comes from raw offset 10 + 1.
        assert_eq!(l.layers[2].origin[1], 11);
        assert_eq!(l.layers[2].origin[4], 10 + 16);
        let sp = l.layers[2].raw_span(1, 4, l.field_end);
        assert_eq!(sp, Span::new(11, 26));
        assert!(!l.hit_cap);
    }

    #[test]
    fn overlong_and_u_escapes() {
        let l = decode_layers(b"%c0%ae%c0%ae%c0%af%u002e%u2215", 0, 4, false);
        let last = l.last().unwrap();
        assert_eq!(last.bytes, b".././");
        let t = l.total();
        assert_eq!(t.overlong, 3);
        assert_eq!(t.u_escapes, 2);
        assert_eq!(t.unicode_separators, 1);
    }

    #[test]
    fn layer_cap_is_reported() {
        let mut s = b"%2e".to_vec();
        for _ in 0..10 {
            // Encode the '%' again.
            let mut n = Vec::new();
            for &b in &s {
                if b == b'%' {
                    n.extend_from_slice(b"%25");
                } else {
                    n.push(b);
                }
            }
            s = n;
        }
        let l = decode_layers(&s, 0, 4, false);
        assert_eq!(l.depth(), 4);
        assert!(l.hit_cap);
    }

    #[test]
    fn base64_and_hex_prefixes() {
        assert_eq!(base64_decode_prefix(b"aGVsbG8=", 64).unwrap(), b"hello");
        assert_eq!(base64_decode_prefix(b"aGVsbG8", 64).unwrap(), b"hello");
        assert_eq!(base64_decode_prefix(b"aGVsbG8", 2).unwrap(), b"he");
        assert!(base64_decode_prefix(b"a*b", 8).is_none());
        assert_eq!(hex_decode_prefix(b"414243", 8).unwrap(), b"ABC");
        assert_eq!(hex_decode_prefix(b"41424", 8).unwrap(), b"AB");
    }

    #[test]
    fn strings_view_finds_ascii_and_utf16() {
        let raw = b"\x00\x01abcd\x02e\x00f\x00g\x00h\x00\x00";
        let v = strings_view(raw, 0, 4, 1024);
        assert_eq!(v.bytes, b"abcd\nefgh\n");
        assert_eq!(v.origin[5], 7);
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(b"aaaa"), 0.0);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
