//! Transforms applied to field values before matching, so that trivially obfuscated variants
//! of a request still match a signature.
//!
//! Every transform is total (never fails, never panics), works on arbitrary bytes, and caps
//! its output at [`Limits::max_value_len`]. Decoding loops are bounded by
//! [`Limits::max_decode_rounds`] and [`Limits::max_transform_outputs`].

use std::borrow::Cow;
use std::fmt;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use unicode_normalization::UnicodeNormalization;

use crate::limits::Limits;

/// A value flowing through the matcher: bytes, or a number (numeric fields and `length`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Val<'a> {
    Bytes(Cow<'a, [u8]>),
    Num(f64),
}

impl<'a> Val<'a> {
    /// The value as bytes (numbers in their shortest decimal form).
    pub(crate) fn bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Val::Bytes(b) => Cow::Borrowed(b.as_ref()),
            Val::Num(n) => Cow::Owned(format_num(*n).into_bytes()),
        }
    }

    /// The value as a number: numbers as such, bytes parsed as trimmed ASCII decimal.
    pub(crate) fn num(&self) -> Option<f64> {
        match self {
            Val::Num(n) => Some(*n),
            Val::Bytes(b) => {
                if b.len() > 64 {
                    return None;
                }
                let s = std::str::from_utf8(b).ok()?.trim();
                let n: f64 = s.parse().ok()?;
                n.is_finite().then_some(n)
            }
        }
    }
}

pub(crate) fn format_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// A transform applied to every value of a field before the operator.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Transform {
    /// Percent-decode once (`%2e` → `.`, `%u002e` → `.`). Invalid escapes are kept.
    UrlDecode,
    /// Percent-decode until the value stops changing, at most `max_decode_rounds` times.
    UrlDecodeAll,
    /// Unicode lower-case on valid UTF-8 runs; other bytes kept.
    Lowercase,
    /// Path normalisation on the part before `?`: `\` → `/`, repeated `/` collapsed, `.` and
    /// `..` segments resolved without climbing above the root.
    NormalizePath,
    /// Removes `;parameters` from each path segment (before `?`): `/a/..;x/b` → `/a/../b`.
    StripPathParams,
    /// Base64 decode (standard or URL-safe alphabet, padding optional). When the whole value
    /// is not base64, every embedded base64 run of at least `min_base64_run` characters is
    /// decoded into a separate value. Yields nothing when there is nothing to decode.
    Base64Decode,
    /// Hex decode: the whole value when it is hex (optional `0x`), otherwise every `\xHH`
    /// escape in place. Yields nothing when there is nothing to decode.
    HexDecode,
    /// Unicode NFKC normalisation on valid UTF-8 runs (folds full-width and compatibility
    /// characters: `／` → `/`).
    UnicodeNfkc,
    /// Replaces over-long UTF-8 encodings by the shortest form (`\xC0\xAE` → `.`).
    FoldOverlongUtf8,
    /// Decodes HTML character references: numeric ones and `&amp; &lt; &gt; &quot; &apos;`.
    HtmlEntityDecode,
    /// Collapses runs of ASCII white space into one space and trims.
    CompressWhitespace,
    /// Removes all ASCII white space.
    RemoveWhitespace,
    /// Trims ASCII white space at both ends.
    Trim,
    /// Removes every occurrence of the given ASCII characters.
    RemoveChars(Vec<u8>),
    /// Replaces the value by its length in bytes (a number).
    Length,
}

/// Names accepted in rule files, in documentation order.
pub const TRANSFORM_NAMES: &[&str] = &[
    "url_decode",
    "url_decode_all",
    "lowercase",
    "normalize_path",
    "strip_path_params",
    "base64_decode",
    "hex_decode",
    "unicode_nfkc",
    "fold_overlong_utf8",
    "html_entity_decode",
    "compress_whitespace",
    "remove_whitespace",
    "trim",
    "remove_chars",
    "length",
];

impl Transform {
    /// The rule-file name.
    pub fn name(&self) -> &'static str {
        match self {
            Transform::UrlDecode => "url_decode",
            Transform::UrlDecodeAll => "url_decode_all",
            Transform::Lowercase => "lowercase",
            Transform::NormalizePath => "normalize_path",
            Transform::StripPathParams => "strip_path_params",
            Transform::Base64Decode => "base64_decode",
            Transform::HexDecode => "hex_decode",
            Transform::UnicodeNfkc => "unicode_nfkc",
            Transform::FoldOverlongUtf8 => "fold_overlong_utf8",
            Transform::HtmlEntityDecode => "html_entity_decode",
            Transform::CompressWhitespace => "compress_whitespace",
            Transform::RemoveWhitespace => "remove_whitespace",
            Transform::Trim => "trim",
            Transform::RemoveChars(_) => "remove_chars",
            Transform::Length => "length",
        }
    }

    fn from_name(name: &str) -> Option<Transform> {
        Some(match name {
            "url_decode" => Transform::UrlDecode,
            "url_decode_all" => Transform::UrlDecodeAll,
            "lowercase" => Transform::Lowercase,
            "normalize_path" => Transform::NormalizePath,
            "strip_path_params" => Transform::StripPathParams,
            "base64_decode" => Transform::Base64Decode,
            "hex_decode" => Transform::HexDecode,
            "unicode_nfkc" => Transform::UnicodeNfkc,
            "fold_overlong_utf8" => Transform::FoldOverlongUtf8,
            "html_entity_decode" => Transform::HtmlEntityDecode,
            "compress_whitespace" => Transform::CompressWhitespace,
            "remove_whitespace" => Transform::RemoveWhitespace,
            "trim" => Transform::Trim,
            "length" => Transform::Length,
            _ => return None,
        })
    }
}

impl Serialize for Transform {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Transform::RemoveChars(chars) => {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("remove_chars", &String::from_utf8_lossy(chars))?;
                m.end()
            }
            other => s.serialize_str(other.name()),
        }
    }
}

impl<'de> Deserialize<'de> for Transform {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Transform;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a transform name or `{remove_chars: \"...\"}`")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Transform, E> {
                if v == "remove_chars" {
                    return Err(E::custom(
                        "transform `remove_chars` needs its characters: `{remove_chars: \"'\\\"\"}`",
                    ));
                }
                Transform::from_name(v).ok_or_else(|| {
                    E::custom(format!(
                        "unknown transform `{v}`, expected one of: {}",
                        TRANSFORM_NAMES.join(", ")
                    ))
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Transform, A::Error> {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::custom("empty transform map"));
                };
                if key != "remove_chars" {
                    return Err(de::Error::custom(format!(
                        "unknown parameterised transform `{key}`, expected `remove_chars`"
                    )));
                }
                let chars: String = map.next_value()?;
                if map.next_key::<String>()?.is_some() {
                    return Err(de::Error::custom(
                        "a parameterised transform map takes exactly one key",
                    ));
                }
                if chars.is_empty() {
                    return Err(de::Error::custom(
                        "`remove_chars` needs at least one character",
                    ));
                }
                if !chars.is_ascii() {
                    return Err(de::Error::custom(
                        "`remove_chars` accepts ASCII characters only",
                    ));
                }
                let mut bytes = chars.into_bytes();
                bytes.sort_unstable();
                bytes.dedup();
                Ok(Transform::RemoveChars(bytes))
            }
        }
        d.deserialize_any(V)
    }
}

/// Applies a chain of transforms to a list of values.
pub(crate) fn apply_chain<'a>(
    mut values: Vec<Val<'a>>,
    chain: &[Transform],
    limits: &Limits,
) -> Vec<Val<'a>> {
    // Room for transforms that yield several values, and never less than came in.
    let most = limits
        .max_values_per_field
        .saturating_mul(4)
        .max(values.len())
        .max(1);
    for t in chain {
        let mut next = Vec::with_capacity(values.len());
        for v in values {
            if next.len() >= most {
                break;
            }
            apply_one(v, t, limits, &mut next);
        }
        values = next;
    }
    values
}

fn apply_one<'a>(v: Val<'a>, t: &Transform, limits: &Limits, out: &mut Vec<Val<'a>>) {
    let cap = limits.max_value_len;
    if let Transform::Length = t {
        let len = v.bytes().len();
        out.push(Val::Num(len as f64));
        return;
    }
    let input = v.bytes();
    let input: &[u8] = input.as_ref();
    let produced: Vec<Vec<u8>> = match t {
        Transform::UrlDecode => vec![url_decode(input, cap)],
        Transform::UrlDecodeAll => vec![url_decode_all(input, cap, limits.max_decode_rounds)],
        Transform::Lowercase => vec![lowercase(input, cap)],
        Transform::NormalizePath => vec![normalize_path(input, cap)],
        Transform::StripPathParams => vec![strip_path_params(input, cap)],
        Transform::Base64Decode => base64_decode(
            input,
            cap,
            limits.min_base64_run.max(4),
            limits.max_transform_outputs,
        ),
        Transform::HexDecode => hex_decode(input, cap).into_iter().collect(),
        Transform::UnicodeNfkc => vec![nfkc(input, cap)],
        Transform::FoldOverlongUtf8 => vec![fold_overlong_utf8(input, cap)],
        Transform::HtmlEntityDecode => vec![html_entity_decode(input, cap)],
        Transform::CompressWhitespace => vec![compress_whitespace(input, cap)],
        Transform::RemoveWhitespace => {
            vec![cut(
                input.iter().copied().filter(|b| !is_ws(*b)).collect(),
                cap,
            )]
        }
        Transform::Trim => vec![trim(input).to_vec()],
        Transform::RemoveChars(set) => vec![cut(
            input
                .iter()
                .copied()
                .filter(|b| set.binary_search(b).is_err())
                .collect(),
            cap,
        )],
        Transform::Length => Vec::new(),
    };
    out.extend(produced.into_iter().map(|b| Val::Bytes(Cow::Owned(b))));
}

fn cut(mut v: Vec<u8>, cap: usize) -> Vec<u8> {
    v.truncate(cap);
    v
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|c| !is_ws(*c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !is_ws(*c)).map_or(start, |e| e + 1);
    b.get(start..end).unwrap_or(&[])
}

fn hex_val(b: Option<&u8>) -> Option<u8> {
    match b? {
        c @ b'0'..=b'9' => Some(c - b'0'),
        c @ b'a'..=b'f' => Some(c - b'a' + 10),
        c @ b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// Percent-decodes once. `%uXXXX` (IIS style) decodes to the UTF-8 of the code point.
pub(crate) fn url_decode(input: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    let mut i = 0usize;
    while i < input.len() && out.len() < cap {
        let b = input.get(i).copied().unwrap_or(0);
        if b == b'%' {
            if let (Some(h), Some(l)) = (hex_val(input.get(i + 1)), hex_val(input.get(i + 2))) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
            if matches!(input.get(i + 1), Some(b'u' | b'U')) {
                let digits = [
                    hex_val(input.get(i + 2)),
                    hex_val(input.get(i + 3)),
                    hex_val(input.get(i + 4)),
                    hex_val(input.get(i + 5)),
                ];
                if digits.iter().all(Option::is_some) {
                    let cp = digits
                        .iter()
                        .fold(0u32, |acc, d| (acc << 4) | u32::from(d.unwrap_or(0)));
                    if let Some(c) = char::from_u32(cp) {
                        push_char(&mut out, c);
                        i += 6;
                        continue;
                    }
                }
            }
        }
        out.push(b);
        i += 1;
    }
    out.truncate(cap);
    out
}

/// Percent-decodes until fix-point, at most `rounds` times.
pub(crate) fn url_decode_all(input: &[u8], cap: usize, rounds: usize) -> Vec<u8> {
    let mut cur = input.get(..input.len().min(cap)).unwrap_or(&[]).to_vec();
    for _ in 0..rounds {
        if !cur.contains(&b'%') {
            break;
        }
        let next = url_decode(&cur, cap);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Applies `f` to each valid UTF-8 run, copying invalid bytes unchanged.
fn map_utf8_runs(input: &[u8], cap: usize, mut f: impl FnMut(&str, &mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    for chunk in input.utf8_chunks() {
        if out.len() >= cap {
            break;
        }
        f(chunk.valid(), &mut out);
        out.extend_from_slice(chunk.invalid());
    }
    out.truncate(cap);
    out
}

pub(crate) fn lowercase(input: &[u8], cap: usize) -> Vec<u8> {
    if input.is_ascii() {
        let mut v = input.get(..input.len().min(cap)).unwrap_or(&[]).to_vec();
        v.make_ascii_lowercase();
        return v;
    }
    map_utf8_runs(input, cap, |s, out| {
        for c in s.chars() {
            if out.len() >= cap {
                break;
            }
            for l in c.to_lowercase() {
                push_char(out, l);
            }
        }
    })
}

fn nfkc(input: &[u8], cap: usize) -> Vec<u8> {
    if input.is_ascii() {
        return input.get(..input.len().min(cap)).unwrap_or(&[]).to_vec();
    }
    map_utf8_runs(input, cap, |s, out| {
        for c in s.nfkc() {
            if out.len() >= cap {
                break;
            }
            push_char(out, c);
        }
    })
}

fn split_query(input: &[u8]) -> (&[u8], &[u8]) {
    match input.iter().position(|b| *b == b'?') {
        Some(q) => (input.get(..q).unwrap_or(&[]), input.get(q..).unwrap_or(&[])),
        None => (input, &[]),
    }
}

pub(crate) fn normalize_path(input: &[u8], cap: usize) -> Vec<u8> {
    let (path, rest) = split_query(input);
    let path: Vec<u8> = path
        .iter()
        .map(|b| if *b == b'\\' { b'/' } else { *b })
        .collect();
    let absolute = path.first() == Some(&b'/');
    let mut segs: Vec<&[u8]> = Vec::new();
    let mut trailing = false;
    for seg in path.split(|b| *b == b'/') {
        match seg {
            b"" => trailing = true,
            b"." => trailing = true,
            b".." => {
                segs.pop();
                trailing = true;
            }
            s => {
                segs.push(s);
                trailing = false;
            }
        }
    }
    let mut out = Vec::with_capacity(path.len() + rest.len());
    if absolute {
        out.push(b'/');
    }
    for (i, s) in segs.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(s);
    }
    if trailing && !segs.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(rest);
    cut(out, cap)
}

fn strip_path_params(input: &[u8], cap: usize) -> Vec<u8> {
    let (path, rest) = split_query(input);
    let mut out = Vec::with_capacity(input.len());
    let mut skipping = false;
    for b in path {
        match *b {
            b'/' => {
                skipping = false;
                out.push(b'/');
            }
            b';' => skipping = true,
            c if !skipping => out.push(c),
            _ => {}
        }
    }
    out.extend_from_slice(rest);
    cut(out, cap)
}

const B64_CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const B64_STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, B64_CONFIG);
const B64_URL: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, B64_CONFIG);

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

fn b64_decode_run(run: &[u8]) -> Option<Vec<u8>> {
    let mut body: Vec<u8> = run.iter().copied().filter(|b| *b != b'=').collect();
    if body.len() % 4 == 1 {
        body.pop();
    }
    if body.is_empty() {
        return None;
    }
    let url = body.iter().any(|b| matches!(b, b'-' | b'_'));
    let std = body.iter().any(|b| matches!(b, b'+' | b'/'));
    if url && std {
        return None;
    }
    let engine = if url { &B64_URL } else { &B64_STANDARD };
    engine.decode(&body).ok()
}

fn base64_decode(input: &[u8], cap: usize, min_run: usize, max_out: usize) -> Vec<Vec<u8>> {
    let input = input
        .get(..input.len().min(cap.saturating_mul(2)))
        .unwrap_or(&[]);
    let compact: Vec<u8> = trim(input).iter().copied().filter(|b| !is_ws(*b)).collect();
    if !compact.is_empty()
        && compact.iter().all(|b| is_b64(*b))
        && let Some(d) = b64_decode_run(&compact)
    {
        return vec![cut(d, cap)];
    }
    let mut outs = Vec::new();
    let mut i = 0usize;
    while i < input.len() && outs.len() < max_out {
        if !input.get(i).is_some_and(|b| is_b64(*b)) {
            i += 1;
            continue;
        }
        let start = i;
        while input.get(i).is_some_and(|b| is_b64(*b)) {
            i += 1;
        }
        let run = input.get(start..i).unwrap_or(&[]);
        if run.len() >= min_run
            && let Some(d) = b64_decode_run(run)
        {
            outs.push(cut(d, cap));
        }
    }
    outs
}

fn hex_decode(input: &[u8], cap: usize) -> Option<Vec<u8>> {
    let t = trim(input);
    let digits = t
        .strip_prefix(b"0x")
        .or_else(|| t.strip_prefix(b"0X"))
        .unwrap_or(t);
    if !digits.is_empty()
        && digits.len().is_multiple_of(2)
        && digits.iter().all(u8::is_ascii_hexdigit)
    {
        let out: Vec<u8> = digits
            .chunks(2)
            .take(cap)
            .map(|p| (hex_val(p.first()).unwrap_or(0) << 4) | hex_val(p.get(1)).unwrap_or(0))
            .collect();
        return Some(out);
    }
    let mut out = Vec::with_capacity(input.len().min(cap));
    let mut found = false;
    let mut i = 0usize;
    while i < input.len() && out.len() < cap {
        if input.get(i) == Some(&b'\\')
            && matches!(input.get(i + 1), Some(b'x' | b'X'))
            && let (Some(h), Some(l)) = (hex_val(input.get(i + 2)), hex_val(input.get(i + 3)))
        {
            out.push((h << 4) | l);
            found = true;
            i += 4;
            continue;
        }
        out.push(input.get(i).copied().unwrap_or(0));
        i += 1;
    }
    found.then_some(out)
}

pub(crate) fn fold_overlong_utf8(input: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    let mut i = 0usize;
    while i < input.len() && out.len() < cap {
        let b0 = input.get(i).copied().unwrap_or(0);
        let (len, init, min) = match b0 {
            0xC0..=0xDF => (2usize, u32::from(b0 & 0x1F), 0x80u32),
            0xE0..=0xEF => (3, u32::from(b0 & 0x0F), 0x800),
            0xF0..=0xF7 => (4, u32::from(b0 & 0x07), 0x10000),
            _ => {
                out.push(b0);
                i += 1;
                continue;
            }
        };
        let mut cp = init;
        let mut ok = true;
        for k in 1..len {
            match input.get(i + k) {
                Some(c) if (0x80..=0xBF).contains(c) => cp = (cp << 6) | u32::from(c & 0x3F),
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok
            && cp < min
            && let Some(c) = char::from_u32(cp)
        {
            push_char(&mut out, c);
            i += len;
            continue;
        }
        out.push(b0);
        i += 1;
    }
    cut(out, cap)
}

fn html_entity_decode(input: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    let mut i = 0usize;
    while i < input.len() && out.len() < cap {
        let b = input.get(i).copied().unwrap_or(0);
        if b == b'&'
            && let Some((c, used)) = parse_entity(input.get(i + 1..).unwrap_or(&[]))
        {
            push_char(&mut out, c);
            i += 1 + used;
            continue;
        }
        out.push(b);
        i += 1;
    }
    cut(out, cap)
}

/// Parses the entity after `&`; returns the character and the bytes consumed.
fn parse_entity(s: &[u8]) -> Option<(char, usize)> {
    for (name, c) in [
        (&b"amp;"[..], '&'),
        (b"lt;", '<'),
        (b"gt;", '>'),
        (b"quot;", '"'),
        (b"apos;", '\''),
    ] {
        if s.starts_with(name) {
            return Some((c, name.len()));
        }
    }
    if s.first() != Some(&b'#') {
        return None;
    }
    let (hex, start) = match s.get(1) {
        Some(b'x' | b'X') => (true, 2usize),
        _ => (false, 1usize),
    };
    let mut cp: u32 = 0;
    let mut n = 0usize;
    while let Some(d) = s.get(start + n) {
        let v = if hex {
            match hex_val(Some(d)) {
                Some(v) => u32::from(v),
                None => break,
            }
        } else if d.is_ascii_digit() {
            u32::from(d - b'0')
        } else {
            break;
        };
        cp = cp.checked_mul(if hex { 16 } else { 10 })?.checked_add(v)?;
        if cp > 0x10FFFF {
            return None;
        }
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let mut used = start + n;
    if s.get(used) == Some(&b';') {
        used += 1;
    }
    char::from_u32(cp).map(|c| (c, used))
}

fn compress_whitespace(input: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    let mut in_ws = false;
    for b in trim(input) {
        if is_ws(*b) {
            if !in_ws {
                out.push(b' ');
            }
            in_ws = true;
        } else {
            out.push(*b);
            in_ws = false;
        }
        if out.len() >= cap {
            break;
        }
    }
    cut(out, cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(t: Transform, input: &[u8]) -> Vec<Vec<u8>> {
        let limits = Limits::default();
        apply_chain(vec![Val::Bytes(Cow::Borrowed(input))], &[t], &limits)
            .into_iter()
            .map(|v| v.bytes().into_owned())
            .collect()
    }

    fn one(t: Transform, input: &[u8]) -> Vec<u8> {
        let mut v = run(t, input);
        assert_eq!(v.len(), 1, "expected one output");
        v.remove(0)
    }

    #[test]
    fn url_decoding() {
        assert_eq!(one(Transform::UrlDecode, b"%2e%2E/%41%zz%"), b"../A%zz%");
        assert_eq!(one(Transform::UrlDecode, b"%u002e%u002E"), b"..");
        assert_eq!(one(Transform::UrlDecode, b"%252e"), b"%2e");
        assert_eq!(one(Transform::UrlDecodeAll, b"%25252e"), b".");
        assert_eq!(one(Transform::UrlDecodeAll, b"%%%"), b"%%%");
    }

    #[test]
    fn url_decode_all_is_bounded() {
        // 10 levels of encoding; only max_decode_rounds (8) are undone.
        let mut s = b".".to_vec();
        for _ in 0..10 {
            s = s
                .iter()
                .flat_map(|b| format!("%{b:02X}").into_bytes())
                .collect();
        }
        let out = one(Transform::UrlDecodeAll, &s);
        assert_ne!(out, b".");
        assert!(out.starts_with(b"%"));
    }

    #[test]
    fn lowercase_unicode_and_invalid_bytes() {
        assert_eq!(
            one(Transform::Lowercase, b"ABC\xff\xC3\x89"),
            b"abc\xff\xC3\xA9"
        );
    }

    #[test]
    fn path_normalisation() {
        assert_eq!(one(Transform::NormalizePath, b"/a//b/./c/../d"), b"/a/b/d");
        assert_eq!(
            one(Transform::NormalizePath, b"/../../etc/passwd"),
            b"/etc/passwd"
        );
        assert_eq!(
            one(Transform::NormalizePath, b"\\a\\..\\b/?x=/../y"),
            b"/b/?x=/../y"
        );
        assert_eq!(one(Transform::NormalizePath, b"/a/b/"), b"/a/b/");
        assert_eq!(one(Transform::NormalizePath, b"/a/b/.."), b"/a/");
        assert_eq!(one(Transform::NormalizePath, b"/"), b"/");
        assert_eq!(
            one(Transform::StripPathParams, b"/a/..;x=1/b;j?q;r"),
            b"/a/../b?q;r"
        );
    }

    #[test]
    fn base64_whole_and_embedded() {
        assert_eq!(
            one(Transform::Base64Decode, b"aGVsbG8gd29ybGQ="),
            b"hello world"
        );
        assert_eq!(
            one(Transform::Base64Decode, b"aGVsbG8gd29ybGQ"),
            b"hello world"
        );
        assert_eq!(one(Transform::Base64Decode, b"aGk_Pz8-"), b"hi???>");
        let encoded = B64_STANDARD.encode(b"curl http://example.invalid");
        let outs = run(
            Transform::Base64Decode,
            format!("echo {encoded} | base64 -d | sh").as_bytes(),
        );
        assert!(outs.iter().any(|o| o == b"curl http://example.invalid"));
        assert!(run(Transform::Base64Decode, b"!!!").is_empty());
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(
            one(Transform::HexDecode, b"0x2f6574632f706173737764"),
            b"/etc/passwd"
        );
        assert_eq!(one(Transform::HexDecode, b"a\\x2fb\\x2Fc"), b"a/b/c");
        assert!(run(Transform::HexDecode, b"abc").is_empty());
    }

    #[test]
    fn unicode_and_overlong() {
        assert_eq!(one(Transform::UnicodeNfkc, "／ｅｔｃ".as_bytes()), b"/etc");
        assert_eq!(
            one(Transform::FoldOverlongUtf8, b"\xC0\xAE\xC0\xAE\xC0\xAF"),
            b"../"
        );
        assert_eq!(one(Transform::FoldOverlongUtf8, b"\xE0\x80\xAE"), b".");
        // A valid two-byte sequence is untouched; a truncated one is kept as-is.
        assert_eq!(
            one(Transform::FoldOverlongUtf8, b"\xC3\xA9\xC0"),
            b"\xC3\xA9\xC0"
        );
    }

    #[test]
    fn html_and_whitespace() {
        assert_eq!(
            one(
                Transform::HtmlEntityDecode,
                b"&lt;a&gt;&#47;&#x2F;&amp;&bogus;&#;"
            ),
            b"<a>//&&bogus;&#;"
        );
        assert_eq!(
            one(Transform::CompressWhitespace, b"  wget \t\n x  "),
            b"wget x"
        );
        assert_eq!(one(Transform::RemoveWhitespace, b" w g\tet "), b"wget");
        assert_eq!(one(Transform::Trim, b"\t x \n"), b"x");
        assert_eq!(
            one(Transform::RemoveChars(vec![b'"', b'\'']), b"w'g\"et"),
            b"wget"
        );
    }

    #[test]
    fn length_is_numeric() {
        let limits = Limits::default();
        let v = apply_chain(
            vec![Val::Bytes(Cow::Borrowed(b"abcd"))],
            &[Transform::Length],
            &limits,
        );
        assert_eq!(v, vec![Val::Num(4.0)]);
    }

    #[test]
    fn outputs_are_capped() {
        let limits = Limits {
            max_value_len: 8,
            ..Limits::default()
        };
        let input = "İ".repeat(100);
        let v = apply_chain(
            vec![Val::Bytes(Cow::Owned(input.into_bytes()))],
            &[Transform::Lowercase, Transform::UnicodeNfkc],
            &limits,
        );
        assert!(v.iter().all(|x| x.bytes().len() <= 8));
    }
}
