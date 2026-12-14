//! Recognisers used by classification: date formats, alphabets, structures, entropy, and the
//! encodings through which persona facts and request bytes are reflected.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

use base64::Engine as _;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------------------------

/// A date or time format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DateFormat {
    /// `Sun, 06 Nov 1994 08:49:37 GMT` and RFC 5322 variants (`+0100`, no weekday, no seconds).
    Imf,
    /// `Sunday, 06-Nov-94 08:49:37 GMT`, Netscape cookie `Thu, 01-Jan-1970 00:00:01 GMT`.
    Rfc850,
    /// `Sun Nov  6 08:49:37 1994`.
    Asctime,
    /// `2026-12-14T18:39:00Z`, `2026-12-14 18:39:00.123+01:00`.
    Iso8601,
    /// `Dec 14 18:39:00` (no year).
    Syslog,
    /// `18:39:00` alone.
    TimeOfDay,
}

/// The details of a date's spelling that a faithful generator must reproduce.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DateStyle {
    pub format: DateFormat,
    /// Zone token as written (`GMT`, `+0100`, `Z`…), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    pub weekday: bool,
    pub seconds: bool,
    /// Digits of the fractional second (ISO 8601).
    #[serde(default)]
    pub frac_digits: usize,
    /// Separator between date and time for ISO 8601 (`T` or space).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sep: Option<String>,
}

/// A date found in a byte string.
#[derive(Clone, Debug, PartialEq)]
pub struct DateMatch {
    pub range: Range<usize>,
    pub style: DateStyle,
    year: Option<i32>,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
    frac: f64,
    /// Zone offset in seconds east of UTC, when the zone says so.
    offset_s: Option<i64>,
}

impl DateMatch {
    /// Unix seconds; `default_year` completes formats without a year. `None` for times of day
    /// and impossible dates.
    pub fn unix(&self, default_year: i32) -> Option<f64> {
        if self.style.format == DateFormat::TimeOfDay {
            return None;
        }
        let year = self.year.unwrap_or(default_year);
        let month = time::Month::try_from(self.month).ok()?;
        let date = time::Date::from_calendar_date(year, month, self.day).ok()?;
        let t = time::Time::from_hms(self.hour, self.min, self.sec).ok()?;
        let base = time::PrimitiveDateTime::new(date, t)
            .assume_utc()
            .unix_timestamp();
        Some(base as f64 + self.frac - self.offset_s.unwrap_or(0) as f64)
    }

    /// Seconds since midnight of the written time.
    pub fn seconds_of_day(&self) -> i64 {
        i64::from(self.hour) * 3600 + i64::from(self.min) * 60 + i64::from(self.sec)
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn month_num(m: &[u8]) -> Option<u8> {
    MONTHS
        .iter()
        .position(|x| x.as_bytes() == m)
        .and_then(|i| u8::try_from(i + 1).ok())
}

const MON: &str = "(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)";

fn re(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

static RE_IMF: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(&format!(
        r"(?-u)\b(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun), )?(\d{{1,2}}) {MON} (\d{{4}}) (\d{{2}}):(\d{{2}})(?::(\d{{2}}))? (GMT|UTC|UT|Z|[+-]\d{{4}})\b"
    ))
});
static RE_850: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(&format!(
        r"(?-u)\b(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{{2}})-{MON}-(\d{{4}}|\d{{2}}) (\d{{2}}):(\d{{2}}):(\d{{2}}) (GMT|UTC)\b"
    ))
});
static RE_ASCTIME: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(&format!(
        r"(?-u)\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun) {MON} ([ \d]\d) (\d{{2}}):(\d{{2}}):(\d{{2}}) (\d{{4}})\b"
    ))
});
static RE_ISO: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(
        r"(?-u)\b(\d{4})-(\d{2})-(\d{2})([T ])(\d{2}):(\d{2})(?::(\d{2}))?(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?",
    )
});
static RE_SYSLOG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(&format!(
        r"(?-u)\b{MON} ([ \d]\d) (\d{{2}}):(\d{{2}}):(\d{{2}})\b"
    ))
});
static RE_TOD: LazyLock<Option<Regex>> =
    LazyLock::new(|| re(r"(?-u)(?:^|[^\d:])((\d{2}):(\d{2}):(\d{2}))(?:$|[^\d:])"));

fn num<T: std::str::FromStr>(c: Option<regex::bytes::Match<'_>>) -> Option<T> {
    std::str::from_utf8(c?.as_bytes()).ok()?.trim().parse().ok()
}

fn text(c: Option<regex::bytes::Match<'_>>) -> Option<String> {
    c.map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
}

fn zone_offset(z: &str) -> Option<i64> {
    match z {
        "GMT" | "UTC" | "UT" | "Z" => Some(0),
        _ => {
            let sign = match z.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let digits: String = z.chars().filter(char::is_ascii_digit).collect();
            let h: i64 = digits.get(..2)?.parse().ok()?;
            let m: i64 = digits.get(2..4)?.parse().ok()?;
            Some(sign * (h * 3600 + m * 60))
        }
    }
}

fn overlaps(taken: &[Range<usize>], r: &Range<usize>) -> bool {
    taken.iter().any(|t| t.start < r.end && r.start < t.end)
}

/// Finds every date in `data`, most specific formats first, without overlaps, in order.
pub fn find_dates(data: &[u8]) -> Vec<DateMatch> {
    let mut out: Vec<DateMatch> = Vec::new();
    let mut taken: Vec<Range<usize>> = Vec::new();
    let mut push = |m: DateMatch, out: &mut Vec<DateMatch>| {
        if !overlaps(&taken, &m.range) && m.month >= 1 && m.month <= 12 && m.day <= 31 {
            taken.push(m.range.clone());
            out.push(m);
        }
    };
    if let Some(r) = RE_IMF.as_ref() {
        for c in r.captures_iter(data) {
            let Some(all) = c.get(0) else { continue };
            let zone = text(c.get(8)).unwrap_or_default();
            let m = DateMatch {
                range: all.range(),
                style: DateStyle {
                    format: DateFormat::Imf,
                    zone: Some(zone.clone()),
                    weekday: c.get(1).is_some(),
                    seconds: c.get(7).is_some(),
                    frac_digits: 0,
                    sep: None,
                },
                year: num(c.get(4)),
                month: c.get(3).and_then(|m| month_num(m.as_bytes())).unwrap_or(0),
                day: num(c.get(2)).unwrap_or(0),
                hour: num(c.get(5)).unwrap_or(0),
                min: num(c.get(6)).unwrap_or(0),
                sec: num(c.get(7)).unwrap_or(0),
                frac: 0.0,
                offset_s: zone_offset(&zone),
            };
            push(m, &mut out);
        }
    }
    if let Some(r) = RE_850.as_ref() {
        for c in r.captures_iter(data) {
            let Some(all) = c.get(0) else { continue };
            let y: Option<i32> = num(c.get(4));
            let year = y.map(|y| {
                if y < 70 {
                    y + 2000
                } else if y < 100 {
                    y + 1900
                } else {
                    y
                }
            });
            let m = DateMatch {
                range: all.range(),
                style: DateStyle {
                    format: DateFormat::Rfc850,
                    zone: text(c.get(8)),
                    weekday: true,
                    seconds: true,
                    frac_digits: 0,
                    sep: c.get(4).map(|m| format!("y{}", m.as_bytes().len())),
                },
                year,
                month: c.get(3).and_then(|m| month_num(m.as_bytes())).unwrap_or(0),
                day: num(c.get(2)).unwrap_or(0),
                hour: num(c.get(5)).unwrap_or(0),
                min: num(c.get(6)).unwrap_or(0),
                sec: num(c.get(7)).unwrap_or(0),
                frac: 0.0,
                offset_s: Some(0),
            };
            push(m, &mut out);
        }
    }
    if let Some(r) = RE_ASCTIME.as_ref() {
        for c in r.captures_iter(data) {
            let Some(all) = c.get(0) else { continue };
            let m = DateMatch {
                range: all.range(),
                style: DateStyle {
                    format: DateFormat::Asctime,
                    zone: None,
                    weekday: true,
                    seconds: true,
                    frac_digits: 0,
                    sep: None,
                },
                year: num(c.get(7)),
                month: c.get(2).and_then(|m| month_num(m.as_bytes())).unwrap_or(0),
                day: num(c.get(3)).unwrap_or(0),
                hour: num(c.get(4)).unwrap_or(0),
                min: num(c.get(5)).unwrap_or(0),
                sec: num(c.get(6)).unwrap_or(0),
                frac: 0.0,
                offset_s: None,
            };
            push(m, &mut out);
        }
    }
    if let Some(r) = RE_ISO.as_ref() {
        for c in r.captures_iter(data) {
            let Some(all) = c.get(0) else { continue };
            let frac_s = text(c.get(8)).unwrap_or_default();
            let frac = if frac_s.is_empty() {
                0.0
            } else {
                format!("0.{frac_s}").parse().unwrap_or(0.0)
            };
            let zone = text(c.get(9));
            let m = DateMatch {
                range: all.range(),
                style: DateStyle {
                    format: DateFormat::Iso8601,
                    zone: zone.clone(),
                    weekday: false,
                    seconds: c.get(7).is_some(),
                    frac_digits: frac_s.len(),
                    sep: text(c.get(4)),
                },
                year: num(c.get(1)),
                month: num(c.get(2)).unwrap_or(0),
                day: num(c.get(3)).unwrap_or(0),
                hour: num(c.get(5)).unwrap_or(0),
                min: num(c.get(6)).unwrap_or(0),
                sec: num(c.get(7)).unwrap_or(0),
                frac,
                offset_s: zone.as_deref().and_then(zone_offset),
            };
            push(m, &mut out);
        }
    }
    if let Some(r) = RE_SYSLOG.as_ref() {
        for c in r.captures_iter(data) {
            let Some(all) = c.get(0) else { continue };
            let m = DateMatch {
                range: all.range(),
                style: DateStyle {
                    format: DateFormat::Syslog,
                    zone: None,
                    weekday: false,
                    seconds: true,
                    frac_digits: 0,
                    sep: None,
                },
                year: None,
                month: c.get(1).and_then(|m| month_num(m.as_bytes())).unwrap_or(0),
                day: num(c.get(2)).unwrap_or(0),
                hour: num(c.get(3)).unwrap_or(0),
                min: num(c.get(4)).unwrap_or(0),
                sec: num(c.get(5)).unwrap_or(0),
                frac: 0.0,
                offset_s: None,
            };
            push(m, &mut out);
        }
    }
    if let Some(r) = RE_TOD.as_ref() {
        for c in r.captures_iter(data) {
            let Some(g) = c.get(1) else { continue };
            let hour: u8 = num(c.get(2)).unwrap_or(99);
            let min: u8 = num(c.get(3)).unwrap_or(99);
            let sec: u8 = num(c.get(4)).unwrap_or(99);
            if hour > 23 || min > 59 || sec > 60 {
                continue;
            }
            let m = DateMatch {
                range: g.range(),
                style: DateStyle {
                    format: DateFormat::TimeOfDay,
                    zone: None,
                    weekday: false,
                    seconds: true,
                    frac_digits: 0,
                    sep: None,
                },
                year: None,
                month: 1,
                day: 1,
                hour,
                min,
                sec,
                frac: 0.0,
                offset_s: None,
            };
            push(m, &mut out);
        }
    }
    out.sort_by_key(|m| m.range.start);
    out
}

/// Year of a Unix time (UTC), for formats without a year.
pub fn year_of(unix: f64) -> i32 {
    time::OffsetDateTime::from_unix_timestamp(unix as i64)
        .map(|t| t.year())
        .unwrap_or(1970)
}

// ---------------------------------------------------------------------------------------------
// Alphabets, structures, entropy
// ---------------------------------------------------------------------------------------------

/// Smallest named character class containing every byte of a set of values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Alphabet {
    Digits,
    HexLower,
    HexUpper,
    Lower,
    Upper,
    AlnumLower,
    AlnumUpper,
    HexMixed,
    Alpha,
    Alnum,
    Base64Url,
    Base64,
    Printable,
    Bytes,
}

impl Alphabet {
    const ORDER: [Alphabet; 14] = [
        Alphabet::Digits,
        Alphabet::HexLower,
        Alphabet::HexUpper,
        Alphabet::Lower,
        Alphabet::Upper,
        Alphabet::AlnumLower,
        Alphabet::AlnumUpper,
        Alphabet::HexMixed,
        Alphabet::Alpha,
        Alphabet::Alnum,
        Alphabet::Base64Url,
        Alphabet::Base64,
        Alphabet::Printable,
        Alphabet::Bytes,
    ];

    /// Whether `b` belongs to the class.
    pub fn contains(self, b: u8) -> bool {
        match self {
            Alphabet::Digits => b.is_ascii_digit(),
            Alphabet::HexLower => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
            Alphabet::HexUpper => b.is_ascii_digit() || (b'A'..=b'F').contains(&b),
            Alphabet::Lower => b.is_ascii_lowercase(),
            Alphabet::Upper => b.is_ascii_uppercase(),
            Alphabet::AlnumLower => b.is_ascii_digit() || b.is_ascii_lowercase(),
            Alphabet::AlnumUpper => b.is_ascii_digit() || b.is_ascii_uppercase(),
            Alphabet::HexMixed => b.is_ascii_hexdigit(),
            Alphabet::Alpha => b.is_ascii_alphabetic(),
            Alphabet::Alnum => b.is_ascii_alphanumeric(),
            Alphabet::Base64Url => b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=',
            Alphabet::Base64 => b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=',
            Alphabet::Printable => (0x20..=0x7e).contains(&b),
            Alphabet::Bytes => true,
        }
    }

    /// Number of symbols.
    pub fn size(self) -> usize {
        match self {
            Alphabet::Digits => 10,
            Alphabet::HexLower | Alphabet::HexUpper => 16,
            Alphabet::HexMixed => 22,
            Alphabet::Lower | Alphabet::Upper => 26,
            Alphabet::AlnumLower | Alphabet::AlnumUpper => 36,
            Alphabet::Alpha => 52,
            Alphabet::Alnum => 62,
            Alphabet::Base64Url | Alphabet::Base64 => 64,
            Alphabet::Printable => 95,
            Alphabet::Bytes => 256,
        }
    }

    /// The smallest class containing every byte of every value.
    pub fn of<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Alphabet {
        let mut seen = [false; 256];
        for v in values {
            for &b in v {
                if let Some(s) = seen.get_mut(usize::from(b)) {
                    *s = true;
                }
            }
        }
        Self::ORDER
            .iter()
            .copied()
            .find(|a| {
                seen.iter()
                    .enumerate()
                    .all(|(b, &s)| !s || a.contains(u8::try_from(b).unwrap_or(0)))
            })
            .unwrap_or(Alphabet::Bytes)
    }
}

/// Recognised structure of a set of values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Structure {
    /// `8-4-4-4-12` hexadecimal; `version` is the version nibble when it is constant.
    Uuid {
        version: Option<char>,
        upper: bool,
    },
    Decimal,
    Hex,
    Base64 {
        padded: bool,
    },
    Base64Url,
    Token,
    Text,
    Binary,
}

static RE_UUID: LazyLock<Option<Regex>> = LazyLock::new(|| {
    re(r"(?-u)^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
});

impl Structure {
    /// Detects the structure of `values`.
    pub fn of(values: &[&[u8]]) -> Structure {
        if values.is_empty() {
            return Structure::Binary;
        }
        if let Some(r) = RE_UUID.as_ref()
            && values.iter().all(|v| r.is_match(v))
        {
            let first = values.first().and_then(|v| v.get(14)).copied();
            let version = first
                .filter(|c| values.iter().all(|v| v.get(14) == Some(c)))
                .map(char::from);
            let upper = values.iter().any(|v| v.iter().any(u8::is_ascii_uppercase));
            return Structure::Uuid { version, upper };
        }
        let all = |f: fn(u8) -> bool| {
            values
                .iter()
                .all(|v| !v.is_empty() && v.iter().all(|&b| f(b)))
        };
        if all(|b| b.is_ascii_digit()) {
            return Structure::Decimal;
        }
        if all(|b| b.is_ascii_hexdigit()) {
            return Structure::Hex;
        }
        if all(|b| b.is_ascii_alphanumeric()) {
            return Structure::Token;
        }
        if all(|b| Alphabet::Base64.contains(b)) {
            let padded = values.iter().any(|v| v.ends_with(b"="));
            return Structure::Base64 { padded };
        }
        if all(|b| Alphabet::Base64Url.contains(b)) {
            return Structure::Base64Url;
        }
        if all(|b| Alphabet::Printable.contains(b)) {
            return Structure::Text;
        }
        Structure::Binary
    }

    /// Whether `v` has this structure.
    pub fn accepts(&self, v: &[u8]) -> bool {
        match self {
            Structure::Uuid { version, .. } => {
                RE_UUID.as_ref().is_some_and(|r| r.is_match(v))
                    && version.is_none_or(|c| v.get(14).map(|&b| char::from(b)) == Some(c))
            }
            Structure::Decimal => !v.is_empty() && v.iter().all(u8::is_ascii_digit),
            Structure::Hex => !v.is_empty() && v.iter().all(u8::is_ascii_hexdigit),
            Structure::Token => !v.is_empty() && v.iter().all(u8::is_ascii_alphanumeric),
            Structure::Base64 { .. } => v.iter().all(|&b| Alphabet::Base64.contains(b)),
            Structure::Base64Url => v.iter().all(|&b| Alphabet::Base64Url.contains(b)),
            Structure::Text => v.iter().all(|&b| Alphabet::Printable.contains(b)),
            Structure::Binary => true,
        }
    }
}

/// Entropy estimate of a random field.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entropy {
    /// log2 of the alphabet size: the ceiling per character.
    pub max_bits_per_char: f64,
    /// Shannon entropy of the pooled characters.
    pub observed_bits_per_char: f64,
    /// `observed_bits_per_char` times the mean number of non-fixed characters.
    pub estimated_bits: f64,
}

/// Shannon entropy (bits per symbol) of the pooled bytes of `values`.
pub fn shannon(values: &[&[u8]]) -> f64 {
    let mut counts: BTreeMap<u8, usize> = BTreeMap::new();
    let mut total = 0usize;
    for v in values {
        for &b in *v {
            *counts.entry(b).or_insert(0) += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

/// Positions with the same byte in every value (fixed-length values only, at least five samples,
/// and only when chance agreement is unlikely).
pub fn fixed_positions(values: &[&[u8]], alphabet: Alphabet) -> Vec<(usize, u8)> {
    let Some(first) = values.first() else {
        return Vec::new();
    };
    if values.len() < 5 || values.iter().any(|v| v.len() != first.len()) {
        return Vec::new();
    }
    let k = alphabet.size().max(2) as f64;
    let n = (values.len() - 1) as f64;
    let chance = first.len() as f64 * k.powf(-n);
    if chance > 0.01 {
        return Vec::new();
    }
    first
        .iter()
        .enumerate()
        .filter(|(i, b)| values.iter().all(|v| v.get(*i) == Some(*b)))
        .map(|(i, b)| (i, *b))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Encodings of reflected values
// ---------------------------------------------------------------------------------------------

/// How a persona fact or a request value appears in a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transform {
    Identity,
    Lower,
    Upper,
    /// First DNS label (`web01` of `web01.corp.example`).
    FirstLabel,
    /// First DNS label in upper case (NetBIOS style).
    FirstLabelUpper,
    Hex,
    HexUpper,
    Base64,
    /// Percent-encoding of everything but unreserved characters.
    UrlEncoded,
}

impl Transform {
    /// Every transform, identity first.
    pub const ALL: [Transform; 9] = [
        Transform::Identity,
        Transform::Lower,
        Transform::Upper,
        Transform::FirstLabel,
        Transform::FirstLabelUpper,
        Transform::Hex,
        Transform::HexUpper,
        Transform::Base64,
        Transform::UrlEncoded,
    ];

    /// Applies the transform.
    pub fn apply(self, s: &str) -> String {
        match self {
            Transform::Identity => s.to_owned(),
            Transform::Lower => s.to_ascii_lowercase(),
            Transform::Upper => s.to_ascii_uppercase(),
            Transform::FirstLabel => s.split('.').next().unwrap_or("").to_owned(),
            Transform::FirstLabelUpper => s.split('.').next().unwrap_or("").to_ascii_uppercase(),
            Transform::Hex => hex::encode(s.as_bytes()),
            Transform::HexUpper => hex::encode_upper(s.as_bytes()),
            Transform::Base64 => base64::engine::general_purpose::STANDARD.encode(s.as_bytes()),
            Transform::UrlEncoded => {
                let mut out = String::new();
                for b in s.bytes() {
                    if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                        out.push(char::from(b));
                    } else {
                        out.push_str(&format!("%{b:02X}"));
                    }
                }
                out
            }
        }
    }

    /// Whether the transform is meaningful for `s` (skips no-op duplicates of identity).
    pub fn distinct_for(self, s: &str) -> bool {
        self == Transform::Identity || self.apply(s) != s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(s: &str) -> DateMatch {
        let v = find_dates(s.as_bytes());
        assert_eq!(v.len(), 1, "{s}: {v:?}");
        v.into_iter().next().unwrap()
    }

    #[test]
    fn date_formats() {
        let m = one("Date: Mon, 14 Dec 2026 18:39:00 GMT\r\n");
        assert_eq!(m.style.format, DateFormat::Imf);
        assert_eq!(m.range, 6..35);
        assert_eq!(m.unix(1970).unwrap(), 1_797_273_540.0);
        let m = one("x Mon, 14 Dec 2026 19:39:00 +0100 y");
        assert_eq!(m.unix(1970).unwrap(), 1_797_273_540.0);
        assert_eq!(m.style.zone.as_deref(), Some("+0100"));
        let m = one("expires=Monday, 14-Dec-26 18:39:00 GMT;");
        assert_eq!(m.style.format, DateFormat::Rfc850);
        assert_eq!(m.unix(1970).unwrap(), 1_797_273_540.0);
        let m = one("Mon Dec 14 18:39:00 2026");
        assert_eq!(m.style.format, DateFormat::Asctime);
        assert_eq!(m.unix(1970).unwrap(), 1_797_273_540.0);
        let m = one("\"ts\":\"2026-12-14T18:39:00.250Z\"");
        assert_eq!(m.style.format, DateFormat::Iso8601);
        assert_eq!(m.style.frac_digits, 3);
        assert_eq!(m.unix(1970).unwrap(), 1_797_273_540.25);
        let m = one("<34>Dec 14 18:39:00 host");
        assert_eq!(m.style.format, DateFormat::Syslog);
        assert_eq!(m.unix(2026).unwrap(), 1_797_273_540.0);
        let m = one("220 ready at 18:39:00 ok");
        assert_eq!(m.style.format, DateFormat::TimeOfDay);
        assert_eq!(m.seconds_of_day(), 18 * 3600 + 39 * 60);
        assert!(m.unix(2026).is_none());
        assert!(find_dates(b"version 1.2.3 build 99:99:99").is_empty());
    }

    #[test]
    fn alphabets_and_structures() {
        let v: Vec<&[u8]> = vec![b"0a1f", b"ffee"];
        assert_eq!(Alphabet::of(v.iter().copied()), Alphabet::HexLower);
        let v: Vec<&[u8]> = vec![b"AbZ9"];
        assert_eq!(Alphabet::of(v.iter().copied()), Alphabet::Alnum);
        let v: Vec<&[u8]> = vec![b"a+b/c="];
        assert_eq!(Alphabet::of(v.iter().copied()), Alphabet::Base64);
        let v: Vec<&[u8]> = vec![b"\x00"];
        assert_eq!(Alphabet::of(v.iter().copied()), Alphabet::Bytes);
        let u: Vec<&[u8]> = vec![
            b"16fd2706-8baf-433b-82eb-8c7fada847da",
            b"6fa459ea-ee8a-4ca4-894e-db77e160355e",
        ];
        assert_eq!(
            Structure::of(&u),
            Structure::Uuid {
                version: Some('4'),
                upper: false
            }
        );
        assert!(Structure::of(&u).accepts(b"00000000-0000-4000-8000-000000000000"));
        assert!(!Structure::of(&u).accepts(b"00000000-0000-1000-8000-000000000000"));
        assert_eq!(Structure::of(&[b"123", b"9"]), Structure::Decimal);
        assert_eq!(Structure::of(&[b"12a"]), Structure::Hex);
        assert_eq!(
            Structure::of(&[b"aGk="]),
            Structure::Base64 { padded: true }
        );
        assert_eq!(Structure::of(&[b"a-_b"]), Structure::Base64Url);
    }

    #[test]
    fn entropy_and_fixed_positions() {
        assert!((shannon(&[b"abcd"]) - 2.0).abs() < 1e-9);
        assert_eq!(shannon(&[b"aaaa"]), 0.0);
        let v: Vec<&[u8]> = vec![
            b"x4ab12cd34ef56",
            b"y4cd34ef56ab12",
            b"z4ef56ab12cd34",
            b"q4a1b2c3d4e5f6",
            b"w4f6e5d4c3b2a1",
            b"e4123456789abc",
        ];
        let fixed = fixed_positions(&v, Alphabet::AlnumLower);
        assert_eq!(fixed, vec![(1, b'4')]);
        assert!(fixed_positions(&v[..3], Alphabet::AlnumLower).is_empty());
    }

    #[test]
    fn transforms() {
        let s = "web01.corp.example";
        assert_eq!(Transform::FirstLabel.apply(s), "web01");
        assert_eq!(Transform::FirstLabelUpper.apply(s), "WEB01");
        assert_eq!(Transform::Hex.apply("ab"), "6162");
        assert_eq!(Transform::Base64.apply("hi"), "aGk=");
        assert_eq!(Transform::UrlEncoded.apply("a b/c"), "a%20b%2Fc");
        assert!(!Transform::Lower.distinct_for("abc"));
    }
}
