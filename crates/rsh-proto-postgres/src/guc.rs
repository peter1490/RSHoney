//! Values of run-time parameters as the product reads and shows them.
//!
//! The parsing and printing rules (number syntax, unit arithmetic, list quoting, offsets as
//! time zones) are the product's grammar and live here. What a parameter accepts (its type,
//! unit, range, names and spellings) is persona data ([`ValueCheck`]), and every error text is
//! a persona error.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::sqltok::{Token, TokenKind};

/// How `SET` reads a parameter's value, and how `SHOW` prints it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueCheck {
    /// The parameter's type.
    pub kind: ValueKind,
    /// Base unit of a number (`B`, `kB`, `8kB`, `MB`, `us`, `ms`, `s`, `min`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Smallest value, as the product prints it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
    /// Largest value, as the product prints it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
    /// Canonical values: of an enumeration (in the order its hint lists them), or names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Other accepted spellings, lower case (for encodings: letters and digits only), with
    /// the value each one stands for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
    /// Values kept exactly as written, although they are aliases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep: Vec<String>,
    /// Error key of a rejected value, in place of the one of the type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// A number is shown in its base unit, without the unit's name.
    #[serde(default, skip_serializing_if = "is_false")]
    pub plain: bool,
    /// Largest number in the base unit above the range's own, with `limit_error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    /// Error key of a number above `limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_error: Option<String>,
    /// Longest text in bytes. The rest is cut at a character boundary and reported with the
    /// notice `truncated_notice` (`{value}`: as given, `{word}`: as kept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    /// Notice key of a text that was cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_notice: Option<String>,
    /// The names each element of a list must be one of.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
    /// Error key of an element not in `items` (`{value}`: the element).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_error: Option<String>,
    /// `values` are compared as written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exact: bool,
    /// Keywords, and lists of identifiers: error key of a text that is no list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_error: Option<String>,
    /// Error key of the empty string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_error: Option<String>,
    /// The only characters a text may have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub characters: Option<String>,
    /// Smallest number other than zero, with `limit_error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonzero_min: Option<String>,
    /// Zero stands for the system's own value: `SHOW` keeps printing the persona's.
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_default: bool,
    /// A number above this is taken and changes nothing (the system refuses it silently).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignored_above: Option<String>,
    /// The value is checked and not kept: `SHOW` keeps printing the persona's.
    #[serde(default, skip_serializing_if = "is_false")]
    pub write_only: bool,
    /// Encodings: names (letters and digits only, lower case) refused with an error of their
    /// own.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub refused: BTreeMap<String, String>,
    /// Error key of `RESET` and `SET … TO DEFAULT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_error: Option<String>,
    /// Time zone: error key of an offset of 168 hours or more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset_error: Option<String>,
    /// Time zone: error key of an offset with seconds (`h:mm:ss`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_error: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_false(b: &bool) -> bool {
    !*b
}

/// Type of a parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueKind {
    /// A Boolean.
    Bool,
    /// An integer, with an optional unit.
    Integer,
    /// A real number, with an optional unit.
    Real,
    /// One of `values` (or `aliases`), ignoring case.
    Enum,
    /// A name from `values` (or `aliases`), ignoring case.
    Names,
    /// A character set: `aliases` are compared by letters and digits only.
    Encoding,
    /// A time zone: a name from `values`, an offset in hours, or a POSIX specification.
    TimeZone,
    /// A comma-separated list of identifiers, quoted as needed.
    List,
    /// Comma-separated words of `values`, ignoring case; shown as written.
    Keywords,
    /// Free text; characters outside printable ASCII are shown escaped.
    Ascii,
    /// Free text.
    String,
}

/// Why a value is rejected: the persona error key and its variables (besides `name` and
/// `value`, which the caller adds unless given here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rejected {
    pub key: String,
    pub vars: Vec<(String, String)>,
}

impl Rejected {
    fn new(key: &str) -> Self {
        Self {
            key: key.to_owned(),
            vars: Vec::new(),
        }
    }

    fn with(mut self, name: &str, value: String) -> Self {
        self.vars.push((name.to_owned(), value));
        self
    }
}

/// The error keys values can be rejected with (besides [`ValueCheck::error`]).
pub(crate) const ONE_ARGUMENT: &str = "setting_one_argument";

/// A boolean as PostgreSQL's `parse_bool` reads one: a case-insensitive unique prefix of
/// `true`, `false`, `yes`, `no`, `on` or `off`, or `1` / `0`.
pub(crate) fn boolean(v: &str) -> Option<bool> {
    let v = v.to_ascii_lowercase();
    let prefix_of = |word: &str, min: usize| v.len() >= min && word.starts_with(&v);
    if prefix_of("true", 1) || prefix_of("yes", 1) || v == "1" || v == "on" {
        Some(true)
    } else if prefix_of("false", 1) || prefix_of("no", 1) || v == "0" || prefix_of("off", 2) {
        Some(false)
    } else {
        None
    }
}

/// Size of a unit: bytes for memory, microseconds for time.
fn unit_size(unit: &str) -> Option<(bool, f64)> {
    let memory = |n: i32| Some((true, 1024f64.powi(n)));
    let time = |n: f64| Some((false, n));
    match unit {
        "B" => memory(0),
        "kB" => memory(1),
        "8kB" => Some((true, 8192.0)),
        "MB" => memory(2),
        "GB" => memory(3),
        "TB" => memory(4),
        "us" => time(1.0),
        "ms" => time(1e3),
        "s" => time(1e6),
        "min" => time(6e7),
        "h" => time(3.6e9),
        "d" => time(8.64e10),
        _ => None,
    }
}

/// The units a value can be written in, largest first.
const MEMORY_UNITS: [&str; 5] = ["TB", "GB", "MB", "kB", "B"];
const TIME_UNITS: [&str; 6] = ["d", "h", "min", "s", "ms", "us"];

fn units_of(memory: bool) -> &'static [&'static str] {
    if memory { &MEMORY_UNITS } else { &TIME_UNITS }
}

pub(crate) fn is_c_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// The number at the start of `s` as C's `strtod` reads it, and the rest: decimal, `0x`
/// hexadecimal with an optional binary exponent, `inf`, `infinity` and `nan`. `None`: no
/// number, or one out of range.
fn float_prefix(s: &str) -> Option<(f64, &str)> {
    let b = s.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let mut i = 0;
    let sign = if at(i) == b'-' { -1.0 } else { 1.0 };
    if matches!(at(i), b'+' | b'-') {
        i += 1;
    }
    for (word, value) in [
        ("infinity", f64::INFINITY),
        ("inf", f64::INFINITY),
        ("nan", f64::NAN),
    ] {
        let end = i + word.len();
        if s.get(i..end).is_some_and(|w| w.eq_ignore_ascii_case(word)) {
            return Some((sign * value, s.get(end..)?));
        }
    }
    let hex = |i: usize| char::from(at(i)).to_digit(16);
    if at(i) == b'0'
        && matches!(at(i + 1), b'x' | b'X')
        && (hex(i + 2).is_some() || (at(i + 2) == b'.' && hex(i + 3).is_some()))
    {
        return hex_float(s, i + 2, sign);
    }
    let mut digits = 0;
    let mut nonzero = false;
    while at(i).is_ascii_digit() {
        nonzero |= at(i) != b'0';
        i += 1;
        digits += 1;
    }
    if at(i) == b'.' {
        i += 1;
        while at(i).is_ascii_digit() {
            nonzero |= at(i) != b'0';
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return None;
    }
    if matches!(at(i), b'e' | b'E') {
        let mut j = i + 1;
        if matches!(at(j), b'+' | b'-') {
            j += 1;
        }
        if at(j).is_ascii_digit() {
            while at(j).is_ascii_digit() {
                j += 1;
            }
            i = j;
        }
    }
    let n = s.get(..i)?.parse::<f64>().ok()?;
    // Overflow and underflow are errors (`ERANGE`).
    if n.is_infinite() || (n == 0.0 && nonzero) {
        return None;
    }
    Some((n, s.get(i..)?))
}

/// The hexadecimal number whose digits start at `s[from..]`.
fn hex_float(s: &str, from: usize, sign: f64) -> Option<(f64, &str)> {
    let b = s.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let hex = |i: usize| char::from(at(i)).to_digit(16);
    let mut i = from;
    let mut value = 0.0f64;
    let mut nonzero = false;
    while let Some(d) = hex(i) {
        value = value * 16.0 + f64::from(d);
        nonzero |= d != 0;
        i += 1;
    }
    if at(i) == b'.' {
        i += 1;
        let mut place = 1.0f64 / 16.0;
        while let Some(d) = hex(i) {
            value += f64::from(d) * place;
            nonzero |= d != 0;
            place /= 16.0;
            i += 1;
        }
    }
    if matches!(at(i), b'p' | b'P') {
        let mut j = i + 1;
        let negative = at(j) == b'-';
        if matches!(at(j), b'+' | b'-') {
            j += 1;
        }
        if at(j).is_ascii_digit() {
            let mut exponent = 0i32;
            while at(j).is_ascii_digit() {
                exponent = exponent
                    .saturating_mul(10)
                    .saturating_add(i32::from(at(j) - b'0'))
                    .min(100_000);
                j += 1;
            }
            value *= 2.0f64.powi(if negative { -exponent } else { exponent });
            i = j;
        }
    }
    if !value.is_finite() || (value == 0.0 && nonzero) {
        return None;
    }
    Some((sign * value, s.get(i..)?))
}

/// The number at the start of `s` as `parse_int` reads it: C integer syntax (decimal,
/// `0x…`, leading-zero octal), or a decimal fraction or exponent.
fn int_prefix(s: &str) -> Option<(f64, &str)> {
    let (negative, body) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    let (radix, digits) = if body.starts_with("0x") || body.starts_with("0X") {
        (16, body.get(2..)?)
    } else if body.starts_with('0') {
        (8, body)
    } else {
        (10, body)
    };
    let end = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    let (number, rest) = (digits.get(..end)?, digits.get(end..)?);
    if rest.starts_with(['.', 'e', 'E']) || number.is_empty() {
        return float_prefix(s);
    }
    let n = number.chars().fold(0f64, |n, c| {
        n * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0))
    });
    Some((if negative { -n } else { n }, rest))
}

/// `%g` of C's `printf`.
pub(crate) fn format_g(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    if !v.is_finite() {
        return if v > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    let e = format!("{v:.5e}");
    let Some((mantissa, exponent)) = e.split_once('e') else {
        return e;
    };
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let trim = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s.to_owned()
        }
    };
    if !(-4..6).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", trim(mantissa), exponent.unsigned_abs())
    } else {
        let decimals = usize::try_from(5 - exponent).unwrap_or(0);
        trim(&format!("{v:.decimals$}"))
    }
}

/// A time zone name for a fixed offset of `hours` east of Greenwich (`<+05:30>-05:30`).
pub(crate) fn offset_zone(hours: f64) -> Option<String> {
    if !hours.is_finite() || hours.abs() >= 168.0 {
        return None;
    }
    // Whole seconds, within a week either way.
    let seconds = (hours.abs() * 3600.0) as u32;
    let mut text = format!("{:02}", seconds / 3600);
    if !seconds.is_multiple_of(3600) {
        text.push_str(&format!(":{:02}", (seconds % 3600) / 60));
        if !seconds.is_multiple_of(60) {
            text.push_str(&format!(":{:02}", seconds % 60));
        }
    }
    Some(if hours < 0.0 && seconds != 0 {
        format!("<-{text}>+{text}")
    } else {
        format!("<+{text}>-{text}")
    })
}

/// What a text of the form `[+-]h:mm` is as a time zone.
enum ClockOffset {
    Valid,
    /// It names seconds.
    Seconds,
    Invalid,
}

fn clock_offset(v: &str) -> Option<ClockOffset> {
    let rest = v.strip_prefix(['+', '-']).unwrap_or(v);
    let parts: Vec<&str> = rest.splitn(4, ':').collect();
    let digits = |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if parts.len() < 2 || parts.len() > 3 || !parts.iter().all(digits) {
        return None;
    }
    let number = |i: usize| parts.get(i).and_then(|p| p.parse::<u32>().ok());
    Some(
        if number(0).is_none_or(|h| h >= 168) || number(1).is_none_or(|m| m >= 60) {
            ClockOffset::Invalid
        } else if parts.len() == 3 {
            ClockOffset::Seconds
        } else {
            ClockOffset::Valid
        },
    )
}

/// The names of a list as `SET` wrote it: quoted as written, others in lower case. `None`
/// for text that is no list.
fn list_names(value: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut chars = value.trim().chars().peekable();
    if chars.peek().is_none() {
        return Some(out);
    }
    loop {
        let mut name = String::new();
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next()? {
                    '"' if chars.next_if_eq(&'"').is_some() => name.push('"'),
                    '"' => break,
                    c => name.push(c),
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',' && !is_c_space(*c)) {
                name.push(c.to_ascii_lowercase());
            }
            if name.is_empty() {
                return None;
            }
        }
        out.push(name);
        while chars.next_if(|c| is_c_space(*c)).is_some() {}
        match chars.next() {
            None => return Some(out),
            Some(',') => while chars.next_if(|c| is_c_space(*c)).is_some() {},
            Some(_) => return None,
        }
    }
}

/// A POSIX time zone specification: an abbreviation of three letters or more and an offset,
/// optionally followed by a daylight-saving abbreviation.
fn posix_zone(v: &str) -> bool {
    fn name(s: &str) -> Option<&str> {
        let end = s
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(s.len());
        (end >= 3).then(|| s.get(end..))?
    }
    fn offset(s: &str) -> Option<&str> {
        let s = s.strip_prefix(['+', '-']).unwrap_or(s);
        let end = s
            .find(|c: char| !c.is_ascii_digit() && c != ':')
            .unwrap_or(s.len());
        let ok = s.get(..end)?.split(':').all(|p| (1..=2).contains(&p.len()));
        (end > 0 && ok).then(|| s.get(end..))?
    }
    let Some(rest) = name(v).and_then(offset) else {
        return false;
    };
    rest.is_empty()
        || name(rest).is_some_and(|r| r.is_empty() || offset(r).is_some_and(str::is_empty))
}

impl ValueCheck {
    /// The value as `SHOW` prints it, or why it is rejected.
    pub(crate) fn canonical(&self, value: &str) -> Result<String, Rejected> {
        match self.kind {
            ValueKind::Bool => boolean(value)
                .map(|b| if b { "on" } else { "off" }.to_owned())
                .ok_or_else(|| self.rejected("setting_value_bool")),
            ValueKind::Integer => self.number(value, true),
            ValueKind::Real => self.number(value, false),
            ValueKind::Enum => self.named(value).ok_or_else(|| {
                self.rejected("setting_value_enum")
                    .with("hint", self.values.join(", "))
            }),
            ValueKind::Names => {
                if value.is_empty()
                    && let Some(key) = &self.empty_error
                {
                    return Err(Rejected::new(key));
                }
                let found = if self.exact {
                    self.values.iter().find(|v| *v == value).cloned()
                } else {
                    self.named(value)
                };
                found.ok_or_else(|| self.rejected("setting_value_check"))
            }
            ValueKind::Encoding => {
                if self.keep.iter().any(|k| k == value) {
                    return Ok(value.to_owned());
                }
                let clean: String = value
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if let Some(key) = self.refused.get(&clean) {
                    return Err(Rejected::new(key));
                }
                self.aliases
                    .get(&clean)
                    .cloned()
                    .ok_or_else(|| self.rejected("setting_value_check"))
            }
            ValueKind::TimeZone => self.time_zone(value),
            ValueKind::Ascii => Ok(self
                .truncated(value)
                .unwrap_or(value)
                .bytes()
                .map(|b| match b {
                    32..=126 => char::from(b).to_string(),
                    _ => format!("\\x{b:02x}"),
                })
                .collect()),
            ValueKind::Keywords => {
                let Some(words) = list_names(value) else {
                    let key = self.list_error.as_deref();
                    return Err(Rejected::new(key.unwrap_or("setting_value_check")));
                };
                for word in words {
                    let known = self.values.iter().any(|v| v.eq_ignore_ascii_case(&word));
                    if !known {
                        return Err(self.rejected("setting_value_check").with("word", word));
                    }
                }
                Ok(value.to_owned())
            }
            ValueKind::List | ValueKind::String => {
                if value.is_empty()
                    && let Some(key) = &self.empty_error
                {
                    return Err(Rejected::new(key));
                }
                if let Some(allowed) = &self.characters
                    && !value.chars().all(|c| allowed.contains(c))
                {
                    return Err(self.rejected("setting_value_check"));
                }
                if let Some(key) = &self.list_error
                    && list_names(value).is_none()
                {
                    return Err(Rejected::new(key));
                }
                if !self.items.is_empty() {
                    for name in list_names(value).unwrap_or_else(|| vec![value.to_owned()]) {
                        // An empty name stands for the database's own tablespace.
                        if !name.is_empty() && !self.items.contains(&name) {
                            let key = self.item_error.as_deref();
                            return Err(Rejected::new(key.unwrap_or("setting_value_check"))
                                .with("value", name));
                        }
                    }
                }
                Ok(self.truncated(value).unwrap_or(value).to_owned())
            }
        }
    }

    /// The part of a text that is kept, when it is longer than `max_bytes`.
    pub(crate) fn truncated<'a>(&self, value: &'a str) -> Option<&'a str> {
        let max = self.max_bytes?;
        if value.len() <= max {
            return None;
        }
        let end = (0..=max).rev().find(|&i| value.is_char_boundary(i))?;
        value.get(..end)
    }

    fn time_zone(&self, value: &str) -> Result<String, Rejected> {
        let number = float_prefix(value).filter(|(_, rest)| rest.is_empty());
        if let Some((hours, _)) = number {
            return offset_zone(hours).ok_or_else(|| {
                Rejected::new(
                    self.offset_error
                        .as_deref()
                        .unwrap_or("setting_value_check"),
                )
            });
        }
        if let Some(name) = self.named(value) {
            return Ok(name);
        }
        match clock_offset(value) {
            Some(ClockOffset::Valid) => Ok(value.to_owned()),
            Some(ClockOffset::Seconds) => Err(Rejected::new(
                self.seconds_error
                    .as_deref()
                    .unwrap_or("setting_value_check"),
            )),
            Some(ClockOffset::Invalid) => Err(self.rejected("setting_value_check")),
            None => posix_zone(value)
                .then(|| value.to_ascii_uppercase())
                .ok_or_else(|| self.rejected("setting_value_check")),
        }
    }

    fn rejected(&self, key: &str) -> Rejected {
        Rejected::new(self.error.as_deref().unwrap_or(key))
    }

    /// An alias stands before a value of the same spelling: a listed value can be shown
    /// under another name.
    fn named(&self, value: &str) -> Option<String> {
        self.aliases
            .get(&value.to_ascii_lowercase())
            .cloned()
            .or_else(|| {
                self.values
                    .iter()
                    .find(|v| v.eq_ignore_ascii_case(value))
                    .cloned()
            })
    }

    /// `parse_int` / `parse_real`, the range check and the printing with units.
    fn number(&self, value: &str, integer: bool) -> Result<String, Rejected> {
        let invalid = || {
            self.rejected(if integer {
                "setting_value"
            } else {
                "setting_value_real"
            })
        };
        let start = value.trim_start_matches(is_c_space);
        let prefix = if integer {
            int_prefix(start)
        } else {
            float_prefix(start)
        };
        let (mut n, rest) = prefix.ok_or_else(invalid)?;
        let base = self.unit.as_deref().filter(|u| !u.is_empty());
        let base_size = base.and_then(unit_size);
        let rest = rest.trim_start_matches(is_c_space);
        if !rest.is_empty() {
            let Some((memory, base_size)) = base_size else {
                return Err(invalid());
            };
            let units = units_of(memory);
            let name = rest.trim_end_matches(is_c_space);
            let Some(i) = units.iter().position(|u| *u == name) else {
                return Err(self.rejected(if memory {
                    "setting_value_memory_unit"
                } else {
                    "setting_value_time_unit"
                }));
            };
            let size = |i: usize| units.get(i).and_then(|u| unit_size(u)).map(|(_, s)| s);
            n *= size(i).unwrap_or(1.0) / base_size;
            // A fraction is rounded to a multiple of the next smaller unit.
            if let Some(next) = size(i + 1) {
                let next = next / base_size;
                n = (n / next).round_ties_even() * next;
            }
        }
        if integer {
            n = n.round_ties_even();
            if n > f64::from(i32::MAX) || n < f64::from(i32::MIN) {
                return Err(self.rejected("setting_value_overflow"));
            }
        }
        if n.is_nan() {
            return Err(invalid());
        }
        let print = |v: f64| {
            if integer {
                format!("{}", v as i64)
            } else {
                format_g(v)
            }
        };
        let limit = |s: &Option<String>| s.as_deref().and_then(|s| s.parse::<f64>().ok());
        let (min, max) = (limit(&self.min), limit(&self.max));
        let above = limit(&self.limit).is_some_and(|m| n > m && max.is_none_or(|x| n <= x));
        let below = limit(&self.nonzero_min)
            .is_some_and(|m| n > 0.0 && n < m && min.is_none_or(|x| n >= x));
        if above || below {
            let key = self.limit_error.as_deref();
            return Err(Rejected::new(key.unwrap_or("setting_value_check")).with("value", print(n)));
        }
        if min.is_some_and(|m| n < m) || max.is_some_and(|m| n > m) {
            let with_unit = |v: String| match base {
                Some(u) => format!("{v} {u}"),
                None => v,
            };
            return Err(self
                .rejected(if integer {
                    "setting_range"
                } else {
                    "setting_range_real"
                })
                .with("value", with_unit(print(n)))
                .with("min", with_unit(min.map(&print).unwrap_or_default()))
                .with("max", with_unit(max.map(&print).unwrap_or_default())));
        }
        let Some((memory, base_size)) = base_size.filter(|_| n > 0.0 && !self.plain) else {
            return Ok(print(n));
        };
        // The largest unit that holds the value without a fraction.
        let mut shown = print(n);
        for u in units_of(memory) {
            let Some((_, size)) = unit_size(u) else {
                continue;
            };
            let v = n / (size / base_size);
            let fits = if integer {
                size <= base_size || n % (size / base_size) == 0.0
            } else {
                v > 0.0 && (v.round_ties_even() / v - 1.0).abs() <= 1e-8
            };
            shown = format!(
                "{}{u}",
                print(if integer { v.round_ties_even() } else { v })
            );
            if fits {
                break;
            }
        }
        Ok(shown)
    }
}

/// What the tokens after `SET name TO` give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Flattened {
    /// `DEFAULT` (and, for a time zone, `LOCAL`).
    Default,
    /// The value as the product hands it to the parameter.
    Value(String),
    /// More than one argument for a parameter that takes one.
    TooMany,
}

/// `quote_identifier` of a list element: quoted unless it reads back as the same identifier.
fn quote_identifier(s: &str) -> String {
    let plain = s
        .bytes()
        .enumerate()
        .all(|(i, b)| b.is_ascii_lowercase() || b == b'_' || (i > 0 && b.is_ascii_digit()));
    if plain && !s.is_empty() {
        s.to_owned()
    } else {
        format!("\"{}\"", s.replace('"', "\"\""))
    }
}

/// The argument of a `SET` statement as the product flattens it. `None`: not a plain list of
/// values (the caller keeps what it had).
pub(crate) fn flatten(toks: &[Token], kind: ValueKind) -> Option<Flattened> {
    let toks = match toks.split_last() {
        Some((last, head)) if last.is_punct(";") => head,
        _ => toks,
    };
    if let [only] = toks
        && (only.is_word("default") || (kind == ValueKind::TimeZone && only.is_word("local")))
    {
        return Some(Flattened::Default);
    }
    // `SET TIME ZONE INTERVAL '+05:30' HOUR TO MINUTE`.
    if kind == ValueKind::TimeZone
        && let [first, text, ..] = toks
        && first.is_word("interval")
        && text.kind == TokenKind::String
    {
        let (sign, t) = match text.value.strip_prefix('-') {
            Some(t) => (-1.0, t),
            None => (1.0, text.value.strip_prefix('+').unwrap_or(&text.value)),
        };
        let (h, m) = t.split_once(':').unwrap_or((t, "0"));
        let hours = h.parse::<u32>().ok()?;
        let minutes = m.parse::<u32>().ok()?;
        let value = sign * (f64::from(hours) + f64::from(minutes) / 60.0);
        // The parameter reads it as an offset in hours.
        return Some(Flattened::Value(format!("{value}")));
    }
    let mut values = Vec::new();
    let mut i = 0;
    loop {
        let mut t = toks.get(i)?;
        let mut sign = "";
        if t.is_punct("-") || t.is_punct("+") {
            if t.is_punct("-") {
                sign = "-";
            }
            i += 1;
            t = toks.get(i)?;
            if t.kind != TokenKind::Number {
                return None;
            }
        }
        match t.kind {
            TokenKind::Number => values.push(format!("{sign}{}", t.value)),
            TokenKind::String | TokenKind::QuotedIdent | TokenKind::Word => {
                values.push(if kind == ValueKind::List {
                    quote_identifier(&t.value)
                } else {
                    t.value.clone()
                });
            }
            _ => return None,
        }
        i += 1;
        match toks.get(i) {
            None => break,
            Some(c) if c.is_punct(",") => i += 1,
            Some(_) => return None,
        }
    }
    if values.len() > 1 && !matches!(kind, ValueKind::List | ValueKind::Keywords) {
        return Some(Flattened::TooMany);
    }
    Some(Flattened::Value(values.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqltok::{Dialect, tokenize};

    fn check(kind: ValueKind) -> ValueCheck {
        serde_json::from_value(serde_json::json!({ "kind": kind })).unwrap()
    }

    #[test]
    fn booleans() {
        for t in ["on", "ON", "t", "tru", "yes", "y", "1"] {
            assert_eq!(boolean(t), Some(true), "{t}");
        }
        for f in ["off", "of", "f", "fals", "no", "n", "0"] {
            assert_eq!(boolean(f), Some(false), "{f}");
        }
        for bad in ["", "o", "2", "truex", "onn"] {
            assert_eq!(boolean(bad), None, "{bad}");
        }
    }

    #[test]
    fn numbers_with_units() {
        let mem = ValueCheck {
            unit: Some("kB".into()),
            min: Some("64".into()),
            max: Some("2147483647".into()),
            ..check(ValueKind::Integer)
        };
        for (given, shown) in [
            ("1000", "1000kB"),
            ("1024", "1MB"),
            ("1.5MB", "1536kB"),
            ("0x100", "256kB"),
            ("0100", "64kB"),
            (" 4 MB ", "4MB"),
        ] {
            assert_eq!(mem.canonical(given).as_deref(), Ok(shown), "{given}");
        }
        for (given, key) in [
            ("4mb", "setting_value_memory_unit"),
            ("abc", "setting_value"),
            ("1", "setting_range"),
            ("99999999999", "setting_value_overflow"),
        ] {
            assert_eq!(mem.canonical(given).unwrap_err().key, key, "{given}");
        }
        let time = ValueCheck {
            unit: Some("ms".into()),
            ..check(ValueKind::Integer)
        };
        for (given, shown) in [
            ("90s", "90s"),
            ("1.5min", "90s"),
            ("1500us", "2ms"),
            ("0", "0"),
        ] {
            assert_eq!(time.canonical(given).as_deref(), Ok(shown), "{given}");
        }
    }

    #[test]
    fn general_format() {
        for (v, s) in [
            (0.0, "0"),
            (1.5, "1.5"),
            (2.5, "2.5"),
            (1e10, "1e+10"),
            (-1.0, "-1"),
            (1.79769e308, "1.79769e+308"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (100000.0, "100000"),
            (1000000.0, "1e+06"),
        ] {
            assert_eq!(format_g(v), s);
        }
    }

    #[test]
    fn zones() {
        assert_eq!(offset_zone(3.0).as_deref(), Some("<+03>-03"));
        assert_eq!(offset_zone(-7.0).as_deref(), Some("<-07>+07"));
        assert_eq!(offset_zone(5.5).as_deref(), Some("<+05:30>-05:30"));
        assert_eq!(offset_zone(0.0).as_deref(), Some("<+00>-00"));
        assert!(posix_zone("UTC+3") && posix_zone("EST5EDT"));
        assert!(!posix_zone("Mars/Olympus") && !posix_zone("") && !posix_zone("UTC"));
    }

    #[test]
    fn flattening() {
        let flat = |s: &str, kind| {
            flatten(
                &tokenize(s.as_bytes(), &Dialect::POSTGRES, 100).tokens,
                kind,
            )
        };
        let value = |s: &str| Some(Flattened::Value(s.to_owned()));
        assert_eq!(
            flat(r#"public, "Foo", 'bar baz', Mixed"#, ValueKind::List),
            value(r#"public, "Foo", "bar baz", mixed"#)
        );
        assert_eq!(
            flat(r#""$user", public"#, ValueKind::List),
            value(r#""$user", public"#)
        );
        assert_eq!(flat("MyApp", ValueKind::String), value("myapp"));
        assert_eq!(flat("-5", ValueKind::Integer), value("-5"));
        assert_eq!(flat("1,2", ValueKind::Integer), Some(Flattened::TooMany));
        assert_eq!(flat("default", ValueKind::String), Some(Flattened::Default));
        assert_eq!(
            flat("interval '-08:30' hour to minute", ValueKind::TimeZone),
            value("-8.5")
        );
        assert_eq!(flat("1 + 2", ValueKind::Integer), None);
    }
}

#[cfg(test)]
mod properties {
    use proptest::prelude::*;

    use super::*;
    use crate::sqltok::{Dialect, tokenize};

    const KINDS: [ValueKind; 10] = [
        ValueKind::Bool,
        ValueKind::Integer,
        ValueKind::Real,
        ValueKind::Enum,
        ValueKind::Names,
        ValueKind::TimeZone,
        ValueKind::Ascii,
        ValueKind::List,
        ValueKind::Keywords,
        ValueKind::String,
    ];

    fn value() -> impl Strategy<Value = String> {
        prop_oneof![
            "\\PC{0,80}",
            "[-+0-9a-fx.eE: \"',_<>/]{0,40}",
            "-?[0-9]{1,30}(\\.[0-9]{0,30})?[a-zA-Z]{0,4}",
        ]
    }

    /// A check of any kind with the options a persona can give it.
    fn any_check() -> impl Strategy<Value = ValueCheck> {
        (
            prop::sample::select(KINDS.to_vec()),
            prop::option::of(prop::sample::select(vec![
                "B", "kB", "8kB", "MB", "us", "ms", "s", "min",
            ])),
            prop::option::of("-?[0-9]{1,20}"),
            any::<bool>(),
            prop::option::of(0usize..16),
        )
            .prop_map(|(kind, unit, bound, plain, max_bytes)| {
                serde_json::from_value(serde_json::json!({
                    "kind": kind,
                    "unit": unit,
                    "min": bound,
                    "max": bound,
                    "limit": bound,
                    "nonzero_min": bound,
                    "plain": plain,
                    "max_bytes": max_bytes,
                    "values": ["a", "UTC", "pg_default"],
                    "items": ["pg_default"],
                    "characters": "abc",
                }))
                .expect("a check")
            })
    }

    proptest! {
        /// What `strtod` leaves is always the end of what it was given.
        #[test]
        fn numbers_leave_a_suffix(s in "[-+ .0-9a-fxXpPinty]{0,40}") {
            if let Some((_, rest)) = float_prefix(&s) {
                prop_assert!(s.ends_with(rest) && rest.len() < s.len());
            }
        }

        #[test]
        fn no_value_panics_a_check(check in any_check(), value in value()) {
            let _ = check.canonical(&value);
            let _ = check.truncated(&value);
        }

        #[test]
        fn no_statement_panics_flattening(text in value()) {
            let toks = tokenize(text.as_bytes(), &Dialect::POSTGRES, 200).tokens;
            for kind in KINDS {
                let _ = flatten(&toks, kind);
            }
        }
    }
}
