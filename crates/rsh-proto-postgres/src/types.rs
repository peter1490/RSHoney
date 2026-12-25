//! Text-to-binary conversion of recorded values for clients that ask for binary results.
//!
//! Recorded result rows are kept in text format (what the simple query path carries). On the
//! extended path a client may ask for binary columns; for the built-in types below the binary
//! form is a pure function of the text form, defined by the protocol, not by a product. Values
//! of other types need an explicit `binary_hex` in the descriptor.
//!
//! Covered: `bool`, `bytea`, `"char"`, the character types, integers, `oid`/`xid`/`cid`,
//! floats, `numeric`, `json`/`jsonb`, `uuid`, `date`, `time`, `timetz`, `timestamp`,
//! `timestamptz`, `interval` (every `IntervalStyle` output), `int2vector`, `oidvector`, the
//! geometric, network, bit-string, range and multirange types, `money` (en_US formats),
//! `pg_lsn`, `tid`, `xid8`, `jsonpath` and the one-dimensional or rectangular arrays of all
//! of these. Built-in type OIDs as the `postgres-types` crate lists them.

/// Element type of a built-in array type.
pub fn array_element(oid: u32) -> Option<u32> {
    Some(match oid {
        271 => 5069,
        629 => 628,
        651 => 650,
        719 => 718,
        775 => 774,
        791 => 790,
        1010 => 27,
        1017 => 600,
        1018 => 601,
        1019 => 602,
        1020 => 603,
        1027 => 604,
        1040 => 829,
        1041 => 869,
        1561 => 1560,
        1563 => 1562,
        3221 => 3220,
        3905 => 3904,
        3907 => 3906,
        3909 => 3908,
        3911 => 3910,
        3913 => 3912,
        3927 => 3926,
        4073 => 4072,
        6150 => 4451,
        6151 => 4532,
        6152 => 4533,
        6153 => 4534,
        6155 => 4535,
        6157 => 4536,
        1000 => 16,
        1001 => 17,
        1002 => 18,
        1003 => 19,
        1005 => 21,
        1006 => 22,
        1007 => 23,
        1009 => 25,
        1011 => 28,
        1012 => 29,
        1013 => 30,
        1014 => 1042,
        1015 => 1043,
        1016 => 20,
        1021 => 700,
        1022 => 701,
        1028 => 26,
        143 => 142,
        1008 => 24,
        2207 => 2202,
        2208 => 2203,
        2209 => 2204,
        2210 => 2205,
        2211 => 2206,
        2949 => 2970,
        3643 => 3614,
        3645 => 3615,
        3735 => 3734,
        3770 => 3769,
        4090 => 4089,
        4097 => 4096,
        4192 => 4191,
        5039 => 5038,
        199 => 114,
        1115 => 1114,
        1182 => 1082,
        1183 => 1083,
        1185 => 1184,
        1187 => 1186,
        1231 => 1700,
        1263 => 2275,
        1270 => 1266,
        2951 => 2950,
        3807 => 3802,
        _ => return None,
    })
}

/// Longest text the converters accept (recorded values are small; this bounds work).
const MAX_TEXT: usize = 1 << 20;

/// Converts the text form of a value of type `oid` to its binary send format. `None` when the
/// type is not supported or the text does not parse.
pub fn text_to_binary(oid: u32, text: &[u8]) -> Option<Vec<u8>> {
    if text.len() > MAX_TEXT {
        return None;
    }
    let s = std::str::from_utf8(text).ok()?;
    if let Some(elem) = array_element(oid) {
        return array_binary(elem, s);
    }
    match oid {
        // bool
        16 => match s {
            "t" | "true" | "on" | "1" | "yes" => Some(vec![1]),
            "f" | "false" | "off" | "0" | "no" => Some(vec![0]),
            _ => None,
        },
        // bytea (hex output format)
        17 => {
            let h = s.strip_prefix("\\x")?;
            hex::decode(h).ok()
        }
        // "char"
        18 => Some(text.get(..1).unwrap_or_default().to_vec()),
        // name, text, unknown, bpchar, varchar, json, cstring, xml
        19 | 25 | 705 | 1042 | 1043 | 114 | 2275 | 142 => Some(text.to_vec()),
        // int8
        20 => s.parse::<i64>().ok().map(|v| v.to_be_bytes().to_vec()),
        // int2
        21 => s.parse::<i16>().ok().map(|v| v.to_be_bytes().to_vec()),
        // int4
        23 => s.parse::<i32>().ok().map(|v| v.to_be_bytes().to_vec()),
        // oid, xid, cid, regproc-like OIDs are sent as unsigned 32-bit
        26 | 28 | 29 => s.parse::<u32>().ok().map(|v| v.to_be_bytes().to_vec()),
        // float4
        700 => parse_float(s).map(|v| (v as f32).to_be_bytes().to_vec()),
        // float8
        701 => parse_float(s).map(|v| v.to_be_bytes().to_vec()),
        // jsonb: version byte then text
        3802 => {
            let mut v = vec![1u8];
            v.extend_from_slice(text);
            Some(v)
        }
        // uuid
        2950 => {
            let h: String = s.chars().filter(|c| *c != '-').collect();
            let b = hex::decode(h).ok()?;
            (b.len() == 16).then_some(b)
        }
        // date: days since 2000-01-01
        1082 => match s {
            "infinity" => Some(i32::MAX),
            "-infinity" => Some(i32::MIN),
            _ => {
                let (date, bc) = era(s);
                days_since_2000(date, bc).and_then(|d| i32::try_from(d).ok())
            }
        }
        .map(|d| d.to_be_bytes().to_vec()),
        // timestamp / timestamptz: microseconds since 2000-01-01 00:00:00 UTC
        1114 | 1184 => match s {
            "infinity" => Some(i64::MAX),
            "-infinity" => Some(i64::MIN),
            _ => timestamp_micros(s),
        }
        .map(|v| v.to_be_bytes().to_vec()),
        // time: microseconds since midnight
        1083 => time_micros(s).map(|v| v.to_be_bytes().to_vec()),
        // timetz: microseconds since midnight, then the zone in seconds west of UTC
        1266 => timetz_binary(s),
        // interval: microseconds, days, months
        1186 => interval_binary(s),
        // numeric: ndigits, weight, sign, dscale, base-10000 digits
        1700 => numeric_binary(s),
        // int2vector / oidvector: a one-dimensional array with lower bound 0
        22 => vector_binary(21, s),
        30 => vector_binary(26, s),
        _ => crate::types_more::to_binary(oid, s),
    }
}

/// `HH:MM:SS[.ffffff]` (hours may exceed 23 only for `24:00:00`) to microseconds.
fn time_micros(s: &str) -> Option<i64> {
    let (hms, frac) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    let mut p = hms.split(':');
    let h: i64 = p.next()?.parse().ok()?;
    let m: i64 = p.next()?.parse().ok()?;
    let sec: i64 = p.next().map(str::parse).transpose().ok()?.unwrap_or(0);
    if p.next().is_some()
        || !(0..=24).contains(&h)
        || !(0..60).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let micros = fraction_micros(frac)?;
    (h * 3600 + m * 60 + sec)
        .checked_mul(1_000_000)?
        .checked_add(micros)
}

/// Up to six fraction digits as microseconds (more digits are cut).
fn fraction_micros(frac: &str) -> Option<i64> {
    if frac.is_empty() {
        return Some(0);
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits: String = frac.chars().take(6).collect();
    let n: i64 = digits.parse().ok()?;
    let len = u32::try_from(digits.len()).ok()?;
    n.checked_mul(10i64.pow(6u32.saturating_sub(len)))
}

fn timetz_binary(s: &str) -> Option<Vec<u8>> {
    let i = s.rfind(['+', '-'])?;
    let (clock, zone) = s.split_at(i);
    let micros = time_micros(clock)?;
    let sign: i32 = if zone.starts_with('-') { -1 } else { 1 };
    let mut parts = zone.get(1..)?.split(':');
    let h: i32 = parts.next()?.parse().ok()?;
    let m: i32 = parts.next().map(str::parse).transpose().ok()?.unwrap_or(0);
    let sec: i32 = parts.next().map(str::parse).transpose().ok()?.unwrap_or(0);
    if !(0..=15).contains(&h) || !(0..60).contains(&m) || !(0..60).contains(&sec) {
        return None;
    }
    let east = sign * (h * 3600 + m * 60 + sec);
    let mut v = micros.to_be_bytes().to_vec();
    v.extend_from_slice(&(-east).to_be_bytes());
    Some(v)
}

/// The binary form of a `numeric` from its text output (`-12.340`, `NaN`, `Infinity`).
fn numeric_binary(s: &str) -> Option<Vec<u8>> {
    const POS: u16 = 0x0000;
    const NEG: u16 = 0x4000;
    // The infinities carry a display scale of 32 (binary-types).
    let special = |sign: u16, dscale: i16| {
        let mut v = Vec::with_capacity(8);
        v.extend_from_slice(&0i16.to_be_bytes());
        v.extend_from_slice(&0i16.to_be_bytes());
        v.extend_from_slice(&sign.to_be_bytes());
        v.extend_from_slice(&dscale.to_be_bytes());
        v
    };
    match s {
        "NaN" => return Some(special(0xC000, 0)),
        "Infinity" => return Some(special(0xD000, 32)),
        "-Infinity" => return Some(special(0xF000, 32)),
        _ => {}
    }
    let (sign, body) = match s.strip_prefix('-') {
        Some(b) => (NEG, b),
        None => (POS, s.strip_prefix('+').unwrap_or(s)),
    };
    let (int, frac) = match body.split_once('.') {
        Some((a, b)) => (a, b),
        None => (body, ""),
    };
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let dscale = i16::try_from(frac.len()).ok()?;
    let int = int.trim_start_matches('0');
    let group = |chunk: &[u8]| -> i16 {
        chunk
            .iter()
            .fold(0i16, |acc, d| acc * 10 + i16::from(d.saturating_sub(b'0')))
    };
    let pad = (4 - int.len() % 4) % 4;
    let mut padded_int = "0".repeat(pad);
    padded_int.push_str(int);
    let mut digits: Vec<i16> = padded_int.as_bytes().chunks(4).map(group).collect();
    let mut weight = i32::try_from(digits.len()).ok()? - 1;
    if int.is_empty() {
        digits.clear();
        weight = -1;
    }
    let mut padded_frac = frac.to_owned();
    padded_frac.push_str(&"0".repeat((4 - frac.len() % 4) % 4));
    digits.extend(padded_frac.as_bytes().chunks(4).map(group));
    let lead = digits.iter().take_while(|d| **d == 0).count();
    digits.drain(..lead);
    weight -= i32::try_from(lead).ok()?;
    while digits.last() == Some(&0) {
        digits.pop();
    }
    let (weight, sign) = if digits.is_empty() {
        (0, POS)
    } else {
        (weight, sign)
    };
    let mut v = Vec::with_capacity(8 + 2 * digits.len());
    v.extend_from_slice(&i16::try_from(digits.len()).ok()?.to_be_bytes());
    v.extend_from_slice(&i16::try_from(weight).ok()?.to_be_bytes());
    v.extend_from_slice(&sign.to_be_bytes());
    v.extend_from_slice(&dscale.to_be_bytes());
    for d in digits {
        v.extend_from_slice(&d.to_be_bytes());
    }
    Some(v)
}

/// An interval as (microseconds, days, months).
#[derive(Default)]
struct Interval {
    micros: i64,
    days: i64,
    months: i64,
}

impl Interval {
    fn binary(&self) -> Option<Vec<u8>> {
        let mut v = self.micros.to_be_bytes().to_vec();
        v.extend_from_slice(&i32::try_from(self.days).ok()?.to_be_bytes());
        v.extend_from_slice(&i32::try_from(self.months).ok()?.to_be_bytes());
        Some(v)
    }

    /// Adds `n` (possibly fractional, in `text`) of `unit`.
    fn add_unit(&mut self, text: &str, unit: &str) -> Option<()> {
        let unit = unit.to_ascii_lowercase();
        let whole = || text.parse::<i64>().ok();
        match unit.as_str() {
            "year" | "years" | "yr" | "yrs" => {
                self.months = self.months.checked_add(whole()?.checked_mul(12)?)?;
            }
            "mon" | "mons" | "month" | "months" => {
                self.months = self.months.checked_add(whole()?)?;
            }
            "day" | "days" => self.days = self.days.checked_add(whole()?)?,
            "hour" | "hours" | "hr" | "hrs" => {
                self.micros = self
                    .micros
                    .checked_add(whole()?.checked_mul(3_600_000_000)?)?;
            }
            "min" | "mins" | "minute" | "minutes" => {
                self.micros = self.micros.checked_add(whole()?.checked_mul(60_000_000)?)?;
            }
            "sec" | "secs" | "second" | "seconds" => {
                self.micros = self.micros.checked_add(seconds_micros(text)?)?;
            }
            _ => return None,
        }
        Some(())
    }

    /// Adds a `[+-]H:MM[:SS[.ffffff]]` time.
    fn add_clock(&mut self, t: &str) -> Option<()> {
        let (neg, body) = signed(t);
        let (hms, frac) = match body.split_once('.') {
            Some((a, b)) => (a, b),
            None => (body, ""),
        };
        let mut p = hms.split(':');
        let h: i64 = p.next()?.parse().ok()?;
        let m: i64 = p.next()?.parse().ok()?;
        let sec: i64 = p.next().map(str::parse).transpose().ok()?.unwrap_or(0);
        if p.next().is_some() {
            return None;
        }
        let total = h
            .checked_mul(3_600_000_000)?
            .checked_add(m.checked_mul(60_000_000)?)?
            .checked_add(sec.checked_mul(1_000_000)?)?
            .checked_add(fraction_micros(frac)?)?;
        let total = if neg { -total } else { total };
        self.micros = self.micros.checked_add(total)?;
        Some(())
    }

    fn negate(&mut self) {
        self.micros = -self.micros;
        self.days = -self.days;
        self.months = -self.months;
    }
}

fn signed(t: &str) -> (bool, &str) {
    match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    }
}

/// `[-]S[.ffffff]` seconds to microseconds.
fn seconds_micros(t: &str) -> Option<i64> {
    let (neg, body) = signed(t);
    let (w, f) = match body.split_once('.') {
        Some((a, b)) => (a, b),
        None => (body, ""),
    };
    let v = w
        .parse::<i64>()
        .ok()?
        .checked_mul(1_000_000)?
        .checked_add(fraction_micros(f)?)?;
    Some(if neg { -v } else { v })
}

/// The binary form of an `interval` from its text output in any `IntervalStyle`.
fn interval_binary(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let iv = if let Some(rest) = s.strip_prefix('P') {
        iso_interval(rest)?
    } else if let Some(rest) = s.strip_prefix('@') {
        verbose_interval(rest)?
    } else if s
        .split_ascii_whitespace()
        .any(|w| w.bytes().any(|b| b.is_ascii_alphabetic()))
    {
        postgres_interval(s)?
    } else {
        sql_interval(s)?
    };
    iv.binary()
}

/// `1 year 2 mons -3 days +04:05:06.5` (`postgres`).
fn postgres_interval(s: &str) -> Option<Interval> {
    let mut iv = Interval::default();
    let mut words = s.split_ascii_whitespace();
    while let Some(w) = words.next() {
        if w.contains(':') {
            iv.add_clock(w)?;
        } else {
            iv.add_unit(w, words.next()?)?;
        }
    }
    Some(iv)
}

/// `@ 1 year 2 mons 3 days 4 hours 5 mins 6.5 secs ago` (`postgres_verbose`).
fn verbose_interval(s: &str) -> Option<Interval> {
    let mut iv = Interval::default();
    let mut words = s.split_ascii_whitespace().peekable();
    let mut ago = false;
    while let Some(w) = words.next() {
        if w == "ago" && words.peek().is_none() {
            ago = true;
            break;
        }
        iv.add_unit(w, words.next()?)?;
    }
    if ago {
        iv.negate();
    }
    Some(iv)
}

/// `P1Y2M3DT4H5M6.5S`, components possibly negative (`iso_8601`).
fn iso_interval(s: &str) -> Option<Interval> {
    let mut iv = Interval::default();
    let mut in_time = false;
    let mut num = String::new();
    for c in s.chars() {
        match c {
            'T' => {
                if !num.is_empty() {
                    return None;
                }
                in_time = true;
            }
            '0'..='9' | '.' | '-' | '+' => num.push(c),
            'Y' | 'M' | 'D' | 'H' | 'S' | 'W' => {
                let unit = match (c, in_time) {
                    ('Y', false) => "years",
                    ('M', false) => "mons",
                    ('W', false) => "weeks",
                    ('D', false) => "days",
                    ('H', true) => "hours",
                    ('M', true) => "mins",
                    ('S', true) => "secs",
                    _ => return None,
                };
                if unit == "weeks" {
                    let w: i64 = num.parse().ok()?;
                    iv.days = iv.days.checked_add(w.checked_mul(7)?)?;
                } else {
                    iv.add_unit(&num, unit)?;
                }
                num.clear();
            }
            _ => return None,
        }
    }
    num.is_empty().then_some(iv)
}

/// `1-2 3 4:05:06`, `-1-2 +3 -4:05:06`, `0` (`sql_standard`).
fn sql_interval(s: &str) -> Option<Interval> {
    let mut iv = Interval::default();
    for w in s.split_ascii_whitespace() {
        let (neg, body) = signed(w);
        if w.contains(':') {
            iv.add_clock(w)?;
        } else if let Some((y, m)) = body.split_once('-') {
            let months = y
                .parse::<i64>()
                .ok()?
                .checked_mul(12)?
                .checked_add(m.parse::<i64>().ok()?)?;
            iv.months = iv.months.checked_add(if neg { -months } else { months })?;
        } else {
            let d: i64 = body.parse().ok()?;
            iv.days = iv.days.checked_add(if neg { -d } else { d })?;
        }
    }
    Some(iv)
}

/// `int2vector` / `oidvector`: space-separated elements, lower bound 0.
fn vector_binary(elem: u32, s: &str) -> Option<Vec<u8>> {
    let items: Vec<&str> = s.split_ascii_whitespace().collect();
    let mut out = Vec::new();
    let ndim: i32 = if items.is_empty() { 0 } else { 1 };
    out.extend_from_slice(&ndim.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.extend_from_slice(&elem.to_be_bytes());
    if ndim == 1 {
        out.extend_from_slice(&i32::try_from(items.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&0i32.to_be_bytes());
    }
    for it in items {
        let b = text_to_binary(elem, it.as_bytes())?;
        out.extend_from_slice(&i32::try_from(b.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&b);
    }
    Some(out)
}

/// Most array dimensions (PostgreSQL's `MAXDIM`, a protocol bound).
const MAX_DIMS: usize = 6;

/// The binary form of an array from its text output (`{1,2}`, `{{"a b",NULL}}`,
/// `[0:1]={1,2}`).
fn array_binary(elem: u32, s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let (lower, body) = match s.strip_prefix('[') {
        Some(_) => {
            let (decl, body) = s.split_once('=')?;
            let mut lb = Vec::new();
            for d in decl.split(']') {
                if d.is_empty() {
                    continue;
                }
                let d = d.strip_prefix('[')?;
                let (lo, _hi) = d.split_once(':')?;
                lb.push(lo.trim().parse::<i32>().ok()?);
            }
            (Some(lb), body.trim())
        }
        None => (None, s),
    };
    let mut p = ArrayParser {
        s: body.as_bytes(),
        pos: 0,
        dims: Vec::new(),
        items: Vec::new(),
        elem_depth: None,
        // `box` is the one built-in type whose array delimiter is not a comma.
        delimiter: if elem == 603 { b';' } else { b',' },
    };
    p.parse(0)?;
    if p.pos != p.s.len() {
        return None;
    }
    let dims: Vec<usize> = p.dims.iter().copied().collect::<Option<Vec<usize>>>()?;
    let ndim = if p.items.is_empty() {
        0
    } else {
        if p.elem_depth.map(|d| d + 1) != Some(dims.len()) {
            return None;
        }
        dims.len()
    };
    if let Some(lb) = &lower
        && lb.len() != ndim
    {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&i32::try_from(ndim).ok()?.to_be_bytes());
    let has_null = p.items.iter().any(Option::is_none);
    out.extend_from_slice(&i32::from(has_null).to_be_bytes());
    out.extend_from_slice(&elem.to_be_bytes());
    for i in 0..ndim {
        let len = *dims.get(i)?;
        out.extend_from_slice(&i32::try_from(len).ok()?.to_be_bytes());
        let lb = lower.as_ref().and_then(|l| l.get(i).copied()).unwrap_or(1);
        out.extend_from_slice(&lb.to_be_bytes());
    }
    for it in &p.items {
        match it {
            None => out.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(t) => {
                let b = text_to_binary(elem, t.as_bytes())?;
                out.extend_from_slice(&i32::try_from(b.len()).ok()?.to_be_bytes());
                out.extend_from_slice(&b);
            }
        }
    }
    Some(out)
}

struct ArrayParser<'a> {
    s: &'a [u8],
    pos: usize,
    /// Length of each dimension, from the outermost (`None`: not closed yet).
    dims: Vec<Option<usize>>,
    /// Elements in row-major order (`None`: NULL).
    items: Vec<Option<String>>,
    /// Depth at which elements appear (all at the same one).
    elem_depth: Option<usize>,
    /// What separates elements.
    delimiter: u8,
}

impl ArrayParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    /// Parses `{…}` at `depth`, checking that sibling sub-arrays have the same length.
    fn parse(&mut self, depth: usize) -> Option<()> {
        if depth >= MAX_DIMS {
            return None;
        }
        self.skip_ws();
        if self.peek()? != b'{' {
            return None;
        }
        self.pos += 1;
        self.skip_ws();
        let mut count = 0usize;
        if self.peek()? == b'}' {
            self.pos += 1;
            return self.close(depth, 0);
        }
        loop {
            self.skip_ws();
            if self.peek()? == b'{' {
                self.parse(depth + 1)?;
            } else {
                if self.elem_depth.is_some_and(|d| d != depth) {
                    return None;
                }
                self.elem_depth = Some(depth);
                let v = self.element()?;
                self.items.push(v);
            }
            count += 1;
            self.skip_ws();
            match self.peek()? {
                b if b == self.delimiter => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return self.close(depth, count);
                }
                _ => return None,
            }
        }
    }

    fn close(&mut self, depth: usize, count: usize) -> Option<()> {
        if self.dims.len() <= depth {
            self.dims.resize(depth + 1, None);
        }
        let slot = self.dims.get_mut(depth)?;
        match slot {
            Some(n) if *n != count => None,
            Some(_) => Some(()),
            None => {
                *slot = Some(count);
                Some(())
            }
        }
    }

    fn element(&mut self) -> Option<Option<String>> {
        if self.peek()? == b'"' {
            self.pos += 1;
            let mut v = Vec::new();
            loop {
                let b = self.peek()?;
                self.pos += 1;
                match b {
                    b'"' => break,
                    b'\\' => {
                        v.push(self.peek()?);
                        self.pos += 1;
                    }
                    _ => v.push(b),
                }
            }
            return Some(Some(String::from_utf8(v).ok()?));
        }
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == self.delimiter || b == b'}' {
                break;
            }
            if b == b'{' || b == b'"' {
                return None;
            }
            self.pos += 1;
        }
        let raw = std::str::from_utf8(self.s.get(start..self.pos)?)
            .ok()?
            .trim();
        if raw.is_empty() {
            return None;
        }
        if raw.eq_ignore_ascii_case("null") {
            return Some(None);
        }
        Some(Some(raw.to_owned()))
    }
}

pub(crate) fn parse_float(s: &str) -> Option<f64> {
    match s {
        "NaN" => Some(f64::NAN),
        "Infinity" => Some(f64::INFINITY),
        "-Infinity" => Some(f64::NEG_INFINITY),
        _ => s.parse::<f64>().ok(),
    }
}

/// A date or timestamp text without its ` BC` suffix, and whether it had one.
fn era(s: &str) -> (&str, bool) {
    s.strip_suffix(" BC")
        .map_or((s, false), |rest| (rest, true))
}

/// Days from 2000-01-01 to `YYYY-MM-DD` of the proleptic Gregorian calendar. The year has
/// four to seven digits, and before year 1 it counts back from 1 BC.
fn days_since_2000(s: &str, bc: bool) -> Option<i64> {
    let number = |t: &str, digits: std::ops::RangeInclusive<usize>| {
        (digits.contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()))
            .then(|| t.parse::<i64>().ok())
            .flatten()
    };
    let mut it = s.split('-');
    let written = number(it.next()?, 4..=7)?;
    let month = number(it.next()?, 2..=2)?;
    let day = number(it.next()?, 2..=2)?;
    if it.next().is_some() || written == 0 {
        return None;
    }
    let year = if bc { 1 - written } else { written };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let length = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + i64::from(leap),
        _ => return None,
    };
    if !(1..=length).contains(&day) {
        return None;
    }
    // Counted from 1 March, so that the leap day is a year's last.
    let y = if month <= 2 { year - 1 } else { year };
    let cycle = y.div_euclid(400);
    let of_cycle = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let of_era = of_cycle * 365 + of_cycle / 4 - of_cycle / 100 + of_year;
    // 730425 days lie between 1 March of year 0 and 2000-01-01.
    Some(cycle * 146_097 + of_era - 730_425)
}

/// `YYYY-MM-DD HH:MM:SS[.ffffff][±HH[:MM]][ BC]` to microseconds since 2000-01-01 UTC.
fn timestamp_micros(s: &str) -> Option<i64> {
    let (s, bc) = era(s);
    let (date, rest) = s.split_once(' ')?;
    let days = days_since_2000(date, bc)?;
    let (clock, offset_secs) = match rest.find(['+', '-']) {
        Some(i) => {
            let (c, o) = rest.split_at(i);
            let sign: i64 = if o.starts_with('-') { -1 } else { 1 };
            let o = o.get(1..)?;
            let mut parts = o.split(':');
            let h: i64 = parts.next()?.parse().ok()?;
            let m: i64 = parts.next().map(str::parse).transpose().ok()?.unwrap_or(0);
            (c, sign * (h * 3600 + m * 60))
        }
        None => (rest, 0),
    };
    let (hms, frac) = match clock.split_once('.') {
        Some((a, b)) => (a, b),
        None => (clock, ""),
    };
    let mut p = hms.split(':');
    let h: i64 = p.next()?.parse().ok()?;
    let mi: i64 = p.next()?.parse().ok()?;
    let se: i64 = p.next()?.parse().ok()?;
    let mut micros: i64 = 0;
    if !frac.is_empty() {
        let digits: String = frac.chars().take(6).collect();
        let n: i64 = digits.parse().ok()?;
        micros = n * 10i64.pow(6u32.saturating_sub(u32::try_from(digits.len()).ok()?));
    }
    let secs = days
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + se)?
        .checked_sub(offset_secs)?;
    secs.checked_mul(1_000_000)?.checked_add(micros)
}

/// Best-effort text of a bound parameter for telemetry: text format as is, binary format for
/// a few integer types; otherwise hex.
pub fn param_display(value: &[u8], binary: bool, oid: u32) -> String {
    if !binary {
        return String::from_utf8_lossy(value).into_owned();
    }
    match (oid, value.len()) {
        (21, 2) => i16::from_be_bytes([value[0], value[1]]).to_string(),
        (23, 4) | (26, 4) => {
            let mut a = [0u8; 4];
            a.copy_from_slice(value);
            if oid == 23 {
                i32::from_be_bytes(a).to_string()
            } else {
                u32::from_be_bytes(a).to_string()
            }
        }
        (20, 8) => {
            let mut a = [0u8; 8];
            a.copy_from_slice(value);
            i64::from_be_bytes(a).to_string()
        }
        (25 | 1043 | 19 | 1042 | 705, _) => String::from_utf8_lossy(value).into_owned(),
        _ => format!("\\x{}", hex::encode(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(text_to_binary(23, b"42"), Some(vec![0, 0, 0, 42]));
        assert_eq!(text_to_binary(20, b"-1"), Some(vec![0xff; 8]));
        assert_eq!(text_to_binary(16, b"t"), Some(vec![1]));
        assert_eq!(text_to_binary(25, b"abc"), Some(b"abc".to_vec()));
        assert_eq!(text_to_binary(17, b"\\x0102"), Some(vec![1, 2]));
        assert_eq!(
            text_to_binary(701, b"1.5"),
            Some(1.5f64.to_be_bytes().to_vec())
        );
        assert_eq!(
            text_to_binary(1082, b"2000-01-02"),
            Some(1i32.to_be_bytes().to_vec())
        );
        assert_eq!(
            text_to_binary(1184, b"2000-01-01 00:00:01.5+00"),
            Some(1_500_000i64.to_be_bytes().to_vec())
        );
        assert_eq!(
            text_to_binary(1114, b"2000-01-01 01:00:00"),
            Some(3_600_000_000i64.to_be_bytes().to_vec())
        );
        assert_eq!(text_to_binary(23, b"x"), None);
        // numeric_send (src/backend/utils/adt/numeric.c): int16 ndigits, weight, sign,
        // dscale, then base-10000 digits without leading or trailing zero groups.
        let numeric = |ndigits: i16, weight: i16, sign: u16, dscale: i16, digits: &[i16]| {
            let mut v = Vec::new();
            v.extend_from_slice(&ndigits.to_be_bytes());
            v.extend_from_slice(&weight.to_be_bytes());
            v.extend_from_slice(&sign.to_be_bytes());
            v.extend_from_slice(&dscale.to_be_bytes());
            for d in digits {
                v.extend_from_slice(&d.to_be_bytes());
            }
            Some(v)
        };
        assert_eq!(text_to_binary(1700, b"1"), numeric(1, 0, 0, 0, &[1]));
        assert_eq!(
            text_to_binary(1700, b"-12.340"),
            numeric(2, 0, 0x4000, 3, &[12, 3400])
        );
        assert_eq!(
            text_to_binary(1700, b"123456789.5"),
            numeric(4, 2, 0, 1, &[1, 2345, 6789, 5000])
        );
        assert_eq!(text_to_binary(1700, b"10000"), numeric(1, 1, 0, 0, &[1]));
        assert_eq!(
            text_to_binary(1700, b"0.00000001"),
            numeric(1, -2, 0, 8, &[1])
        );
        assert_eq!(text_to_binary(1700, b"0.00"), numeric(0, 0, 0, 2, &[]));
        assert_eq!(text_to_binary(1700, b"NaN"), numeric(0, 0, 0xC000, 0, &[]));
        // As the reference sends it (binary-types): the infinities have a scale of 32.
        assert_eq!(
            text_to_binary(1700, b"-Infinity"),
            numeric(0, 0, 0xF000, 32, &[])
        );
        // 1 BC is the year before year 1, and years past 9999 are written in full.
        assert_eq!(
            text_to_binary(1082, b"0001-12-31 BC"),
            text_to_binary(1082, b"0001-01-01").map(|d| {
                let day = i32::from_be_bytes([d[0], d[1], d[2], d[3]]) - 1;
                day.to_be_bytes().to_vec()
            })
        );
        assert_eq!(text_to_binary(1082, b"10000-02-30"), None);
        assert_eq!(text_to_binary(1082, b"0000-01-01"), None);
        assert_eq!(text_to_binary(1700, b"1.2.3"), None);
        assert_eq!(text_to_binary(1700, b"-"), None);
        // A type without a conversion (PostgreSQL itself sends no binary `aclitem`).
        assert_eq!(text_to_binary(1033, b"postgres=r/postgres"), None);
        // `xml[]` converts through its element (see `array_element`).
        assert!(text_to_binary(143, b"{<a/>,NULL}").is_some());
        assert_eq!(param_display(&[0, 0, 0, 7], true, 23), "7");
        assert_eq!(param_display(&[1, 2], true, 17), "\\x0102");
    }
}
