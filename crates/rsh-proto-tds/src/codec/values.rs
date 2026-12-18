//! Text forms of the values whose wire encoding is neither an integer nor a string:
//! floating point, money, decimal and numeric, the date and time types, `uniqueidentifier`.
//!
//! [`encode_text`] turns descriptor text into value bytes (without the length prefix);
//! [`render`] turns value bytes into text for telemetry. Both follow the encodings of the TDS
//! specification and never panic on malformed input: they return `None`.

use super::types::{TypeInfo, code};

/// 100-nanosecond ticks in a day.
const TICKS_PER_DAY: i64 = 864_000_000_000;

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let (m, d) = (i64::from(m), i64::from(d));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Days since 0001-01-01 of 1970-01-01-based `days`.
fn days_since_year1(days: i64) -> i64 {
    days - days_from_civil(1, 1, 1)
}

fn days_since_1900(days: i64) -> i64 {
    days - days_from_civil(1900, 1, 1)
}

/// `YYYY-MM-DD` → days since 1970-01-01.
fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    (civil_from_days(days) == (y, m, d)).then_some(days)
}

/// `hh:mm[:ss[.fffffff]]` → 100-ns ticks since midnight.
fn parse_time(s: &str) -> Option<i64> {
    let (clock, frac) = match s.trim().split_once('.') {
        Some((c, f)) => (c, f),
        None => (s.trim(), ""),
    };
    let mut it = clock.splitn(3, ':');
    let h: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let sec: i64 = match it.next() {
        Some(x) => x.parse().ok()?,
        None => 0,
    };
    if !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..60).contains(&sec) {
        return None;
    }
    if frac.len() > 7 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut f: i64 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    for _ in frac.len()..7 {
        f *= 10;
    }
    Some(((h * 60 + m) * 60 + sec) * 10_000_000 + f)
}

/// `date[ |T]time[ ±hh:mm]` → (days since 1970-01-01, ticks, offset minutes).
fn parse_datetime(s: &str) -> Option<(i64, i64, i16)> {
    let s = s.trim();
    let (date, rest) = match s.find([' ', 'T']) {
        Some(i) => (s.get(..i)?, s.get(i + 1..)?.trim()),
        None => (s, ""),
    };
    let days = parse_date(date)?;
    if rest.is_empty() {
        return Some((days, 0, 0));
    }
    let (time, offset) = match rest.rfind(['+', '-']) {
        Some(i) => (rest.get(..i)?.trim(), Some(rest.get(i..)?.trim())),
        None => (rest, None),
    };
    let ticks = parse_time(time)?;
    let off = match offset {
        None => 0,
        Some(o) => {
            let neg = o.starts_with('-');
            let (h, m) = o.get(1..)?.split_once(':')?;
            let (h, m): (i16, i16) = (h.parse().ok()?, m.parse().ok()?);
            if !(0..=14).contains(&h) || !(0..60).contains(&m) {
                return None;
            }
            let v = h * 60 + m;
            if neg { -v } else { v }
        }
    };
    Some((days, ticks, off))
}

/// `[-]digits[.digits]` scaled by `10^scale` (half away from zero) → (negative, magnitude).
fn parse_decimal(s: &str, scale: u8) -> Option<(bool, u128)> {
    let s = s.trim();
    let (neg, body) = match s.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (int, frac) = body.split_once('.').unwrap_or((body, ""));
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    if !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: u128 = 0;
    for b in int.bytes() {
        v = v.checked_mul(10)?.checked_add(u128::from(b - b'0'))?;
    }
    let digits = frac.as_bytes();
    for i in 0..usize::from(scale) {
        let d = digits.get(i).map_or(0, |b| b - b'0');
        v = v.checked_mul(10)?.checked_add(u128::from(d))?;
    }
    if digits.get(usize::from(scale)).is_some_and(|b| *b >= b'5') {
        v = v.checked_add(1)?;
    }
    Some((neg && v != 0, v))
}

fn pow10(n: u32) -> u128 {
    10u128.checked_pow(n).unwrap_or(u128::MAX)
}

fn time_len(scale: u8) -> usize {
    match scale {
        0..=2 => 3,
        3..=4 => 4,
        _ => 5,
    }
}

/// Ticks → the scaled unit, little-endian over the type's width.
fn time_bytes(ticks: i64, scale: u8) -> Option<Vec<u8>> {
    if scale > 7 {
        return None;
    }
    let div = 10i64.checked_pow(7 - u32::from(scale))?;
    let v = u64::try_from(ticks / div).ok()?;
    Some(v.to_le_bytes().get(..time_len(scale))?.to_vec())
}

fn date_bytes(days: i64) -> Option<Vec<u8>> {
    let d = u32::try_from(days_since_year1(days)).ok()?;
    Some(d.to_le_bytes().get(..3)?.to_vec())
}

/// Encodes `s` for type `t`; `None` when `t` is not one of these types or `s` does not parse.
pub(crate) fn encode_text(t: &TypeInfo, s: &str) -> Option<Vec<u8>> {
    match t {
        TypeInfo::Fixed { ty } => fixed(*ty, s),
        TypeInfo::ByteLen { ty, len } => match (*ty, *len) {
            (code::FLTN, 4) => fixed(code::FLT4, s),
            (code::FLTN, 8) => fixed(code::FLT8, s),
            (code::MONEYN, 4) => fixed(code::MONEY4, s),
            (code::MONEYN, 8) => fixed(code::MONEY, s),
            (code::DATETIMN, 4) => fixed(code::DATETIM4, s),
            (code::DATETIMN, 8) => fixed(code::DATETIME, s),
            (code::GUID, 16) => guid(s),
            _ => None,
        },
        TypeInfo::Decimal {
            len,
            precision,
            scale,
            ..
        } => {
            let (neg, v) = parse_decimal(s, *scale)?;
            if v >= pow10(u32::from(*precision)) {
                return None;
            }
            let n = usize::from(*len).checked_sub(1)?;
            let mag = v.to_le_bytes();
            if mag.get(n..).is_some_and(|r| r.iter().any(|b| *b != 0)) {
                return None;
            }
            let mut out = vec![u8::from(!neg)];
            out.extend_from_slice(mag.get(..n)?);
            Some(out)
        }
        TypeInfo::Date => date_bytes(parse_date(s)?),
        TypeInfo::Scaled { ty, scale } => match *ty {
            code::TIMEN => time_bytes(parse_time(s)?, *scale),
            code::DATETIME2N => {
                let (days, ticks, _) = parse_datetime(s)?;
                let mut out = time_bytes(ticks, *scale)?;
                out.extend(date_bytes(days)?);
                Some(out)
            }
            code::DATETIMEOFFSETN => {
                let (days, ticks, off) = parse_datetime(s)?;
                let total = days
                    .checked_mul(TICKS_PER_DAY)?
                    .checked_add(ticks)?
                    .checked_sub(i64::from(off).checked_mul(600_000_000)?)?;
                let (d, t) = (
                    total.div_euclid(TICKS_PER_DAY),
                    total.rem_euclid(TICKS_PER_DAY),
                );
                let mut out = time_bytes(t, *scale)?;
                out.extend(date_bytes(d)?);
                out.extend_from_slice(&off.to_le_bytes());
                Some(out)
            }
            _ => None,
        },
        _ => None,
    }
}

fn fixed(ty: u8, s: &str) -> Option<Vec<u8>> {
    match ty {
        code::FLT4 => Some(s.trim().parse::<f32>().ok()?.to_le_bytes().to_vec()),
        code::FLT8 => Some(s.trim().parse::<f64>().ok()?.to_le_bytes().to_vec()),
        code::MONEY | code::MONEY4 => {
            let (neg, v) = parse_decimal(s, 4)?;
            let v = i64::try_from(v).ok()?;
            let v = if neg { -v } else { v };
            if ty == code::MONEY4 {
                Some(i32::try_from(v).ok()?.to_le_bytes().to_vec())
            } else {
                let hi = i32::try_from(v >> 32).ok()?;
                let lo = (v & 0xFFFF_FFFF) as u32;
                let mut out = hi.to_le_bytes().to_vec();
                out.extend_from_slice(&lo.to_le_bytes());
                Some(out)
            }
        }
        code::DATETIME => {
            let (days, ticks, _) = parse_datetime(s)?;
            let mut d = i32::try_from(days_since_1900(days)).ok()?;
            // 1/300 s, rounded.
            let mut t = (ticks * 3 + 50_000) / 100_000;
            if t >= 300 * 86_400 {
                t -= 300 * 86_400;
                d = d.checked_add(1)?;
            }
            let mut out = d.to_le_bytes().to_vec();
            out.extend_from_slice(&u32::try_from(t).ok()?.to_le_bytes());
            Some(out)
        }
        code::DATETIM4 => {
            let (days, ticks, _) = parse_datetime(s)?;
            let mut d = u16::try_from(days_since_1900(days)).ok()?;
            let mut m = (ticks + 300_000_000) / 600_000_000;
            if m >= 1440 {
                m -= 1440;
                d = d.checked_add(1)?;
            }
            let mut out = d.to_le_bytes().to_vec();
            out.extend_from_slice(&u16::try_from(m).ok()?.to_le_bytes());
            Some(out)
        }
        _ => None,
    }
}

fn guid(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_start_matches('{').trim_end_matches('}');
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let b = hex::decode(&hex).ok().filter(|b| b.len() == 16)?;
    let mut out = Vec::with_capacity(16);
    out.extend(b.get(0..4)?.iter().rev());
    out.extend(b.get(4..6)?.iter().rev());
    out.extend(b.get(6..8)?.iter().rev());
    out.extend_from_slice(b.get(8..16)?);
    Some(out)
}

fn le_u64(b: &[u8]) -> Option<u64> {
    if b.len() > 8 {
        return None;
    }
    let mut a = [0u8; 8];
    a.get_mut(..b.len())?.copy_from_slice(b);
    Some(u64::from_le_bytes(a))
}

fn fmt_decimal(neg: bool, v: u128, scale: u32) -> String {
    let p = pow10(scale);
    let (i, f) = (v / p, v % p);
    let sign = if neg { "-" } else { "" };
    if scale == 0 {
        format!("{sign}{i}")
    } else {
        format!("{sign}{i}.{f:0w$}", w = scale as usize)
    }
}

fn fmt_date(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn fmt_time(ticks: i64, digits: u32) -> String {
    let secs = ticks / 10_000_000;
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if digits == 0 {
        return format!("{h:02}:{m:02}:{s:02}");
    }
    let frac = (ticks % 10_000_000) / 10i64.pow(7 - digits.min(7));
    format!("{h:02}:{m:02}:{s:02}.{frac:0w$}", w = digits as usize)
}

/// Renders value bytes `d` of type `t`; `None` when `t` is not one of these types or `d` is
/// malformed.
pub(crate) fn render(t: &TypeInfo, d: &[u8]) -> Option<String> {
    let year1 = days_from_civil(1, 1, 1);
    let y1900 = days_from_civil(1900, 1, 1);
    match (t.code(), d.len()) {
        (code::FLT4 | code::FLTN, 4) => Some(f32::from_le_bytes(d.try_into().ok()?).to_string()),
        (code::FLT8 | code::FLTN, 8) => Some(f64::from_le_bytes(d.try_into().ok()?).to_string()),
        (code::MONEY4 | code::MONEYN, 4) => {
            let v = i32::from_le_bytes(d.try_into().ok()?);
            Some(fmt_decimal(v < 0, u128::from(v.unsigned_abs()), 4))
        }
        (code::MONEY | code::MONEYN, 8) => {
            let hi = i32::from_le_bytes(d.get(..4)?.try_into().ok()?);
            let lo = u32::from_le_bytes(d.get(4..)?.try_into().ok()?);
            let v = (i64::from(hi) << 32) | i64::from(lo);
            Some(fmt_decimal(v < 0, u128::from(v.unsigned_abs()), 4))
        }
        (code::DATETIME | code::DATETIMN, 8) => {
            let days = i32::from_le_bytes(d.get(..4)?.try_into().ok()?);
            let t300 = u32::from_le_bytes(d.get(4..)?.try_into().ok()?);
            let ticks = i64::from(t300) * 100_000 / 3;
            Some(format!(
                "{} {}",
                fmt_date(y1900 + i64::from(days)),
                fmt_time(ticks.min(TICKS_PER_DAY - 1), 3)
            ))
        }
        (code::DATETIM4 | code::DATETIMN, 4) => {
            let days = u16::from_le_bytes(d.get(..2)?.try_into().ok()?);
            let mins = u16::from_le_bytes(d.get(2..)?.try_into().ok()?);
            Some(format!(
                "{} {}",
                fmt_date(y1900 + i64::from(days)),
                fmt_time((i64::from(mins) * 600_000_000).min(TICKS_PER_DAY - 1), 0)
            ))
        }
        (code::GUID, 16) => {
            let h = |r: std::ops::Range<usize>, rev: bool| -> Option<String> {
                let mut b = d.get(r)?.to_vec();
                if rev {
                    b.reverse();
                }
                Some(hex::encode_upper(b))
            };
            Some(format!(
                "{}-{}-{}-{}-{}",
                h(0..4, true)?,
                h(4..6, true)?,
                h(6..8, true)?,
                h(8..10, false)?,
                h(10..16, false)?
            ))
        }
        (code::DECIMALN | code::NUMERICN | code::DECIMAL | code::NUMERIC, n) if n >= 2 => {
            let scale = match t {
                TypeInfo::Decimal { scale, .. } => u32::from(*scale),
                _ => 0,
            };
            let mag = d.get(1..)?;
            if mag.len() > 16 {
                return None;
            }
            let mut a = [0u8; 16];
            a.get_mut(..mag.len())?.copy_from_slice(mag);
            let v = u128::from_le_bytes(a);
            Some(fmt_decimal(
                d.first() == Some(&0) && v != 0,
                v,
                scale.min(38),
            ))
        }
        (code::DATEN, 3) => Some(fmt_date(year1 + i64::try_from(le_u64(d)?).ok()?)),
        (code::TIMEN | code::DATETIME2N | code::DATETIMEOFFSETN, _) => {
            let TypeInfo::Scaled { ty, scale } = t else {
                return None;
            };
            let scale = (*scale).min(7);
            let tl = time_len(scale);
            let mul = 10i64.pow(7 - u32::from(scale));
            let ticks = i64::try_from(le_u64(d.get(..tl)?)?)
                .ok()?
                .checked_mul(mul)?
                .min(TICKS_PER_DAY - 1);
            let digits = u32::from(scale);
            match *ty {
                code::TIMEN if d.len() == tl => Some(fmt_time(ticks, digits)),
                code::DATETIME2N if d.len() == tl + 3 => {
                    let days = i64::try_from(le_u64(d.get(tl..)?)?).ok()?;
                    Some(format!(
                        "{} {}",
                        fmt_date(year1 + days),
                        fmt_time(ticks, digits)
                    ))
                }
                code::DATETIMEOFFSETN if d.len() == tl + 5 => {
                    let days = i64::try_from(le_u64(d.get(tl..tl + 3)?)?).ok()?;
                    let off = i16::from_le_bytes(d.get(tl + 3..)?.try_into().ok()?);
                    let total = (year1 + days)
                        .checked_mul(TICKS_PER_DAY)?
                        .checked_add(ticks)?
                        .checked_add(i64::from(off) * 600_000_000)?;
                    let (dd, tt) = (
                        total.div_euclid(TICKS_PER_DAY),
                        total.rem_euclid(TICKS_PER_DAY),
                    );
                    let sign = if off < 0 { '-' } else { '+' };
                    let a = off.unsigned_abs();
                    Some(format!(
                        "{} {} {sign}{:02}:{:02}",
                        fmt_date(dd),
                        fmt_time(tt, digits),
                        a / 60,
                        a % 60
                    ))
                }
                _ => None,
            }
        }
        _ => None,
    }
}
