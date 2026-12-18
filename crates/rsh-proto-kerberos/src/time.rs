//! KerberosTime (GeneralizedTime, `YYYYMMDDHHMMSSZ`) and calendar conversion.
//!
//! Calendar arithmetic is done on values bounded by the parser (four-digit years), so it
//! cannot overflow.

use serde::{Deserialize, Serialize};

use crate::der::{DecodeError, Decoder, Deviation, Tlv};

/// A KerberosTime as received or as we will send it: the exact string plus its value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct KerberosTime {
    /// The GeneralizedTime contents octets, verbatim (lossy UTF-8 when serialised).
    #[serde(serialize_with = "crate::serde_hex::lossy_str")]
    pub text: Vec<u8>,
    /// Seconds since the Unix epoch (UTC).
    pub unix: i64,
    /// Fractional part in microseconds, when the string carried one.
    pub micros: Option<u32>,
}

/// How KerberosTime values are written by the façade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimePrecision {
    /// `YYYYMMDDHHMMSSZ`, as RFC 4120 prescribes.
    Seconds,
    /// `YYYYMMDDHHMMSS.fffZ`.
    Milliseconds,
}

impl KerberosTime {
    /// The time `unix` (+`micros`) formatted with `precision`.
    pub fn format(unix: i64, micros: u32, precision: TimePrecision) -> Self {
        let unix = unix.clamp(MIN_UNIX, MAX_UNIX);
        let days = unix.div_euclid(86_400);
        let secs = unix.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        let mut s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            y,
            m,
            d,
            secs / 3600,
            (secs / 60) % 60,
            secs % 60
        );
        let micros_out = match precision {
            TimePrecision::Seconds => None,
            TimePrecision::Milliseconds => {
                let ms = (micros.min(999_999)) / 1000;
                s.push_str(&format!(".{ms:03}"));
                Some(ms * 1000)
            }
        };
        s.push('Z');
        Self {
            text: s.into_bytes(),
            unix,
            micros: micros_out,
        }
    }

    /// The DER element.
    pub fn encode(&self) -> Vec<u8> {
        crate::der::tlv(crate::der::GENERALIZED_TIME, &self.text)
    }

    /// Decodes a KerberosTime; forms other than `YYYYMMDDHHMMSSZ` are a
    /// [`Deviation::TimeFormat`].
    pub fn decode(
        dec: &mut Decoder<'_>,
        tlv: &Tlv<'_>,
        at: &'static str,
    ) -> Result<Self, DecodeError> {
        crate::der::expect_tag(tlv, crate::der::GENERALIZED_TIME)?;
        let text = tlv.value;
        if text.len() > 32 {
            return Err(DecodeError::Limit("time"));
        }
        let (unix, micros, strict) = parse(text).ok_or(DecodeError::Malformed("time"))?;
        if !strict {
            dec.deviation(Deviation::TimeFormat, at)?;
        }
        Ok(Self {
            text: text.to_vec(),
            unix,
            micros,
        })
    }
}

/// 0001-01-01T00:00:00Z.
const MIN_UNIX: i64 = -62_135_596_800;
/// 9999-12-31T23:59:59Z.
const MAX_UNIX: i64 = 253_402_300_799;

fn digits(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v: i64 = 0;
    for &b in s {
        v = v * 10 + i64::from(b - b'0');
    }
    Some(v)
}

/// Parses GeneralizedTime. Returns (unix seconds, fraction in µs, strictly RFC 4120 form).
fn parse(text: &[u8]) -> Option<(i64, Option<u32>, bool)> {
    let base = text.get(..14)?;
    let y = digits(base.get(0..4)?)?;
    let mo = digits(base.get(4..6)?)?;
    let d = digits(base.get(6..8)?)?;
    let h = digits(base.get(8..10)?)?;
    let mi = digits(base.get(10..12)?)?;
    let s = digits(base.get(12..14)?)?;
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let mut rest = text.get(14..)?;
    let mut strict = true;
    let mut micros = None;
    if let Some((b'.', frac)) = rest.split_first() {
        let n = frac.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 || n > 9 {
            return None;
        }
        let mut us: u32 = 0;
        for b in frac.iter().take(n.min(6)) {
            us = us * 10 + u32::from(b - b'0');
        }
        for _ in n.min(6)..6 {
            us *= 10;
        }
        micros = Some(us);
        strict = false;
        rest = frac.get(n..)?;
    }
    match rest {
        [b'Z'] => {}
        [] => strict = false,
        _ => return None,
    }
    let days = days_from_civil(y, mo, d);
    Some((
        days * 86_400 + h * 3600 + mi * 60 + s.min(59),
        micros,
        strict,
    ))
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date of a day count since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{DecodeLimits, Tolerances};

    #[test]
    fn format_and_parse_agree() {
        for unix in [
            0i64,
            951_782_400,
            1_767_225_600,
            2_147_483_647,
            4_102_444_799,
        ] {
            let t = KerberosTime::format(unix, 0, TimePrecision::Seconds);
            assert_eq!(t.text.len(), 15);
            let (u, m, strict) = parse(&t.text).unwrap_or_else(|| panic!("{unix}"));
            assert_eq!((u, m, strict), (unix, None, true));
        }
        let t = KerberosTime::format(1_767_225_600, 123_456, TimePrecision::Milliseconds);
        assert_eq!(t.text, b"20260101000000.123Z");
        assert_eq!(
            String::from_utf8_lossy(&KerberosTime::format(0, 0, TimePrecision::Seconds).text),
            "19700101000000Z"
        );
    }

    #[test]
    fn deviations_follow_tolerance() {
        let l = DecodeLimits::generous();
        let strict = Tolerances::strict();
        let lenient = Tolerances::lenient();
        for (text, ok_strict) in [
            (&b"20260101000000Z"[..], true),
            (b"20260101000000.5Z", false),
            (b"20260101000000", false),
        ] {
            let e = crate::der::tlv(crate::der::GENERALIZED_TIME, text);
            let mut d = Decoder::new(&l, &strict);
            let t = d.single(&e, 0, "t").unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(KerberosTime::decode(&mut d, &t, "t").is_ok(), ok_strict);
            let mut d = Decoder::new(&l, &lenient);
            let t = d.single(&e, 0, "t").unwrap_or_else(|e| panic!("{e}"));
            assert!(KerberosTime::decode(&mut d, &t, "t").is_ok());
        }
        for bad in [
            &b"2026130100000Z"[..],
            b"20260230000000Z",
            b"2026010100000xZ",
            b"",
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
    }
}
