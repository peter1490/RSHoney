//! Attribute values as data: literal text or bytes, and declared dynamic rules (current time
//! in a given format, tick counts since an epoch, counters that grow with time).
//!
//! Dynamic values are rendered from [`rsh_base::Env`] time at the moment they are sent, so a
//! decoy's root entry shows a moving clock and growing sequence numbers exactly as the
//! persona declares.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// A value: plain text, or a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ValueSpec {
    Text(String),
    Rule(ValueRule),
}

/// How a value is produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueRule {
    /// Text, optionally marked as a honeytoken.
    Text {
        text: String,
        #[serde(default)]
        honeytoken: Option<String>,
    },
    /// Bytes in hexadecimal.
    Hex {
        hex: String,
        #[serde(default)]
        honeytoken: Option<String>,
    },
    /// Bytes in standard base64.
    Base64 {
        base64: String,
        #[serde(default)]
        honeytoken: Option<String>,
    },
    /// Current UTC time rendered with `format`: `%Y %m %d %H %M %S` (zero-padded), `%y`
    /// (two-digit year), `%3` (milliseconds), `%6` (microseconds), `%7` (100-nanosecond
    /// units), `%%`.
    Time {
        format: String,
        #[serde(default)]
        offset_secs: i64,
    },
    /// Current time as a decimal count of `unit_ns`-nanosecond ticks since `epoch_unix`
    /// (seconds relative to 1970, may be negative).
    Ticks {
        epoch_unix: i64,
        unit_ns: u64,
        #[serde(default)]
        offset_secs: i64,
    },
    /// `base + (now - reference_unix) * per_hour / 3600`, never below `base`.
    Counter {
        base: u64,
        per_hour: u64,
        reference_unix: i64,
    },
}

/// A value that does not validate.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("value: {0}")]
pub struct ValueError(pub String);

fn unix_parts(now: SystemTime, offset: i64) -> (i64, u32) {
    let (secs, nanos) = match now.duration_since(UNIX_EPOCH) {
        Ok(d) => (
            i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            d.subsec_nanos(),
        ),
        Err(_) => (0, 0),
    };
    (secs.saturating_add(offset), nanos)
}

/// `now` as a Windows FILETIME: 100-nanosecond units since 1601-01-01 UTC.
pub(crate) fn filetime(now: SystemTime) -> i64 {
    const EPOCH_DIFFERENCE_SECS: i64 = 11_644_473_600;
    let (secs, nanos) = unix_parts(now, 0);
    secs.saturating_add(EPOCH_DIFFERENCE_SECS)
        .saturating_mul(10_000_000)
        .saturating_add(i64::from(nanos / 100))
}

/// Proleptic Gregorian date of a day count since 1970-01-01.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The day count since 1970-01-01 of a proleptic Gregorian date; `month` is 1..=12.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A generalized time (`YYYYMMDDHHMMSS.fZ`) or the two-digit-year form (`YYMMDDHHMMSSZ`) in
/// the form `YYYYMMDDHHMMSS.0Z`, fields past their range carried into the next one.
pub(crate) fn canonical_time(value: &[u8]) -> Option<String> {
    let body = value.strip_suffix(b"Z")?;
    let body = body.split(|b| *b == b'.').next()?;
    if !(body.len() == 12 || body.len() == 14) || !body.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |d: &[u8]| {
        d.iter()
            .fold(0i64, |n, b| n * 10 + i64::from(b.saturating_sub(b'0')))
    };
    let (year, rest) = body.split_at_checked(body.len() - 10)?;
    let year = match year.len() {
        2 if number(year) < 50 => 2000 + number(year),
        2 => 1900 + number(year),
        _ => number(year),
    };
    let mut fields = rest.chunks_exact(2).map(number);
    let mut next = || fields.next().unwrap_or_default();
    let (month, day, hour, minute, second) = (next(), next(), next(), next(), next());
    let months = year * 12 + month - 1;
    let days = days_from_civil(months.div_euclid(12), months.rem_euclid(12) + 1, 1) + day - 1;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let sod = seconds.rem_euclid(86_400);
    Some(format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}.0Z",
        sod / 3600,
        sod / 60 % 60,
        sod % 60
    ))
}

/// Renders a time format (see [`ValueRule::Time`]).
pub fn format_time(format: &str, now: SystemTime, offset_secs: i64) -> String {
    let (secs, nanos) = unix_parts(now, offset_secs);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&format!("{y:04}")),
            Some('y') => out.push_str(&format!("{:02}", y.rem_euclid(100))),
            Some('m') => out.push_str(&format!("{m:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('H') => out.push_str(&format!("{:02}", sod / 3600)),
            Some('M') => out.push_str(&format!("{:02}", (sod / 60) % 60)),
            Some('S') => out.push_str(&format!("{:02}", sod % 60)),
            Some('3') => out.push_str(&format!("{:03}", nanos / 1_000_000)),
            Some('6') => out.push_str(&format!("{:06}", nanos / 1_000)),
            Some('7') => out.push_str(&format!("{:07}", nanos / 100)),
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

impl ValueSpec {
    /// Checks that the spec can be rendered.
    pub fn validate(&self) -> Result<(), ValueError> {
        match self {
            ValueSpec::Text(_) => Ok(()),
            ValueSpec::Rule(r) => match r {
                ValueRule::Text { .. } => Ok(()),
                ValueRule::Hex { hex, .. } => hex::decode(hex)
                    .map(|_| ())
                    .map_err(|e| ValueError(format!("hex: {e}"))),
                ValueRule::Base64 { base64, .. } => base64::engine::general_purpose::STANDARD
                    .decode(base64)
                    .map(|_| ())
                    .map_err(|e| ValueError(format!("base64: {e}"))),
                ValueRule::Time { format, .. } => {
                    let mut chars = format.chars();
                    while let Some(c) = chars.next() {
                        if c == '%' {
                            match chars.next() {
                                Some(
                                    'Y' | 'y' | 'm' | 'd' | 'H' | 'M' | 'S' | '3' | '6' | '7' | '%',
                                ) => {}
                                other => {
                                    return Err(ValueError(format!(
                                        "unknown time token %{}",
                                        other.map(String::from).unwrap_or_default()
                                    )));
                                }
                            }
                        }
                    }
                    Ok(())
                }
                ValueRule::Ticks { unit_ns, .. } => {
                    if *unit_ns == 0 {
                        Err(ValueError("ticks unit_ns must be positive".into()))
                    } else {
                        Ok(())
                    }
                }
                ValueRule::Counter { .. } => Ok(()),
            },
        }
    }

    /// Whether the value changes with time.
    pub fn is_dynamic(&self) -> bool {
        matches!(
            self,
            ValueSpec::Rule(
                ValueRule::Time { .. } | ValueRule::Ticks { .. } | ValueRule::Counter { .. }
            )
        )
    }

    /// Honeytoken id attached to a literal value.
    pub fn honeytoken(&self) -> Option<&str> {
        match self {
            ValueSpec::Rule(
                ValueRule::Text { honeytoken, .. }
                | ValueRule::Hex { honeytoken, .. }
                | ValueRule::Base64 { honeytoken, .. },
            ) => honeytoken.as_deref(),
            _ => None,
        }
    }

    /// Renders the value at `now`. Invalid literals (rejected by `validate`) render empty.
    pub fn render(&self, now: SystemTime) -> Vec<u8> {
        match self {
            ValueSpec::Text(t) => t.as_bytes().to_vec(),
            ValueSpec::Rule(r) => match r {
                ValueRule::Text { text, .. } => text.as_bytes().to_vec(),
                ValueRule::Hex { hex, .. } => hex::decode(hex).unwrap_or_default(),
                ValueRule::Base64 { base64, .. } => base64::engine::general_purpose::STANDARD
                    .decode(base64)
                    .unwrap_or_default(),
                ValueRule::Time {
                    format,
                    offset_secs,
                } => format_time(format, now, *offset_secs).into_bytes(),
                ValueRule::Ticks {
                    epoch_unix,
                    unit_ns,
                    offset_secs,
                } => {
                    let (secs, nanos) = unix_parts(now, *offset_secs);
                    let since = i128::from(secs) - i128::from(*epoch_unix);
                    let total_ns = since * 1_000_000_000 + i128::from(nanos);
                    let ticks = total_ns / i128::from((*unit_ns).max(1));
                    ticks.to_string().into_bytes()
                }
                ValueRule::Counter {
                    base,
                    per_hour,
                    reference_unix,
                } => {
                    let (secs, _) = unix_parts(now, 0);
                    let elapsed = u128::try_from(secs.saturating_sub(*reference_unix)).unwrap_or(0);
                    let grown = elapsed.saturating_mul(u128::from(*per_hour)) / 3600;
                    u128::from(*base)
                        .saturating_add(grown)
                        .to_string()
                        .into_bytes()
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn renders_time_and_counters() {
        let now = UNIX_EPOCH + Duration::from_millis(1_767_225_600_123);
        assert_eq!(
            format_time("%Y%m%d%H%M%S.%3Z", now, 3_661),
            "20260101010101.123Z"
        );
        let c = ValueSpec::Rule(ValueRule::Counter {
            base: 1000,
            per_hour: 3600,
            reference_unix: 1_767_225_000,
        });
        assert_eq!(c.render(now), b"1600".to_vec());
        let t = ValueSpec::Rule(ValueRule::Ticks {
            epoch_unix: 0,
            unit_ns: 1_000_000_000,
            offset_secs: 0,
        });
        assert_eq!(t.render(now), b"1767225600".to_vec());
    }
}
