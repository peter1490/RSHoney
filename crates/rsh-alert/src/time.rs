//! Time values: millisecond timestamps, RFC 3339 rendering and human durations (`10m`, `1d`).
//!
//! Every computation inside the engine works on signed milliseconds since the Unix epoch and
//! uses saturating arithmetic, so hostile timestamps (year 9999, negative years) cannot
//! overflow.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// 0000-01-01T00:00:00.000Z, the first instant RFC 3339 can write.
const FIRST_MILLIS: i64 = -62_167_219_200_000;
/// 9999-12-31T23:59:59.999Z, the last one.
const LAST_MILLIS: i64 = 253_402_300_799_999;

/// Milliseconds since the Unix epoch. Serialised as an RFC 3339 string with milliseconds
/// (`2026-12-14T03:12:44.218Z`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// Converts a [`SystemTime`] (times before the epoch become negative).
    pub fn from_system(t: SystemTime) -> Self {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Self(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
            Err(e) => Self(i64::try_from(e.duration().as_millis()).map_or(i64::MIN, |v| -v)),
        }
    }

    /// Converts back to a [`SystemTime`].
    pub fn to_system(self) -> SystemTime {
        if self.0 >= 0 {
            UNIX_EPOCH + Duration::from_millis(self.0.unsigned_abs())
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_millis(self.0.unsigned_abs()))
                .unwrap_or(UNIX_EPOCH)
        }
    }

    /// Parses an RFC 3339 timestamp. Returns `None` for anything else (bounded input length).
    /// An offset can take a written date outside years 0 to 9999 in UTC; such an instant is
    /// moved to the nearest end, so that what was read can be written again.
    pub fn parse_rfc3339(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        let dt = OffsetDateTime::parse(s, &Rfc3339).ok()?;
        let ms = dt.unix_timestamp_nanos() / 1_000_000;
        i64::try_from(ms)
            .ok()
            .map(|ms| Self(ms.clamp(FIRST_MILLIS, LAST_MILLIS)))
    }

    /// Renders as RFC 3339 in UTC with milliseconds. Out-of-range values render as the
    /// nearest representable instant.
    pub fn to_rfc3339(self) -> String {
        let nanos = i128::from(self.0.clamp(FIRST_MILLIS, LAST_MILLIS)) * 1_000_000;
        let dt =
            OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let ms = dt.millisecond();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            ms
        )
    }

    /// `self + d`, saturating.
    pub fn plus(self, d: Millis) -> Self {
        Self(self.0.saturating_add(d.0))
    }

    /// `self - d`, saturating.
    pub fn minus(self, d: Millis) -> Self {
        Self(self.0.saturating_sub(d.0))
    }

    /// `self - other` in milliseconds, saturating.
    pub fn since(self, other: Timestamp) -> Millis {
        Millis(self.0.saturating_sub(other.0))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Timestamp::parse_rfc3339(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("not an RFC 3339 timestamp: {s:?}")))
    }
}

/// A span of time in milliseconds. Serialised in the human form accepted by
/// [`parse_duration`] (`90s`, `10m`, `1h30m`, `2d`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Millis(pub i64);

impl Millis {
    /// From seconds.
    pub const fn secs(s: i64) -> Self {
        Self(s.saturating_mul(1_000))
    }
    /// From minutes.
    pub const fn mins(m: i64) -> Self {
        Self(m.saturating_mul(60_000))
    }
    /// From hours.
    pub const fn hours(h: i64) -> Self {
        Self(h.saturating_mul(3_600_000))
    }
    /// From days.
    pub const fn days(d: i64) -> Self {
        Self(d.saturating_mul(86_400_000))
    }
    /// Sum, saturating.
    pub fn plus(self, o: Millis) -> Self {
        Self(self.0.saturating_add(o.0))
    }
}

impl fmt::Display for Millis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_duration(*self))
    }
}

impl Serialize for Millis {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_duration(*self))
    }
}

impl<'de> Deserialize<'de> for Millis {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_duration(&s).map_err(serde::de::Error::custom)
    }
}

/// Upper bound on any duration in a rule or configuration: ten years.
pub const MAX_DURATION: Millis = Millis::days(3_660);

/// Parses `[<n><unit>]+` where unit is `ms`, `s`, `m`, `h`, `d` or `w`, e.g. `90s`, `1h30m`.
/// Zero is allowed (`0s`); the total must not exceed [`MAX_DURATION`].
pub fn parse_duration(s: &str) -> Result<Millis, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty duration".into());
    }
    if t.len() > 32 {
        return Err(format!("duration {s:?} is too long"));
    }
    let bytes = t.as_bytes();
    let mut i = 0usize;
    let mut total: i64 = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            return Err(format!(
                "duration {s:?}: expected a number at position {start} (format: 10m, 1h30m, 2d)"
            ));
        }
        let n: i64 = t[start..i]
            .parse()
            .map_err(|_| format!("duration {s:?}: number too large"))?;
        let ustart = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit_ms: i64 = match &t[ustart..i] {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            "" => {
                return Err(format!(
                    "duration {s:?}: missing unit after {n} (use ms, s, m, h, d or w)"
                ));
            }
            u => {
                return Err(format!(
                    "duration {s:?}: unknown unit {u:?} (use ms, s, m, h, d or w)"
                ));
            }
        };
        total = total.saturating_add(n.saturating_mul(unit_ms));
    }
    if total > MAX_DURATION.0 {
        return Err(format!("duration {s:?} exceeds the maximum of 3660d"));
    }
    Ok(Millis(total))
}

/// Renders a duration in the largest exact units (`1h30m`, `2d`, `0s`).
pub fn format_duration(d: Millis) -> String {
    let mut v = d.0;
    if v == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    if v < 0 {
        out.push('-');
        v = v.saturating_neg();
    }
    for (unit, ms) in [
        ("d", 86_400_000i64),
        ("h", 3_600_000),
        ("m", 60_000),
        ("s", 1_000),
        ("ms", 1),
    ] {
        let n = v / ms;
        if n > 0 {
            out.push_str(&n.to_string());
            out.push_str(unit);
            v -= n * ms;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_round_trip() {
        assert_eq!(parse_duration("10m"), Ok(Millis::mins(10)));
        assert_eq!(parse_duration("1h30m"), Ok(Millis::mins(90)));
        assert_eq!(parse_duration("2d"), Ok(Millis::days(2)));
        assert_eq!(parse_duration("0s"), Ok(Millis(0)));
        assert_eq!(parse_duration("250ms"), Ok(Millis(250)));
        assert_eq!(format_duration(Millis::mins(90)), "1h30m");
        assert_eq!(format_duration(Millis::days(1)), "1d");
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("m").is_err());
        assert!(parse_duration("10y").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("99999999999999999999d").is_err());
        assert!(parse_duration("4000d").is_err());
    }

    #[test]
    fn timestamps_round_trip() {
        let t = Timestamp::parse_rfc3339("2026-12-14T03:12:44.218Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-14T03:12:44.218Z");
        let t2 = Timestamp::parse_rfc3339("2026-12-14T04:12:44.218+01:00").unwrap();
        assert_eq!(t, t2);
        assert!(Timestamp::parse_rfc3339("yesterday").is_none());
        assert_eq!(Timestamp::from_system(t.to_system()), t);
        // What is out of range renders as the nearest end, and reads back.
        for (value, written) in [
            (i64::MIN, "0000-01-01T00:00:00.000Z"),
            (i64::MAX, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(Timestamp(value).to_rfc3339(), written);
            assert!(Timestamp::parse_rfc3339(written).is_some());
        }
        for text in ["0000-01-01T00:00:00+10:00", "9999-12-31T23:59:59-10:00"] {
            let t = Timestamp::parse_rfc3339(text).unwrap();
            assert_eq!(Timestamp::parse_rfc3339(&t.to_rfc3339()), Some(t), "{text}");
        }
    }
}
