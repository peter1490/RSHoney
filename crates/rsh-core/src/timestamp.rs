//! UTC timestamps with one canonical RFC 3339 spelling.
//!
//! Input may carry any offset and any number of fractional digits; it is normalised to UTC.
//! Output is `YYYY-MM-DDTHH:MM:SS[.fff|.ffffff|.fffffffff]Z`: no fraction when the value is a
//! whole second, otherwise the shortest of 3, 6 or 9 digits that is exact. A timestamp already
//! in that form (such as `2026-12-14T03:12:44.218Z`) round-trips unchanged.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::Env;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Longest accepted input, in bytes. RFC 3339 with nanoseconds and an offset is 35.
const MAX_INPUT: usize = 64;

/// Why a string is not a valid timestamp.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimestampError {
    /// Not RFC 3339.
    #[error("not an RFC 3339 date-time: {0}")]
    Syntax(String),
    /// Outside years 0000–9999.
    #[error("date-time out of range")]
    OutOfRange,
    /// Longer than any RFC 3339 date-time.
    #[error("input longer than {MAX_INPUT} bytes")]
    TooLong,
}

/// A point in time, in UTC, with nanosecond precision.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// Unix epoch.
    pub const UNIX_EPOCH: Timestamp = Timestamp(OffsetDateTime::UNIX_EPOCH);

    /// Current wall-clock time according to `env`.
    pub fn now(env: &dyn Env) -> Self {
        Self::from_system_time(env.now()).unwrap_or(Self::UNIX_EPOCH)
    }

    /// Converts a `SystemTime`; `None` outside years 0000–9999.
    pub fn from_system_time(t: SystemTime) -> Option<Self> {
        let nanos: i128 = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => i128::try_from(d.as_nanos()).ok()?,
            Err(e) => -i128::try_from(e.duration().as_nanos()).ok()?,
        };
        Self::from_unix_nanos(nanos)
    }

    /// From nanoseconds since the Unix epoch; `None` outside years 0000–9999.
    pub fn from_unix_nanos(nanos: i128) -> Option<Self> {
        let dt = OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
        Self::checked(dt)
    }

    /// From milliseconds since the Unix epoch; `None` outside years 0000–9999.
    pub fn from_unix_millis(millis: i64) -> Option<Self> {
        Self::from_unix_nanos(i128::from(millis).checked_mul(1_000_000)?)
    }

    /// From seconds since the Unix epoch; `None` outside years 0000–9999.
    pub fn from_unix_seconds(secs: i64) -> Option<Self> {
        Self::from_unix_nanos(i128::from(secs).checked_mul(1_000_000_000)?)
    }

    fn checked(dt: OffsetDateTime) -> Option<Self> {
        (0..=9999).contains(&dt.year()).then_some(Self(dt))
    }

    /// Nanoseconds since the Unix epoch (negative before it).
    pub fn unix_nanos(&self) -> i128 {
        self.0.unix_timestamp_nanos()
    }

    /// Milliseconds since the Unix epoch (negative before it).
    pub fn unix_millis(&self) -> i64 {
        i64::try_from(self.unix_nanos().div_euclid(1_000_000)).unwrap_or(i64::MAX)
    }

    /// Seconds since the Unix epoch (negative before it).
    pub fn unix_seconds(&self) -> i64 {
        self.0.unix_timestamp()
    }

    /// As a `SystemTime`.
    pub fn to_system_time(&self) -> SystemTime {
        let nanos = self.unix_nanos();
        let magnitude =
            Duration::from_nanos(u64::try_from(nanos.unsigned_abs()).unwrap_or(u64::MAX));
        if nanos >= 0 {
            UNIX_EPOCH + magnitude
        } else {
            UNIX_EPOCH - magnitude
        }
    }

    /// `self - earlier`, or `None` when `earlier` is later than `self`.
    pub fn duration_since(&self, earlier: Timestamp) -> Option<Duration> {
        let diff = self.unix_nanos().checked_sub(earlier.unix_nanos())?;
        u64::try_from(diff).ok().map(Duration::from_nanos)
    }

    /// `self + d`, or `None` past year 9999.
    pub fn checked_add(&self, d: Duration) -> Option<Timestamp> {
        let nanos = i128::try_from(d.as_nanos()).ok()?;
        Self::from_unix_nanos(self.unix_nanos().checked_add(nanos)?)
    }

    /// `self - d`, or `None` before year 0000.
    pub fn checked_sub(&self, d: Duration) -> Option<Timestamp> {
        let nanos = i128::try_from(d.as_nanos()).ok()?;
        Self::from_unix_nanos(self.unix_nanos().checked_sub(nanos)?)
    }

    /// The underlying `time` value (UTC).
    pub fn as_offset_date_time(&self) -> OffsetDateTime {
        self.0
    }

    /// Parses RFC 3339 with any offset.
    pub fn parse(s: &str) -> Result<Self, TimestampError> {
        if s.len() > MAX_INPUT {
            return Err(TimestampError::TooLong);
        }
        let dt = OffsetDateTime::parse(s, &Rfc3339)
            .map_err(|e| TimestampError::Syntax(e.to_string()))?;
        let utc = OffsetDateTime::from_unix_timestamp_nanos(dt.unix_timestamp_nanos())
            .map_err(|_| TimestampError::OutOfRange)?;
        Self::checked(utc).ok_or(TimestampError::OutOfRange)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            d.year(),
            u8::from(d.month()),
            d.day(),
            d.hour(),
            d.minute(),
            d.second()
        )?;
        let n = d.nanosecond();
        if n == 0 {
        } else if n.is_multiple_of(1_000_000) {
            write!(f, ".{:03}", n / 1_000_000)?;
        } else if n.is_multiple_of(1_000) {
            write!(f, ".{:06}", n / 1_000)?;
        } else {
            write!(f, ".{n:09}")?;
        }
        f.write_str("Z")
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Timestamp {
    type Err = TimestampError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for Timestamp {
    fn schema_name() -> Cow<'static, str> {
        "Timestamp".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "format": "date-time",
            "description": "RFC 3339 date-time in UTC (`Z`), with 0, 3, 6 or 9 fractional digits.",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_round_trip() {
        for s in [
            "2026-12-14T03:12:44.218Z",
            "2026-12-14T03:12:44Z",
            "2026-12-14T03:12:44.218500Z",
            "2026-12-14T03:12:44.218500001Z",
            "1970-01-01T00:00:00Z",
        ] {
            assert_eq!(Timestamp::parse(s).unwrap().to_string(), s);
        }
    }

    #[test]
    fn normalises_offsets_and_digits() {
        let t = Timestamp::parse("2026-12-14T04:12:44.2180+01:00").unwrap();
        assert_eq!(t.to_string(), "2026-12-14T03:12:44.218Z");
    }

    #[test]
    fn rejects_garbage_and_extremes() {
        assert!(Timestamp::parse("yesterday").is_err());
        assert!(Timestamp::parse(&"9".repeat(200)).is_err());
        assert!(Timestamp::from_unix_seconds(i64::MAX).is_none());
        assert!(Timestamp::from_unix_seconds(i64::MIN).is_none());
    }

    #[test]
    fn system_time_conversions() {
        let env = rsh_base::TestEnv::default();
        let t = Timestamp::now(&env);
        assert_eq!(t.to_string(), "2026-01-01T00:00:00Z");
        assert_eq!(t.to_system_time(), env.now());
        let later = t.checked_add(Duration::from_millis(1500)).unwrap();
        assert_eq!(later.to_string(), "2026-01-01T00:00:01.500Z");
        assert_eq!(later.duration_since(t), Some(Duration::from_millis(1500)));
        assert_eq!(t.duration_since(later), None);
        let before = Timestamp::from_unix_millis(-1).unwrap();
        assert_eq!(before.to_string(), "1969-12-31T23:59:59.999Z");
        assert_eq!(
            Timestamp::from_system_time(before.to_system_time()),
            Some(before)
        );
    }
}
