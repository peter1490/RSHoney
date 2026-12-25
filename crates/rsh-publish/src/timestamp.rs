//! Millisecond-precision UTC timestamps with one deterministic text form.
//!
//! Every timestamp this crate writes is `YYYY-MM-DDTHH:MM:SS.mmmZ` (RFC 3339, UTC, exactly three
//! fractional digits), which is also the form STIX 2.1 requires for `created` and `modified`.
//! Values are clamped to years 0000–9999 so formatting never fails.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::Env;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Milliseconds since the Unix epoch, UTC, clamped to `0000-01-01` … `9999-12-31T23:59:59.999`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

/// `0000-01-01T00:00:00.000Z` in Unix milliseconds.
const MIN_MILLIS: i64 = -62_167_219_200_000;
/// `9999-12-31T23:59:59.999Z` in Unix milliseconds.
const MAX_MILLIS: i64 = 253_402_300_799_999;

/// A timestamp string could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid RFC 3339 timestamp")]
pub struct TimestampError;

impl Timestamp {
    /// The earliest representable instant.
    pub const MIN: Timestamp = Timestamp(MIN_MILLIS);
    /// The latest representable instant.
    pub const MAX: Timestamp = Timestamp(MAX_MILLIS);

    /// From Unix milliseconds, clamped to the representable range.
    pub const fn from_unix_millis(ms: i64) -> Self {
        if ms < MIN_MILLIS {
            Timestamp(MIN_MILLIS)
        } else if ms > MAX_MILLIS {
            Timestamp(MAX_MILLIS)
        } else {
            Timestamp(ms)
        }
    }

    /// From Unix seconds, clamped.
    pub const fn from_unix_secs(secs: i64) -> Self {
        Self::from_unix_millis(secs.saturating_mul(1000))
    }

    /// Unix milliseconds.
    pub const fn unix_millis(self) -> i64 {
        self.0
    }

    /// Unix seconds (rounded towards negative infinity).
    pub const fn unix_secs(self) -> i64 {
        self.0.div_euclid(1000)
    }

    /// From a [`SystemTime`], clamped.
    pub fn from_system_time(t: SystemTime) -> Self {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Self::from_unix_millis(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
            Err(e) => Self::from_unix_millis(
                i64::try_from(e.duration().as_millis())
                    .map(|v| v.saturating_neg())
                    .unwrap_or(i64::MIN),
            ),
        }
    }

    /// Wall-clock now according to `env`.
    pub fn now(env: &dyn Env) -> Self {
        Self::from_system_time(env.now())
    }

    /// `self + d`, saturating at [`Timestamp::MAX`].
    pub fn saturating_add(self, d: Duration) -> Self {
        let ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Self::from_unix_millis(self.0.saturating_add(ms))
    }

    /// `self - d`, saturating at [`Timestamp::MIN`].
    pub fn saturating_sub(self, d: Duration) -> Self {
        let ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Self::from_unix_millis(self.0.saturating_sub(ms))
    }

    /// Time elapsed from `earlier` to `self`, or `None` if `earlier` is later.
    pub fn duration_since(self, earlier: Timestamp) -> Option<Duration> {
        let diff = self.0.checked_sub(earlier.0)?;
        u64::try_from(diff).ok().map(Duration::from_millis)
    }

    /// `YYYY-MM-DDTHH:MM:SS.mmmZ`.
    pub fn to_rfc3339(self) -> String {
        let (y, mo, d, h, mi, s, ms) = self.civil();
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
    }

    /// `YYYY-MM-DDTHH:MM:SS.ssssssZ`: six decimals, as TAXII 2.1 writes its own timestamps
    /// (the value is kept to the millisecond).
    pub fn to_rfc3339_micros(self) -> String {
        let (y, mo, d, h, mi, s, ms) = self.civil();
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}000Z")
    }

    /// `YYYY-MM-DD`.
    pub fn date_string(self) -> String {
        let (y, mo, d, ..) = self.civil();
        format!("{y:04}-{mo:02}-{d:02}")
    }

    /// Parses any RFC 3339 timestamp (any offset, any fractional precision); sub-millisecond
    /// digits are truncated.
    pub fn parse_rfc3339(s: &str) -> Result<Self, TimestampError> {
        if s.len() > 64 {
            return Err(TimestampError);
        }
        let dt = OffsetDateTime::parse(s, &Rfc3339).map_err(|_| TimestampError)?;
        let nanos = dt.unix_timestamp_nanos();
        let ms = nanos.div_euclid(1_000_000);
        let ms = i64::try_from(ms).map_err(|_| TimestampError)?;
        Ok(Self::from_unix_millis(ms))
    }

    /// Parses an HTTP-date in the preferred IMF-fixdate form (`Sun, 06 Nov 1994 08:49:37 GMT`).
    pub fn parse_http_date(s: &str) -> Result<Self, TimestampError> {
        use time::macros::format_description;
        if s.len() > 64 {
            return Err(TimestampError);
        }
        let fmt = format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        );
        let dt = time::PrimitiveDateTime::parse(s.trim(), fmt).map_err(|_| TimestampError)?;
        Ok(Self::from_unix_secs(dt.assume_utc().unix_timestamp()))
    }

    /// Civil date and time in UTC: (year, month, day, hour, minute, second, millisecond).
    fn civil(self) -> (i64, u32, u32, u32, u32, u32, u32) {
        // Howard Hinnant's days-to-civil; all values are in range thanks to the clamp.
        let days = self.0.div_euclid(86_400_000);
        let rem = self.0.rem_euclid(86_400_000);
        let ms = (rem % 1000) as u32;
        let secs_of_day = rem / 1000;
        let h = (secs_of_day / 3600) as u32;
        let mi = ((secs_of_day % 3600) / 60) as u32;
        let s = (secs_of_day % 60) as u32;
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let y = if m <= 2 { y + 1 } else { y };
        (y, m, d, h, mi, s, ms)
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({})", self.to_rfc3339())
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
        Timestamp::parse_rfc3339(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(
            Timestamp::from_unix_millis(0).to_rfc3339(),
            "1970-01-01T00:00:00.000Z"
        );
        assert_eq!(
            Timestamp::from_unix_millis(1_765_681_964_218).to_rfc3339(),
            "2025-12-14T03:12:44.218Z"
        );
        assert_eq!(Timestamp::MAX.to_rfc3339(), "9999-12-31T23:59:59.999Z");
        assert_eq!(Timestamp::MIN.to_rfc3339(), "0000-01-01T00:00:00.000Z");
        assert_eq!(
            Timestamp::from_unix_millis(-1).to_rfc3339(),
            "1969-12-31T23:59:59.999Z"
        );
        assert_eq!(
            Timestamp::from_unix_millis(951_782_400_000).date_string(),
            "2000-02-29"
        );
    }

    #[test]
    fn parse_round_trips_and_normalises_offsets() {
        let t = Timestamp::parse_rfc3339("2026-12-14T03:12:44.218Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-14T03:12:44.218Z");
        let t2 = Timestamp::parse_rfc3339("2026-12-14T04:12:44.218123+01:00").unwrap();
        assert_eq!(t, t2);
        assert!(Timestamp::parse_rfc3339("yesterday").is_err());
        assert!(Timestamp::parse_rfc3339(&"9".repeat(100)).is_err());
    }

    #[test]
    fn http_date() {
        let t = Timestamp::parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        assert_eq!(t.to_rfc3339(), "1994-11-06T08:49:37.000Z");
        assert!(Timestamp::parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT").is_err());
    }

    #[test]
    fn clamps_and_saturates() {
        assert_eq!(Timestamp::from_unix_millis(i64::MAX), Timestamp::MAX);
        assert_eq!(Timestamp::from_unix_secs(i64::MIN), Timestamp::MIN);
        assert_eq!(Timestamp::MAX.saturating_add(Duration::MAX), Timestamp::MAX);
        let a = Timestamp::from_unix_secs(10);
        let b = Timestamp::from_unix_secs(4);
        assert_eq!(a.duration_since(b), Some(Duration::from_secs(6)));
        assert_eq!(b.duration_since(a), None);
    }

    proptest::proptest! {
        #[test]
        fn any_millis_formats_and_parses_back(ms in proptest::num::i64::ANY) {
            let t = Timestamp::from_unix_millis(ms);
            let s = t.to_rfc3339();
            proptest::prop_assert_eq!(s.len(), 24);
            proptest::prop_assert_eq!(Timestamp::parse_rfc3339(&s).unwrap(), t);
        }
    }
}
