//! Millisecond timestamps, serialised as RFC 3339 strings.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Largest representable instant: 9999-12-31T23:59:59.999Z.
const MAX_MILLIS: u64 = 253_402_300_799_999;

/// A point in time with millisecond precision, as Unix milliseconds.
///
/// Serialised as an RFC 3339 string in UTC (`2026-12-14T03:12:44.218Z`), the form the
/// event schema uses for `@timestamp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// From Unix milliseconds (clamped to year 9999).
    pub fn from_unix_millis(ms: u64) -> Self {
        Self(ms.min(MAX_MILLIS))
    }

    /// From Unix seconds (clamped to year 9999).
    pub fn from_unix_secs(secs: u64) -> Self {
        Self::from_unix_millis(secs.saturating_mul(1000))
    }

    /// From a `SystemTime` (instants before the epoch become the epoch).
    pub fn from_system_time(t: SystemTime) -> Self {
        let ms = t
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self::from_unix_millis(ms)
    }

    /// The current wall-clock time according to `env`.
    pub fn now(env: &dyn rsh_base::Env) -> Self {
        Self::from_system_time(env.now())
    }

    /// Unix milliseconds.
    pub fn unix_millis(self) -> u64 {
        self.0
    }

    /// Unix seconds (rounded down).
    pub fn unix_secs(self) -> u64 {
        self.0 / 1000
    }

    /// This instant plus `d`, saturating.
    pub fn saturating_add(self, d: Duration) -> Self {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Self::from_unix_millis(self.0.saturating_add(ms))
    }

    /// This instant minus `d`, saturating at the epoch.
    pub fn saturating_sub(self, d: Duration) -> Self {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Self(self.0.saturating_sub(ms))
    }

    /// RFC 3339 rendering in UTC.
    pub fn to_rfc3339(self) -> String {
        let nanos = i128::from(self.0).saturating_mul(1_000_000);
        OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .ok()
            .and_then(|t| t.format(&Rfc3339).ok())
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
    }

    /// Parses an RFC 3339 string.
    pub fn parse_rfc3339(s: &str) -> Option<Self> {
        let t = OffsetDateTime::parse(s, &Rfc3339).ok()?;
        let ms = t.unix_timestamp_nanos() / 1_000_000;
        u64::try_from(ms).ok().map(Self::from_unix_millis)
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
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Text(String),
            Millis(u64),
        }
        match Repr::deserialize(d)? {
            Repr::Text(s) => Self::parse_rfc3339(&s)
                .ok_or_else(|| serde::de::Error::custom("invalid RFC 3339 timestamp")),
            Repr::Millis(ms) => Ok(Self::from_unix_millis(ms)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_rfc3339() {
        let t = Timestamp::from_unix_millis(1_797_217_964_218);
        let s = t.to_rfc3339();
        assert_eq!(s, "2026-12-14T03:12:44.218Z");
        assert_eq!(Timestamp::parse_rfc3339(&s), Some(t));
        let json = serde_json::to_string(&t).unwrap_or_default();
        assert_eq!(json, "\"2026-12-14T03:12:44.218Z\"");
    }

    #[test]
    fn clamps_extremes() {
        let t = Timestamp::from_unix_millis(u64::MAX);
        assert!(t.to_rfc3339().starts_with("9999-12-31"));
        assert_eq!(
            Timestamp::from_system_time(UNIX_EPOCH),
            Timestamp::default()
        );
    }
}
