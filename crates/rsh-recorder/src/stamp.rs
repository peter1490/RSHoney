//! Timestamps: a monotonic reading for ordering and a wall-clock reading for display.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::Env;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::FormatItem;
use time::macros::format_description;

/// One reading of both clocks of an [`Env`], taken together.
///
/// `mono` orders events (it never goes backwards); `wall` is what an analyst reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Monotonic time since the environment's origin.
    pub mono: Duration,
    /// Wall-clock time.
    pub wall: WallTime,
}

impl Stamp {
    /// Reads both clocks of `env`.
    pub fn now(env: &dyn Env) -> Self {
        Self {
            mono: env.monotonic(),
            wall: WallTime::from_system(env.now()),
        }
    }
}

/// Wall-clock instant with nanosecond precision, serialised as RFC 3339 UTC
/// (`2026-01-01T00:00:00.000000000Z`). Instants before the Unix epoch clamp to the epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WallTime {
    unix_nanos: u64,
}

const RFC3339_NANOS: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");

impl WallTime {
    /// From nanoseconds since the Unix epoch.
    pub const fn from_unix_nanos(unix_nanos: u64) -> Self {
        Self { unix_nanos }
    }

    /// From a [`SystemTime`]; saturates at the epoch and at `u64::MAX` nanoseconds (year 2554).
    pub fn from_system(t: SystemTime) -> Self {
        let nanos = t
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self { unix_nanos: nanos }
    }

    /// Nanoseconds since the Unix epoch.
    pub const fn unix_nanos(self) -> u64 {
        self.unix_nanos
    }

    /// As a [`SystemTime`].
    pub fn to_system(self) -> SystemTime {
        UNIX_EPOCH + Duration::from_nanos(self.unix_nanos)
    }

    /// This instant shifted by the signed difference `to - from` of two monotonic readings.
    pub fn shifted(self, from: Duration, to: Duration) -> Self {
        let n = if to >= from {
            let d = u64::try_from((to - from).as_nanos()).unwrap_or(u64::MAX);
            self.unix_nanos.saturating_add(d)
        } else {
            let d = u64::try_from((from - to).as_nanos()).unwrap_or(u64::MAX);
            self.unix_nanos.saturating_sub(d)
        };
        Self { unix_nanos: n }
    }

    fn to_offset(self) -> OffsetDateTime {
        // u64 nanoseconds end in 2554, well inside the range `time` accepts.
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(self.unix_nanos))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }
}

impl fmt::Display for WallTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_offset().format(RFC3339_NANOS) {
            Ok(s) => f.write_str(&s),
            Err(_) => write!(f, "@{}ns", self.unix_nanos),
        }
    }
}

/// Error parsing a [`WallTime`].
#[derive(Debug, thiserror::Error)]
#[error("invalid wall-clock timestamp: {0}")]
pub struct WallTimeParseError(String);

impl FromStr for WallTime {
    type Err = WallTimeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let dt = time::PrimitiveDateTime::parse(s, RFC3339_NANOS)
            .map_err(|e| WallTimeParseError(e.to_string()))?
            .assume_utc();
        let n = dt.unix_timestamp_nanos();
        let n = u64::try_from(n).map_err(|_| WallTimeParseError("out of range".into()))?;
        Ok(Self { unix_nanos: n })
    }
}

impl Serialize for WallTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for WallTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_time_round_trips_through_rfc3339() {
        let t = WallTime::from_unix_nanos(1_767_225_600_123_456_789);
        let s = t.to_string();
        assert_eq!(s, "2026-01-01T00:00:00.123456789Z");
        assert_eq!(s.parse::<WallTime>().ok(), Some(t));
        let json = serde_json::to_string(&t).unwrap_or_default();
        assert_eq!(json, "\"2026-01-01T00:00:00.123456789Z\"");
    }

    #[test]
    fn shift_is_signed_and_saturating() {
        let t = WallTime::from_unix_nanos(1_000);
        let a = Duration::from_nanos(500);
        let b = Duration::from_nanos(800);
        assert_eq!(t.shifted(a, b).unix_nanos(), 1_300);
        assert_eq!(t.shifted(b, a).unix_nanos(), 700);
        assert_eq!(t.shifted(Duration::from_secs(10), a).unix_nanos(), 0);
    }

    #[test]
    fn pre_epoch_clamps() {
        let t = WallTime::from_system(UNIX_EPOCH - Duration::from_secs(5));
        assert_eq!(t.unix_nanos(), 0);
    }
}
