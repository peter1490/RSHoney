//! A wall-clock instant with nanosecond precision, as stored in file metadata.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Seconds between 1601-01-01 (Windows `FILETIME` epoch) and 1970-01-01.
const FILETIME_EPOCH_OFFSET_SECS: i64 = 11_644_473_600;
/// `FILETIME` ticks (100 ns) per second.
const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;

/// An instant relative to the Unix epoch.
///
/// Serialised as an RFC 3339 string when the instant is representable as one (years 1 to
/// 9999), otherwise as integer seconds. Deserialises from either form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    /// Whole seconds since the Unix epoch (negative before 1970).
    pub secs: i64,
    /// Nanoseconds within the second, `0..1_000_000_000`.
    pub nanos: u32,
}

impl Timestamp {
    /// The Unix epoch.
    pub const EPOCH: Timestamp = Timestamp { secs: 0, nanos: 0 };

    /// From whole seconds since the Unix epoch.
    pub const fn from_unix(secs: i64) -> Self {
        Self { secs, nanos: 0 }
    }

    /// From a [`SystemTime`]. Instants outside the `i64` second range saturate.
    pub fn from_system_time(t: SystemTime) -> Self {
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                nanos: d.subsec_nanos(),
            },
            Err(e) => {
                let d = e.duration();
                let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                if d.subsec_nanos() == 0 {
                    Self {
                        secs: secs.saturating_neg(),
                        nanos: 0,
                    }
                } else {
                    Self {
                        secs: secs.saturating_neg().saturating_sub(1),
                        nanos: 1_000_000_000 - d.subsec_nanos(),
                    }
                }
            }
        }
    }

    /// From a Windows `FILETIME` (100 ns ticks since 1601-01-01). Every value is representable.
    pub fn from_filetime(ticks: u64) -> Self {
        let secs_since_1601 = ticks / FILETIME_TICKS_PER_SEC;
        let rem = ticks % FILETIME_TICKS_PER_SEC;
        // u64::MAX / 10^7 fits comfortably in i64.
        let secs = i64::try_from(secs_since_1601).unwrap_or(i64::MAX);
        Self {
            secs: secs.saturating_sub(FILETIME_EPOCH_OFFSET_SECS),
            // rem < 10^7, so rem * 100 < 10^9.
            nanos: u32::try_from(rem.saturating_mul(100)).unwrap_or(0),
        }
    }

    /// To a Windows `FILETIME`, or `None` before 1601 or beyond the `u64` range.
    pub fn to_filetime(self) -> Option<u64> {
        let since_1601 = self.secs.checked_add(FILETIME_EPOCH_OFFSET_SECS)?;
        let since_1601 = u64::try_from(since_1601).ok()?;
        since_1601
            .checked_mul(FILETIME_TICKS_PER_SEC)?
            .checked_add(u64::from(self.nanos / 100))
    }

    /// Seconds since the Unix epoch, truncated toward negative infinity.
    pub fn unix_secs(self) -> i64 {
        self.secs
    }

    fn to_offset_datetime(self) -> Option<OffsetDateTime> {
        let nanos = i128::from(self.secs)
            .checked_mul(1_000_000_000)?
            .checked_add(i128::from(self.nanos))?;
        OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
    }

    /// Parses an RFC 3339 string.
    pub fn parse_rfc3339(s: &str) -> Option<Self> {
        let dt = OffsetDateTime::parse(s, &Rfc3339).ok()?;
        Some(Self {
            secs: dt.unix_timestamp(),
            nanos: dt.nanosecond(),
        })
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self
            .to_offset_datetime()
            .and_then(|d| d.format(&Rfc3339).ok())
        {
            Some(s) => f.write_str(&s),
            None => write!(f, "@{}", self.secs),
        }
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self
            .to_offset_datetime()
            .and_then(|d| d.format(&Rfc3339).ok())
        {
            Some(text) => s.serialize_str(&text),
            None => s.serialize_i64(self.secs),
        }
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Timestamp;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 timestamp or integer seconds since the Unix epoch")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Timestamp, E> {
                Ok(Timestamp::from_unix(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Timestamp, E> {
                i64::try_from(v)
                    .map(Timestamp::from_unix)
                    .map_err(|_| E::custom("timestamp out of range"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Timestamp, E> {
                Timestamp::parse_rfc3339(v).ok_or_else(|| E::custom("invalid RFC 3339 timestamp"))
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_round_trip() {
        let t = Timestamp {
            secs: 1_700_000_000,
            nanos: 123_456_700,
        };
        let ft = t.to_filetime().unwrap_or(0);
        assert_eq!(Timestamp::from_filetime(ft), t);
        assert_eq!(
            Timestamp::from_filetime(0).secs,
            -FILETIME_EPOCH_OFFSET_SECS
        );
        assert!(
            Timestamp::from_unix(-FILETIME_EPOCH_OFFSET_SECS - 1)
                .to_filetime()
                .is_none()
        );
        let _ = Timestamp::from_filetime(u64::MAX);
    }

    #[test]
    fn serde_forms() {
        let t: Timestamp = serde_json::from_str("\"2023-03-14T10:22:31Z\"").unwrap_or_default();
        assert_eq!(t.secs, 1_678_789_351);
        let t2: Timestamp = serde_json::from_str("1678789351").unwrap_or_default();
        assert_eq!(t, t2);
        assert_eq!(
            serde_json::to_string(&t).unwrap_or_default(),
            "\"2023-03-14T10:22:31Z\""
        );
        let far = Timestamp::from_unix(i64::MAX);
        assert_eq!(
            serde_json::to_string(&far).unwrap_or_default(),
            i64::MAX.to_string()
        );
    }

    #[test]
    fn system_time_before_epoch() {
        let t = UNIX_EPOCH - std::time::Duration::from_millis(1500);
        let ts = Timestamp::from_system_time(t);
        assert_eq!(ts.secs, -2);
        assert_eq!(ts.nanos, 500_000_000);
    }
}
