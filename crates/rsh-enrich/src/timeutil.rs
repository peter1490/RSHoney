//! Conversions between [`rsh_base::Env`] time and the timestamps carried in enrichment output.

use std::time::{SystemTime, UNIX_EPOCH};

use rsh_base::Env;
use time::OffsetDateTime;

/// Converts a wall-clock instant to a UTC timestamp, saturating at the Unix epoch and at the
/// largest representable date instead of panicking.
pub(crate) fn to_offset(t: SystemTime) -> OffsetDateTime {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    from_unix(secs)
}

/// A UTC timestamp from Unix seconds, clamped to the range `time` can represent.
pub(crate) fn from_unix(secs: i64) -> OffsetDateTime {
    // 9999-12-31T23:59:59Z, the largest year without the `large-dates` feature.
    const MAX_SECS: i64 = 253_402_300_799;
    OffsetDateTime::from_unix_timestamp(secs.clamp(0, MAX_SECS))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// The current wall-clock time according to `env`.
pub(crate) fn now(env: &dyn Env) -> OffsetDateTime {
    to_offset(env.now())
}

/// Whole seconds from `then` to `now`, or `None` if `then` is in the future.
pub(crate) fn age_secs(now: OffsetDateTime, then: OffsetDateTime) -> Option<u64> {
    let secs = (now - then).whole_seconds();
    u64::try_from(secs).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn conversions_saturate() {
        assert_eq!(to_offset(UNIX_EPOCH), OffsetDateTime::UNIX_EPOCH);
        let far = UNIX_EPOCH + Duration::from_secs(u64::MAX / 4);
        assert_eq!(to_offset(far).year(), 9999);
        assert_eq!(from_unix(-5), OffsetDateTime::UNIX_EPOCH);
        let a = from_unix(100);
        let b = from_unix(160);
        assert_eq!(age_secs(b, a), Some(60));
        assert_eq!(age_secs(a, b), None);
    }
}
