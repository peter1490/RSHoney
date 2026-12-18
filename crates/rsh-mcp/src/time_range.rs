//! Time ranges of tool calls: a default when the caller gives no start, a maximum length, and
//! the contract's timestamp form (RFC 3339 in UTC with `Z`, 0, 3, 6 or 9 fractional digits).

use std::time::{Duration, SystemTime};

use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use crate::error::ToolError;

/// Longest timestamp argument accepted.
pub const MAX_TIMESTAMP_LEN: usize = 40;

/// A resolved time range, formatted for the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    /// Start (inclusive).
    pub from: String,
    /// End (exclusive); `None` means up to now.
    pub to: Option<String>,
}

/// Formats `t` in UTC with `Z` and the shortest of 0, 3, 6 or 9 fractional digits.
pub fn format_utc(t: OffsetDateTime) -> Option<String> {
    let t = t.to_offset(UtcOffset::UTC);
    let nanos = t.nanosecond();
    let frac = if nanos == 0 {
        String::new()
    } else if nanos.is_multiple_of(1_000_000) {
        format!(".{:03}", nanos / 1_000_000)
    } else if nanos.is_multiple_of(1_000) {
        format!(".{:06}", nanos / 1_000)
    } else {
        format!(".{nanos:09}")
    };
    let year = t.year();
    if !(0..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}{frac}Z",
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

fn parse_arg(name: &'static str, s: &str) -> Result<OffsetDateTime, ToolError> {
    if s.len() > MAX_TIMESTAMP_LEN {
        return Err(ToolError::argument(name, "an RFC 3339 date-time"));
    }
    OffsetDateTime::parse(s, &Rfc3339)
        .map(|t| t.to_offset(UtcOffset::UTC))
        .map_err(|_| ToolError::argument(name, "an RFC 3339 date-time"))
}

/// Checks optional `from`/`to` arguments that the API defaults itself: each must be RFC 3339,
/// `from` before `to` when both are given. Returns them in the contract's form (UTC, `Z`).
pub fn optional_range(
    from: Option<&str>,
    to: Option<&str>,
) -> Result<(Option<String>, Option<String>), ToolError> {
    let from_t = from.map(|s| parse_arg("from", s)).transpose()?;
    let to_t = to.map(|s| parse_arg("to", s)).transpose()?;
    if let (Some(f), Some(t)) = (from_t, to_t)
        && f >= t
    {
        return Err(ToolError::argument("from", "must be before `to`"));
    }
    let fmt = |name: &'static str, t: Option<OffsetDateTime>| {
        t.map(|t| format_utc(t).ok_or_else(|| ToolError::argument(name, "out of range")))
            .transpose()
    };
    Ok((fmt("from", from_t)?, fmt("to", to_t)?))
}

fn truncate_secs(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).unwrap_or(t)
}

/// Resolves `from`/`to` against `now`: `to` defaults to now, `from` to `to - default`; the range
/// must be non-empty and at most `max` long.
pub fn resolve(
    from: Option<&str>,
    to: Option<&str>,
    now: SystemTime,
    default: Duration,
    max: Duration,
) -> Result<Window, ToolError> {
    let now = OffsetDateTime::from(now);
    let to_t = to.map(|s| parse_arg("to", s)).transpose()?;
    let from_t = from.map(|s| parse_arg("from", s)).transpose()?;
    let end = to_t.unwrap_or(now);
    let start = match from_t {
        Some(f) => f,
        None => end
            .checked_sub(time::Duration::try_from(default).unwrap_or(time::Duration::DAY))
            .ok_or_else(|| ToolError::argument("to", "too early"))?,
    };
    let start = truncate_secs(start);
    if start >= end {
        return Err(ToolError::argument("from", "must be before `to` (or now)"));
    }
    let len = end - start;
    if len > time::Duration::try_from(max).unwrap_or(time::Duration::MAX) {
        return Err(ToolError::argument(
            "from",
            "the time range is longer than this server allows",
        ));
    }
    let from = format_utc(start).ok_or_else(|| ToolError::argument("from", "out of range"))?;
    let to = match to_t {
        Some(t) => Some(
            format_utc(truncate_secs(t))
                .ok_or_else(|| ToolError::argument("to", "out of range"))?,
        ),
        None => None,
    };
    Ok(Window { from, to })
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3600;

    fn now() -> SystemTime {
        // 2026-01-01T00:00:00Z
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600)
    }

    #[test]
    fn default_and_max() {
        let w = resolve(
            None,
            None,
            now(),
            Duration::from_secs(24 * H),
            Duration::from_secs(48 * H),
        );
        assert_eq!(
            w.ok(),
            Some(Window {
                from: "2025-12-31T00:00:00Z".into(),
                to: None
            })
        );
        let w = resolve(
            Some("2025-12-01T00:00:00Z"),
            None,
            now(),
            Duration::from_secs(24 * H),
            Duration::from_secs(48 * H),
        );
        assert!(w.is_err());
        let w = resolve(
            Some("2025-12-31T12:00:00+01:00"),
            Some("2026-01-01T00:00:00.5Z"),
            now(),
            Duration::from_secs(24 * H),
            Duration::from_secs(48 * H),
        );
        assert_eq!(
            w.ok(),
            Some(Window {
                from: "2025-12-31T11:00:00Z".into(),
                to: Some("2026-01-01T00:00:00Z".into())
            })
        );
        let inverted = resolve(
            Some("2026-01-01T00:00:00Z"),
            Some("2025-12-31T00:00:00Z"),
            now(),
            Duration::from_secs(H),
            Duration::from_secs(48 * H),
        );
        assert!(inverted.is_err());
        assert!(
            resolve(
                Some("last week"),
                None,
                now(),
                Duration::from_secs(H),
                Duration::from_secs(H)
            )
            .is_err()
        );
    }

    #[test]
    fn formats() {
        let t = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_123_000_000).ok();
        assert_eq!(
            t.and_then(format_utc).as_deref(),
            Some("2026-01-01T00:00:00.123Z")
        );
        let t = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_000_000_001).ok();
        assert_eq!(
            t.and_then(format_utc).as_deref(),
            Some("2026-01-01T00:00:00.000000001Z")
        );
    }
}
