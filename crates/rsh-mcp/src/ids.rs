//! Validators for values that are emitted as trusted fields. A value that fails its validator
//! is never emitted as trusted: it is dropped (and counted) or rendered as untrusted text.

use std::net::IpAddr;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Crockford base32 lower-case alphabet used after the prefix of platform identifiers.
fn crockford(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b't' | b'v'..=b'z')
}

/// `<prefix>_` followed by a UUIDv7 in 26 lower-case Crockford characters, the first `0`–`7`
/// (contract: `ActorId`, `SessionId`).
fn platform_id(s: &str, prefix: &str) -> bool {
    let Some(rest) = s.strip_prefix(prefix) else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 26
        && b.first().is_some_and(|c| (b'0'..=b'7').contains(c))
        && b.iter().all(|c| crockford(*c))
}

/// Contract `SessionId`: `^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_session_id(s: &str) -> bool {
    platform_id(s, "ses_")
}

/// Contract `ActorId`: `^act_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_actor_id(s: &str) -> bool {
    platform_id(s, "act_")
}

/// A vulnerability identifier as the API accepts it (1–64 characters of letters, digits, `-`,
/// `_`, `.`, `:`), and, stricter, starting with a letter or digit (no `.`/`..` path segment).
pub fn is_vuln_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// An opaque pagination cursor as this server passes it on: 1–512 URL-safe characters.
pub fn is_cursor(s: &str) -> bool {
    (1..=512).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'='))
}

/// The cursor as this server hands it out: the API's cursor in lowercase hex, so that the
/// field can never carry readable text whatever the API returned.
pub fn encode_cursor(api_cursor: &str) -> Option<String> {
    is_cursor(api_cursor).then(|| hex::encode(api_cursor.as_bytes()))
}

/// The API's cursor from a cursor this server handed out.
pub fn decode_cursor(arg: &str) -> Option<String> {
    if arg.is_empty()
        || arg.len() > 1024
        || arg.bytes().any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let bytes = hex::decode(arg).ok()?;
    let s = String::from_utf8(bytes).ok()?;
    is_cursor(&s).then_some(s)
}

/// A sort expression: 1–3 comma-separated field names, each optionally prefixed by `-`.
pub fn is_sort(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let keys: Vec<&str> = s.split(',').collect();
    keys.len() <= 3
        && keys.iter().all(|k| {
            let k = k.strip_prefix('-').unwrap_or(k);
            (1..=40).contains(&k.len())
                && k.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
        })
}

/// Parses an address and returns its canonical text.
pub fn canonical_ip(s: &str) -> Option<String> {
    if s.len() > 64 {
        return None;
    }
    s.parse::<IpAddr>().ok().map(|a| a.to_string())
}

/// Parses an RFC 3339 timestamp and returns it in UTC (`Z`), as the API formats them.
pub fn canonical_timestamp(s: &str) -> Option<String> {
    if s.len() > 64 {
        return None;
    }
    let t = OffsetDateTime::parse(s, &Rfc3339).ok()?;
    crate::time_range::format_utc(t)
}

/// Contract `AttackStage`.
pub const ATTACK_STAGES: &[&str] = &[
    "check",
    "trigger",
    "payload_delivery",
    "execution",
    "interactive",
];
/// Contract `Severity`.
pub const SEVERITIES: &[&str] = &["informational", "low", "medium", "high", "critical"];
/// Contract `SourceClass`.
pub const SOURCE_CLASSES: &[&str] = &[
    "research_scanner",
    "own_tooling",
    "commodity_bot",
    "exploit_sprayer",
    "hands_on_operator",
    "targeted",
];

/// The contract's spelling of `s` if it is one of `set`.
pub fn known(set: &'static [&'static str], s: &str) -> Option<&'static str> {
    set.iter().copied().find(|v| *v == s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(is_actor_id("act_01kc2v4m5d8y7q3w9e6r2t1y0v"));
        assert!(!is_actor_id("act_81kc2v4m5d8y7q3w9e6r2t1y0v"));
        assert!(!is_actor_id("act_01kc2v4m5d8y7q3w9e6r2t1y0"));
        assert!(!is_actor_id("act_01kc2v4m5d8y7q3w9e6r2t1yiu"));
        assert!(is_session_id("ses_01kc2v4m5d8y7q3w9e6r2t1y0v"));
        assert!(!is_session_id("act_01kc2v4m5d8y7q3w9e6r2t1y0v"));
    }

    #[test]
    fn vulns_and_sorts() {
        assert!(is_vuln_id("CVE-2024-3400"));
        assert!(is_vuln_id("rsh:fortios.sslvpn.heap"));
        assert!(!is_vuln_id(".."));
        assert!(!is_vuln_id("a/b"));
        assert!(!is_vuln_id(&"x".repeat(65)));
        assert!(is_sort("-started_at,source.ip"));
        assert!(!is_sort("a,b,c,d"));
        assert!(!is_sort("started_at desc"));
    }

    #[test]
    fn cursors_round_trip_as_hex() {
        let e = encode_cursor("c2VzXzAx=").unwrap_or_default();
        assert!(e.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(decode_cursor(&e).as_deref(), Some("c2VzXzAx="));
        assert_eq!(encode_cursor("has space"), None);
        assert_eq!(decode_cursor("zz"), None);
        assert_eq!(decode_cursor(&hex::encode("a b")), None);
    }

    #[test]
    fn timestamps() {
        assert_eq!(
            canonical_timestamp("2026-03-01T10:00:00+02:00").as_deref(),
            Some("2026-03-01T08:00:00Z")
        );
        assert_eq!(
            canonical_timestamp("2026-03-01T08:00:00.123Z").as_deref(),
            Some("2026-03-01T08:00:00.123Z")
        );
        assert_eq!(canonical_timestamp("yesterday"), None);
    }
}
