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

/// Contract `MissId`: `^mis_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_miss_id(s: &str) -> bool {
    platform_id(s, "mis_")
}

/// Contract `DecoyId`: `^dcy_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_decoy_id(s: &str) -> bool {
    platform_id(s, "dcy_")
}

/// Contract `ProfileRef`, `name@version`
/// (`^[a-z0-9][a-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._+-]*$`), at most 128 characters.
pub fn is_profile_ref(s: &str) -> bool {
    let Some((name, version)) = s.split_once('@') else {
        return false;
    };
    let ok = |part: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool| {
        part.as_bytes().first().is_some_and(|b| first(*b)) && part.bytes().all(rest)
    };
    s.len() <= 128
        && ok(
            name,
            |b| b.is_ascii_lowercase() || b.is_ascii_digit(),
            |b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'),
        )
        && ok(
            version,
            |b| b.is_ascii_alphanumeric(),
            |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'),
        )
}

/// Contract `ActorId`: `^act_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_actor_id(s: &str) -> bool {
    platform_id(s, "act_")
}

/// Contract `ActorOperationId`: `^aop_[0-7][0-9a-hjkmnp-tv-z]{25}$` (an analyst operation, or
/// a request queued for the clustering engine).
pub fn is_actor_operation_id(s: &str) -> bool {
    platform_id(s, "aop_")
}

/// Contract `LabReplayId`: `^lrp_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_lab_replay_id(s: &str) -> bool {
    platform_id(s, "lrp_")
}

/// Contract `TransactionId`: `^txn_[0-7][0-9a-hjkmnp-tv-z]{25}$`.
pub fn is_transaction_id(s: &str) -> bool {
    platform_id(s, "txn_")
}

/// Contract `Sha256Digest`: `^[0-9a-f]{64}$`.
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A file digest as a hunt lists it (MD5, SHA-1, SHA-256 or SHA-512 in hex), lower-cased.
pub fn canonical_hash(s: &str) -> Option<String> {
    let ok = matches!(s.len(), 32 | 40 | 64 | 128) && s.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| s.to_ascii_lowercase())
}

/// A directory-match row identifier as this server passes it on (the contract gives no
/// pattern; rows are keyed by a SHA-256 prefix): 1–128 letters, digits, `-`, `_`, `.`, `:`,
/// starting with a letter or digit.
pub fn is_directory_match_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// A product (profile name) as `assistExploitActivity` accepts it: 1–128 letters, digits,
/// `-`, `_`, `.`, starting with a letter or digit.
pub fn is_product(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// A public key or signature in hex (at most 256 hex digits), lower-cased.
pub fn canonical_hex_key(s: &str) -> Option<String> {
    let ok = !s.is_empty()
        && s.len() <= 256
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then(|| s.to_ascii_lowercase())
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

/// Contract `SealStatus`.
pub const SEAL_STATUSES: &[&str] = &[
    "trusted",
    "valid_unpinned",
    "untrusted_key",
    "invalid",
    "unsealed",
];
/// Contract `PrincipalKind`.
pub const PRINCIPAL_KINDS: &[&str] = &["anonymous", "user", "api_key", "node", "system"];
/// Contract `AuditOutcome`.
pub const AUDIT_OUTCOMES: &[&str] = &["success", "denied", "failed"];
/// Contract `LabReplayStatus`.
pub const LAB_REPLAY_STATUSES: &[&str] = &["queued", "running", "completed", "failed"];
/// Contract `LabComparison`.
pub const LAB_COMPARISONS: &[&str] =
    &["identical", "different", "no_answer", "misbehaved", "error"];
/// Contract `Withheld`: why the API gives no bytes.
pub const WITHHELD: &[&str] = &[
    "credential",
    "credential_session",
    "recording_unreadable",
    "owner_unknown",
    "mark_unknown",
];
/// Contract `HuntSubjectKind`.
pub const HUNT_SUBJECT_KINDS: &[&str] = &["session", "artifact", "directory_match"];
/// Contract `Tlp`.
pub const TLP_MARKINGS: &[&str] = &["clear", "green", "amber", "amber_strict", "red"];
/// Contract `ClusterOpStatus`.
pub const CLUSTER_OP_STATUSES: &[&str] = &["pending", "applied", "refused"];
/// Kinds of a `ClusterOperation` (the contract's description of `kind`).
pub const CLUSTER_OP_KINDS: &[&str] = &["merge", "split", "pin_together", "pin_apart", "undo"];

/// Contract `MissStatus`.
pub const MISS_STATUSES: &[&str] = &["open", "replaying", "replayed", "closed"];
/// Contract `MissBasis`: what answered the request that had no exact answer.
pub const MISS_BASES: &[&str] = &["degraded", "twin", "none"];
/// Contract `MissResolution`.
pub const MISS_RESOLUTIONS: &[&str] = &[
    "fixed",
    "duplicate",
    "accepted",
    "not_reproducible",
    "wont_fix",
];
/// Contract `LabJobState`.
pub const LAB_JOB_STATES: &[&str] = &["queued", "running", "done", "failed"];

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
