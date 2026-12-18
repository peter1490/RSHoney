//! Deterministic identifiers for rows the pipeline writes.
//!
//! The state store wants version-7 UUIDs (a millisecond timestamp, then random bits). A row
//! written from a derived record takes its timestamp from the record's own time and its
//! "random" bits from a SHA-256 digest of a pipeline key, so writing the same record again —
//! after a redelivery or a restart — targets the same row. Nothing attacker-controlled reaches
//! the identifier except through the digest.

use rsh_core::Timestamp;
use rsh_core::ids::{Id, IdKind};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A version-7 UUID with the timestamp `at_ms` (clamped to the 48-bit range) and the other bits
/// from SHA-256 of `key`.
pub fn derived_uuid(at_ms: i64, key: &str) -> Uuid {
    let digest = Sha256::digest(key.as_bytes());
    let mut random = [0u8; 10];
    for (r, d) in random.iter_mut().zip(digest.iter()) {
        *r = *d;
    }
    let ms = u64::try_from(at_ms.max(0)).unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    uuid::Builder::from_unix_timestamp_millis(ms, &random).into_uuid()
}

/// [`derived_uuid`] as a typed identifier.
pub fn derived_id<K: IdKind>(at_ms: i64, key: &str) -> Option<Id<K>> {
    Id::from_uuid(derived_uuid(at_ms, key)).ok()
}

/// `t` cut to whole microseconds (the precision the state store keeps), so that a value read
/// back compares equal to the value written.
pub fn micros(t: Timestamp) -> Timestamp {
    let n = t.unix_nanos();
    Timestamp::from_unix_nanos(n - n.rem_euclid(1_000)).unwrap_or(t)
}

/// Lower-case hexadecimal SHA-256 of `s`.
pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_core::ids::kind;

    #[test]
    fn identifiers_are_deterministic_and_valid() {
        let a = derived_id::<kind::Alert>(1_767_225_600_000, "alert:x").unwrap();
        let b = derived_id::<kind::Alert>(1_767_225_600_000, "alert:x").unwrap();
        let c = derived_id::<kind::Alert>(1_767_225_600_000, "alert:y").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.to_string().starts_with("alr_"));
        // Out-of-range times still give valid identifiers.
        assert!(derived_id::<kind::Alert>(-5, "k").is_some());
        assert!(derived_id::<kind::Alert>(i64::MAX, "k").is_some());
    }

    #[test]
    fn micros_truncates() {
        let t = Timestamp::from_unix_nanos(1_767_225_600_123_456_789).unwrap();
        assert_eq!(micros(t).unix_nanos(), 1_767_225_600_123_456_000);
        let neg = Timestamp::from_unix_nanos(-1_500).unwrap();
        assert_eq!(micros(neg).unix_nanos(), -2_000);
    }
}
