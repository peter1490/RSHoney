//! Identifiers, timestamps and value digests.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Longest identifier accepted, in bytes.
pub const MAX_ID_LEN: usize = 256;

/// Why a string was refused as an identifier.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The identifier is empty.
    #[error("identifier is empty")]
    Empty,
    /// The identifier is longer than [`MAX_ID_LEN`] bytes.
    #[error("identifier is longer than {MAX_ID_LEN} bytes")]
    TooLong,
    /// The identifier contains a control character.
    #[error("identifier contains a control character")]
    Control,
}

fn check_id(s: &str, allow_empty: bool) -> Result<(), IdError> {
    if s.is_empty() && !allow_empty {
        return Err(IdError::Empty);
    }
    if s.len() > MAX_ID_LEN {
        return Err(IdError::TooLong);
    }
    if s.chars().any(char::is_control) {
        return Err(IdError::Control);
    }
    Ok(())
}

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident, $allow_empty:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(Arc<str>);

        impl $name {
            /// Validates and wraps `s` (at most [`MAX_ID_LEN`] bytes, no control characters).
            pub fn new(s: impl AsRef<str>) -> Result<Self, IdError> {
                let s = s.as_ref();
                check_id(s, $allow_empty)?;
                Ok(Self(Arc::from(s)))
            }

            /// The identifier as a string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(s: String) -> Result<Self, IdError> {
                check_id(&s, $allow_empty)?;
                Ok(Self(Arc::from(s)))
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;
            fn try_from(s: &str) -> Result<Self, IdError> {
                Self::new(s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0.to_string()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), &*self.0)
            }
        }
    };
}

string_id!(
    /// A source: the unit that gets linked into actors. Usually an address in a time window
    /// or a session, as the caller decides (`ip:203.0.113.57`, `ses_9KD…`).
    SourceId,
    false
);
string_id!(
    /// A stable actor identifier (`act_000042`). Kept as the actor grows.
    ActorId,
    false
);
string_id!(
    /// A stable campaign identifier (`cmp_000007`).
    CampaignId,
    false
);
string_id!(
    /// An analyst operation identifier (`op_000003`).
    OpId,
    false
);
string_id!(
    /// Reference to the pipeline event an item of evidence came from (may be empty).
    EventRef,
    true
);

impl Default for EventRef {
    fn default() -> Self {
        Self(Arc::from(""))
    }
}

/// Milliseconds since the Unix epoch.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Timestamp(pub u64);

impl Timestamp {
    /// From milliseconds since the epoch.
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// From seconds since the epoch (saturating).
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1000))
    }

    /// From a wall-clock time (0 before the epoch).
    pub fn from_system_time(t: SystemTime) -> Self {
        let ms = t
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self(ms)
    }

    /// Milliseconds since the epoch.
    pub const fn millis(self) -> u64 {
        self.0
    }

    /// Whole seconds since the epoch.
    pub const fn secs(self) -> u64 {
        self.0 / 1000
    }

    /// Milliseconds from `earlier` to `self`, 0 if `earlier` is later.
    pub const fn since(self, earlier: Timestamp) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// `self` plus `ms` milliseconds (saturating).
    pub const fn plus_millis(self, ms: u64) -> Self {
        Self(self.0.saturating_add(ms))
    }

    /// Hour of the day in UTC, 0–23.
    pub const fn hour_utc(self) -> u8 {
        ((self.0 / 3_600_000) % 24) as u8
    }
}

/// A 128-bit digest of a canonical evidence value (SHA-256, truncated), serialised as hex.
///
/// Values are compared by digest only: the crate never keeps more than a short display prefix
/// of what an attacker sent.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ValueDigest(pub [u8; 16]);

impl ValueDigest {
    /// Digest of `parts` under a domain-separation label. Each part is length-prefixed, so
    /// `["ab", "c"]` and `["a", "bc"]` differ.
    pub fn of(domain: &str, parts: &[&[u8]]) -> Self {
        let mut h = Sha256::new();
        h.update((domain.len() as u64).to_le_bytes());
        h.update(domain.as_bytes());
        for p in parts {
            h.update((p.len() as u64).to_le_bytes());
            h.update(p);
        }
        let full: [u8; 32] = h.finalize().into();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        Self(out)
    }

    /// Lower-case hex form.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// The first eight bytes as a little-endian integer.
    pub fn low_u64(&self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[..8]);
        u64::from_le_bytes(b)
    }

    /// The last eight bytes as a little-endian integer.
    pub fn high_u64(&self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[8..]);
        u64::from_le_bytes(b)
    }
}

impl fmt::Debug for ValueDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ValueDigest({})", self.to_hex())
    }
}

impl fmt::Display for ValueDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for ValueDigest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ValueDigest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let bytes = hex::decode(s.as_bytes()).map_err(serde::de::Error::custom)?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("digest must be 16 bytes"))?;
        Ok(Self(arr))
    }
}

/// SplitMix64 finaliser: a stable, fast 64-bit mixer used for sketches.
pub(crate) const fn mix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Serialises a `BTreeMap` with non-string keys as a sequence of pairs (JSON maps need
/// string keys).
pub(crate) mod map_vec {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S, K, V>(m: &BTreeMap<K, V>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Serialize,
        V: Serialize,
    {
        s.collect_seq(m.iter())
    }

    pub fn deserialize<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        let v: Vec<(K, V)> = Vec::deserialize(d)?;
        Ok(v.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_validate() {
        assert!(SourceId::new("").is_err());
        assert!(SourceId::new("a\nb").is_err());
        assert!(SourceId::new("x".repeat(MAX_ID_LEN + 1)).is_err());
        assert!(EventRef::new("").is_ok());
        let s = SourceId::new("ip:203.0.113.5").unwrap();
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"ip:203.0.113.5\"");
        assert_eq!(serde_json::from_str::<SourceId>(&json).unwrap(), s);
        assert!(serde_json::from_str::<SourceId>("\"\"").is_err());
    }

    #[test]
    fn digest_is_length_prefixed_and_round_trips() {
        let a = ValueDigest::of("d", &[b"ab", b"c"]);
        let b = ValueDigest::of("d", &[b"a", b"bc"]);
        assert_ne!(a, b);
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<ValueDigest>(&json).unwrap(), a);
        assert!(serde_json::from_str::<ValueDigest>("\"00\"").is_err());
    }

    #[test]
    fn timestamp_helpers() {
        let t = Timestamp::from_secs(3600 * 25);
        assert_eq!(t.hour_utc(), 1);
        assert_eq!(t.since(Timestamp::from_secs(3600 * 26)), 0);
        assert_eq!(Timestamp::from_secs(u64::MAX).millis(), u64::MAX);
    }
}
