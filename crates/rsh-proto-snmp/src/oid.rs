//! Object identifiers.
//!
//! An [`Oid`] is a sequence of 32-bit sub-identifiers, the range SNMP allows (RFC 2578 §3.5).
//! Its derived ordering is the SNMP lexicographic ordering used by get-next: element by
//! element, a strict prefix sorting before its extensions.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum number of sub-identifiers SNMP allows in one identifier (RFC 2578 §3.5).
pub const SNMP_MAX_ARCS: usize = 128;

/// An object identifier.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid(Vec<u32>);

/// Error parsing a dotted object identifier.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid object identifier {text:?}: {reason}")]
pub struct OidParseError {
    /// The text that failed to parse (truncated to 80 characters).
    pub text: String,
    /// Why.
    pub reason: &'static str,
}

impl Oid {
    /// The empty identifier (zero sub-identifiers).
    pub const fn empty() -> Self {
        Oid(Vec::new())
    }

    /// Builds an identifier from sub-identifiers.
    pub fn from_arcs(arcs: impl Into<Vec<u32>>) -> Self {
        Oid(arcs.into())
    }

    /// The sub-identifiers.
    pub fn arcs(&self) -> &[u32] {
        &self.0
    }

    /// Number of sub-identifiers.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no sub-identifiers.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True when `self` starts with `prefix` (an identifier is a prefix of itself).
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// Returns a copy with `arc` appended.
    pub fn child(&self, arc: u32) -> Oid {
        let mut v = self.0.clone();
        v.push(arc);
        Oid(v)
    }

    /// Consumes the identifier and returns its sub-identifiers.
    pub fn into_arcs(self) -> Vec<u32> {
        self.0
    }
}

impl From<&[u32]> for Oid {
    fn from(arcs: &[u32]) -> Self {
        Oid(arcs.to_vec())
    }
}

impl From<Vec<u32>> for Oid {
    fn from(arcs: Vec<u32>) -> Self {
        Oid(arcs)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, arc) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

impl FromStr for Oid {
    type Err = OidParseError;

    /// Parses `1.3.6.1` or `.1.3.6.1`. The empty string (or a lone dot) is the empty
    /// identifier.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| OidParseError {
            text: s.chars().take(80).collect(),
            reason,
        };
        let t = s.trim();
        let t = t.strip_prefix('.').unwrap_or(t);
        if t.is_empty() {
            return Ok(Oid::empty());
        }
        let mut arcs = Vec::new();
        for part in t.split('.') {
            if part.is_empty() {
                return Err(err("empty sub-identifier"));
            }
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err("non-numeric sub-identifier"));
            }
            let v: u32 = part
                .parse()
                .map_err(|_| err("sub-identifier exceeds 32 bits"))?;
            arcs.push(v);
            if arcs.len() > SNMP_MAX_ARCS {
                return Err(err("more than 128 sub-identifiers"));
            }
        }
        Ok(Oid(arcs))
    }
}

impl Serialize for Oid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Oid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Builds an [`Oid`] from a dotted literal at compile-time-checked call sites in this crate.
/// Only used for protocol constants defined by the SNMP standards.
pub(crate) fn std_oid(arcs: &[u32]) -> Oid {
    Oid(arcs.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_display_round_trip() {
        let o: Oid = ".1.3.6.1.2.1.1.1.0".parse().unwrap();
        assert_eq!(o.arcs(), &[1, 3, 6, 1, 2, 1, 1, 1, 0]);
        assert_eq!(o.to_string(), "1.3.6.1.2.1.1.1.0");
        assert_eq!("".parse::<Oid>().unwrap(), Oid::empty());
        assert!("1..2".parse::<Oid>().is_err());
        assert!("1.4294967296".parse::<Oid>().is_err());
        assert!("1.a".parse::<Oid>().is_err());
    }

    #[test]
    fn ordering_is_lexicographic() {
        let a: Oid = "1.3".parse().unwrap();
        let b: Oid = "1.3.0".parse().unwrap();
        let c: Oid = "1.4".parse().unwrap();
        let d: Oid = "1.3.4294967295".parse().unwrap();
        assert!(a < b && b < d && d < c);
    }
}
