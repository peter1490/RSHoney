//! NTLMSSP negotiate flags (MS-NLMP 2.2.2.5).

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign, Not};

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The 32-bit `NegotiateFlags` field of NTLMSSP messages.
///
/// In personas it (de)serialises as a list of flag names (`["NEGOTIATE_UNICODE", ...]`);
/// a number or a `"0x..."` string is accepted as well.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct NegotiateFlags(pub u32);

macro_rules! flags {
    ($( $(#[$doc:meta])* $name:ident = $value:expr; )*) => {
        impl NegotiateFlags {
            $( $(#[$doc])* pub const $name: Self = Self($value); )*
        }

        /// Every flag bit with its persona name, most significant bit first.
        pub const FLAG_NAMES: &[(&str, u32)] = &[ $( (stringify!($name), $value) ),* ];
    };
}

flags! {
    /// W: 56-bit session key.
    NEGOTIATE_56 = 0x8000_0000;
    /// V: explicit key exchange (`EncryptedRandomSessionKey`).
    NEGOTIATE_KEY_EXCH = 0x4000_0000;
    /// U: 128-bit session key.
    NEGOTIATE_128 = 0x2000_0000;
    /// r1 (reserved).
    R1 = 0x1000_0000;
    /// r2 (reserved).
    R2 = 0x0800_0000;
    /// r3 (reserved).
    R3 = 0x0400_0000;
    /// T: the `Version` field is populated.
    NEGOTIATE_VERSION = 0x0200_0000;
    /// r4 (reserved).
    R4 = 0x0100_0000;
    /// S: the CHALLENGE carries target information (AV pairs).
    NEGOTIATE_TARGET_INFO = 0x0080_0000;
    /// R: LMOWF-derived session key.
    REQUEST_NON_NT_SESSION_KEY = 0x0040_0000;
    /// r5 (reserved).
    R5 = 0x0020_0000;
    /// Q: identify-level token.
    NEGOTIATE_IDENTIFY = 0x0010_0000;
    /// P: NTLM v2 session security ("extended session security", ESS).
    NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x0008_0000;
    /// r6 (reserved; historically "target type share").
    R6 = 0x0004_0000;
    /// O: the target name is a server name.
    TARGET_TYPE_SERVER = 0x0002_0000;
    /// N: the target name is a domain name.
    TARGET_TYPE_DOMAIN = 0x0001_0000;
    /// M: always sign.
    NEGOTIATE_ALWAYS_SIGN = 0x0000_8000;
    /// r7 (reserved; historically "local call").
    R7 = 0x0000_4000;
    /// L: the NEGOTIATE carries a workstation name.
    NEGOTIATE_OEM_WORKSTATION_SUPPLIED = 0x0000_2000;
    /// K: the NEGOTIATE carries a domain name.
    NEGOTIATE_OEM_DOMAIN_SUPPLIED = 0x0000_1000;
    /// J: anonymous connection.
    ANONYMOUS = 0x0000_0800;
    /// r8 (reserved).
    R8 = 0x0000_0400;
    /// H: NTLM v1 session security.
    NEGOTIATE_NTLM = 0x0000_0200;
    /// r9 (reserved).
    R9 = 0x0000_0100;
    /// G: LAN Manager session key.
    NEGOTIATE_LM_KEY = 0x0000_0080;
    /// F: connectionless authentication.
    NEGOTIATE_DATAGRAM = 0x0000_0040;
    /// E: confidentiality (sealing).
    NEGOTIATE_SEAL = 0x0000_0020;
    /// D: integrity (signing).
    NEGOTIATE_SIGN = 0x0000_0010;
    /// r10 (reserved).
    R10 = 0x0000_0008;
    /// C: the server must return a target name.
    REQUEST_TARGET = 0x0000_0004;
    /// B: OEM character set.
    NEGOTIATE_OEM = 0x0000_0002;
    /// A: Unicode character set.
    NEGOTIATE_UNICODE = 0x0000_0001;
}

impl NegotiateFlags {
    /// No flag set.
    pub const EMPTY: Self = Self(0);

    /// The raw value.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// True when every bit of `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// True when at least one bit of `other` is set in `self`.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// `self` with the bits of `other` set.
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `self` with the bits of `other` cleared.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Persona names of the set bits, most significant first.
    pub fn names(self) -> Vec<&'static str> {
        FLAG_NAMES
            .iter()
            .filter(|(_, v)| self.0 & v != 0)
            .map(|(n, _)| *n)
            .collect()
    }

    /// The flag with this persona name (case-insensitive, optional `NTLMSSP_` prefix).
    pub fn from_name(name: &str) -> Option<Self> {
        let trimmed = name.trim();
        let upper = trimmed.to_ascii_uppercase();
        let bare = upper.strip_prefix("NTLMSSP_").unwrap_or(&upper);
        FLAG_NAMES
            .iter()
            .find(|(n, _)| *n == bare)
            .map(|(_, v)| Self(*v))
    }
}

impl fmt::Debug for NegotiateFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NegotiateFlags(0x{:08x} {})",
            self.0,
            self.names().join("|")
        )
    }
}

impl BitOr for NegotiateFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NegotiateFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for NegotiateFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl Not for NegotiateFlags {
    type Output = Self;
    fn not(self) -> Self {
        Self(!self.0)
    }
}

impl Serialize for NegotiateFlags {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.names().serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FlagsRepr {
    Number(u32),
    Text(String),
    List(Vec<String>),
}

fn parse_flag_text(text: &str) -> Result<NegotiateFlags, String> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16)
            .map(NegotiateFlags)
            .map_err(|e| format!("invalid hexadecimal flags {t:?}: {e}"));
    }
    let mut out = NegotiateFlags::EMPTY;
    for part in t.split('|').filter(|p| !p.trim().is_empty()) {
        out |= NegotiateFlags::from_name(part).ok_or_else(|| format!("unknown flag {part:?}"))?;
    }
    Ok(out)
}

impl<'de> Deserialize<'de> for NegotiateFlags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match FlagsRepr::deserialize(deserializer)? {
            FlagsRepr::Number(n) => Ok(Self(n)),
            FlagsRepr::Text(t) => parse_flag_text(&t).map_err(D::Error::custom),
            FlagsRepr::List(items) => {
                let mut out = Self::EMPTY;
                for item in items {
                    out |= parse_flag_text(&item).map_err(D::Error::custom)?;
                }
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cover_all_bits() {
        let all = FLAG_NAMES.iter().fold(0u32, |acc, (_, v)| acc | v);
        assert_eq!(all, u32::MAX);
        assert_eq!(FLAG_NAMES.len(), 32);
    }

    #[test]
    fn serde_forms() {
        let f: NegotiateFlags = serde_json::from_str("[\"NEGOTIATE_UNICODE\",\"0x200\"]").unwrap();
        assert_eq!(f.bits(), 0x201);
        let g: NegotiateFlags = serde_json::from_str("\"0xe2898215\"").unwrap();
        assert_eq!(g.bits(), 0xe289_8215);
        let h: NegotiateFlags =
            serde_json::from_str("\"NTLMSSP_NEGOTIATE_NTLM|request_target\"").unwrap();
        assert_eq!(h.bits(), 0x204);
        let back: NegotiateFlags =
            serde_json::from_str(&serde_json::to_string(&g).unwrap()).unwrap();
        assert_eq!(back, g);
        assert!(serde_json::from_str::<NegotiateFlags>("[\"NOPE\"]").is_err());
    }
}
