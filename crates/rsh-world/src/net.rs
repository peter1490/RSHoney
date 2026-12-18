//! IPv4 and IPv6 networks and MAC addresses for the address plan.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 network in CIDR notation, always stored with its host bits cleared.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Net {
    base: u32,
    prefix: u8,
}

/// Why a CIDR string is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid IPv4 network `{0}`: expected a.b.c.d/len with host bits clear")]
pub struct NetParseError(pub String);

impl Ipv4Net {
    /// Builds a network; `None` when `prefix > 32` or host bits are set.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        let base = u32::from(addr);
        if base & !mask(prefix) != 0 {
            return None;
        }
        Some(Self { base, prefix })
    }

    /// Builds a network from any address in it.
    pub fn containing(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        Some(Self {
            base: u32::from(addr) & mask(prefix),
            prefix,
        })
    }

    /// Network address.
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base)
    }

    /// Prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Number of addresses (2^(32 − prefix)).
    pub fn size(&self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }

    /// Last address.
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base | !mask(self.prefix))
    }

    /// Whether `addr` is inside.
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & mask(self.prefix) == self.base
    }

    /// Whether `other` is entirely inside.
    pub fn contains_net(&self, other: &Ipv4Net) -> bool {
        other.prefix >= self.prefix && self.contains(other.network())
    }

    /// Whether the two networks share any address.
    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        self.contains_net(other) || other.contains_net(self)
    }

    /// The `index`-th address (0 = network address); `None` outside the network.
    pub fn nth(&self, index: u64) -> Option<Ipv4Addr> {
        if index >= self.size() {
            return None;
        }
        let v = u64::from(self.base).checked_add(index)?;
        u32::try_from(v).ok().map(Ipv4Addr::from)
    }

    /// The `index`-th sub-network of length `prefix`; `None` when out of range.
    pub fn subnet(&self, prefix: u8, index: u64) -> Option<Ipv4Net> {
        if prefix < self.prefix || prefix > 32 {
            return None;
        }
        let count = 1u64 << (u32::from(prefix) - u32::from(self.prefix));
        if index >= count {
            return None;
        }
        let step = 1u64 << (32 - u32::from(prefix));
        let base = u64::from(self.base).checked_add(index.checked_mul(step)?)?;
        Some(Ipv4Net {
            base: u32::try_from(base).ok()?,
            prefix,
        })
    }

    /// Usable host addresses (excluding network and broadcast for prefixes up to /30).
    pub fn host_capacity(&self) -> u64 {
        if self.prefix >= 31 {
            self.size()
        } else {
            self.size() - 2
        }
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

impl fmt::Debug for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Ipv4Net {
    type Err = NetParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > 18 {
            return Err(NetParseError(s.chars().take(32).collect()));
        }
        let (addr, prefix) = s.split_once('/').ok_or_else(|| NetParseError(s.into()))?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| NetParseError(s.into()))?;
        let prefix: u8 = prefix.parse().map_err(|_| NetParseError(s.into()))?;
        Ipv4Net::new(addr, prefix).ok_or_else(|| NetParseError(s.into()))
    }
}

impl Serialize for Ipv4Net {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Ipv4Net {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// An IPv6 network in CIDR notation, always stored with its host bits cleared.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Net {
    base: u128,
    prefix: u8,
}

fn mask6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix.min(128)))
    }
}

impl Ipv6Net {
    /// Builds a network; `None` when `prefix > 128` or host bits are set.
    pub fn new(addr: Ipv6Addr, prefix: u8) -> Option<Self> {
        if prefix > 128 {
            return None;
        }
        let base = u128::from(addr);
        if base & !mask6(prefix) != 0 {
            return None;
        }
        Some(Self { base, prefix })
    }

    /// Network address.
    pub fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.base)
    }

    /// Prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `addr` is inside.
    pub fn contains(&self, addr: Ipv6Addr) -> bool {
        u128::from(addr) & mask6(self.prefix) == self.base
    }

    /// Whether `other` is entirely inside.
    pub fn contains_net(&self, other: &Ipv6Net) -> bool {
        other.prefix >= self.prefix && self.contains(other.network())
    }

    /// Whether the two networks share any address.
    pub fn overlaps(&self, other: &Ipv6Net) -> bool {
        self.contains_net(other) || other.contains_net(self)
    }

    /// The address at `index` from the network address; `None` outside the network.
    pub fn nth(&self, index: u128) -> Option<Ipv6Addr> {
        let host_bits = 128 - u32::from(self.prefix);
        if host_bits < 128 && index >> host_bits != 0 {
            return None;
        }
        self.base.checked_add(index).map(Ipv6Addr::from)
    }

    /// The `index`-th sub-network of length `prefix`; `None` when out of range.
    pub fn subnet(&self, prefix: u8, index: u64) -> Option<Ipv6Net> {
        if prefix < self.prefix || prefix > 128 {
            return None;
        }
        let bits = u32::from(prefix) - u32::from(self.prefix);
        if bits < 64 && u128::from(index) >> bits != 0 {
            return None;
        }
        let step_bits = 128 - u32::from(prefix);
        let offset = u128::from(index).checked_shl(step_bits)?;
        Some(Ipv6Net {
            base: self.base.checked_add(offset)?,
            prefix,
        })
    }

    /// Whether the network is inside the documentation prefix `2001:db8::/32` (RFC 3849).
    pub fn is_documentation(&self) -> bool {
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32)
            .is_some_and(|d| d.contains_net(self))
    }

    /// Whether the network is unique-local (`fc00::/7`, RFC 4193).
    pub fn is_unique_local(&self) -> bool {
        self.prefix >= 7 && (self.base >> 121) == (0xfc >> 1)
    }
}

impl fmt::Display for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

impl fmt::Debug for Ipv6Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Why an IPv6 CIDR string is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid IPv6 network `{0}`: expected addr/len with host bits clear")]
pub struct Net6ParseError(pub String);

impl FromStr for Ipv6Net {
    type Err = Net6ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > 50 {
            return Err(Net6ParseError(s.chars().take(64).collect()));
        }
        let (addr, prefix) = s.split_once('/').ok_or_else(|| Net6ParseError(s.into()))?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| Net6ParseError(s.into()))?;
        let prefix: u8 = prefix.parse().map_err(|_| Net6ParseError(s.into()))?;
        Ipv6Net::new(addr, prefix).ok_or_else(|| Net6ParseError(s.into()))
    }
}

impl Serialize for Ipv6Net {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Ipv6Net {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The modified EUI-64 interface identifier of `mac` (RFC 4291 appendix A).
pub fn eui64(mac: Mac) -> u64 {
    let m = mac.0;
    u64::from_be_bytes([m[0] ^ 0x02, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]])
}

/// Classification of an address by the special-purpose registries (RFC 6890 and successors).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressClass {
    /// RFC 1918 private space.
    Private,
    /// Documentation ranges (RFC 5737).
    Documentation,
    /// Shared address space for carrier-grade NAT (RFC 6598).
    SharedCgnat,
    /// Loopback, link-local, multicast, reserved, "this network", broadcast, benchmarking.
    Special,
    /// Globally routable unicast.
    Public,
}

/// Classifies an IPv4 address.
pub fn classify(addr: Ipv4Addr) -> AddressClass {
    let o = addr.octets();
    let in_net = |net: &str| net.parse::<Ipv4Net>().is_ok_and(|n| n.contains(addr));
    if addr.is_private() {
        AddressClass::Private
    } else if in_net("192.0.2.0/24") || in_net("198.51.100.0/24") || in_net("203.0.113.0/24") {
        AddressClass::Documentation
    } else if in_net("100.64.0.0/10") {
        AddressClass::SharedCgnat
    } else if o[0] == 0
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_multicast()
        || addr.is_broadcast()
        || o[0] >= 240
        || in_net("192.0.0.0/24")
        || in_net("198.18.0.0/15")
    {
        AddressClass::Special
    } else {
        AddressClass::Public
    }
}

/// A MAC address, stored as six bytes and shown as `aa:bb:cc:dd:ee:ff`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Builds a MAC from a three-byte organisationally unique identifier (`aa:bb:cc`) and a
    /// 24-bit tail; with no OUI the address is locally administered unicast.
    pub fn from_parts(oui: Option<[u8; 3]>, tail: u32) -> Mac {
        let t = tail.to_be_bytes();
        let head = oui.unwrap_or([0x02, 0x00, 0x00]);
        Mac([head[0], head[1], head[2], t[1], t[2], t[3]])
    }

    /// Parses an OUI written `aa:bb:cc` or `aa-bb-cc`.
    pub fn parse_oui(s: &str) -> Option<[u8; 3]> {
        let mut out = [0u8; 3];
        let mut parts = s.split([':', '-']);
        for slot in &mut out {
            *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(out)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        let mut out = [0u8; 6];
        let mut parts = s.split(':');
        for slot in &mut out {
            let p = parts
                .next()
                .ok_or_else(|| serde::de::Error::custom("short MAC"))?;
            *slot = u8::from_str_radix(p, 16).map_err(serde::de::Error::custom)?;
        }
        if parts.next().is_some() {
            return Err(serde::de::Error::custom("long MAC"));
        }
        Ok(Mac(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_arithmetic() {
        let n: Ipv4Net = "10.20.0.0/16".parse().unwrap();
        assert_eq!(n.size(), 65_536);
        assert_eq!(n.subnet(24, 3).unwrap().to_string(), "10.20.3.0/24");
        assert!(n.subnet(24, 256).is_none());
        assert!(n.contains("10.20.255.1".parse().unwrap()));
        assert!(!n.contains("10.21.0.1".parse().unwrap()));
        assert_eq!(n.broadcast().to_string(), "10.20.255.255");
        assert!(n.overlaps(&"10.20.4.0/22".parse().unwrap()));
        assert!(!n.overlaps(&"10.21.0.0/16".parse().unwrap()));
        assert!("10.20.0.1/16".parse::<Ipv4Net>().is_err());
        assert!("10.20.0.0/33".parse::<Ipv4Net>().is_err());
        assert_eq!("0.0.0.0/0".parse::<Ipv4Net>().unwrap().size(), 1 << 32);
        assert_eq!(n.nth(1).unwrap().to_string(), "10.20.0.1");
        assert!(n.nth(70_000).is_none());
    }

    #[test]
    fn classes() {
        assert_eq!(classify("10.0.0.1".parse().unwrap()), AddressClass::Private);
        assert_eq!(
            classify("198.51.100.7".parse().unwrap()),
            AddressClass::Documentation
        );
        assert_eq!(
            classify("127.0.0.1".parse().unwrap()),
            AddressClass::Special
        );
        assert_eq!(
            classify("100.70.0.1".parse().unwrap()),
            AddressClass::SharedCgnat
        );
        assert_eq!(classify("8.8.4.4".parse().unwrap()), AddressClass::Public);
    }

    #[test]
    fn macs() {
        let m = Mac::from_parts(Mac::parse_oui("00:50:56"), 0x0a0b0c);
        assert_eq!(m.to_string(), "00:50:56:0a:0b:0c");
        assert_eq!(Mac::from_parts(None, 1).to_string(), "02:00:00:00:00:01");
        assert!(Mac::parse_oui("zz:00:00").is_none());
        let back: Mac = serde_json::from_str("\"00:50:56:0a:0b:0c\"").unwrap();
        assert_eq!(back, m);
    }
}
