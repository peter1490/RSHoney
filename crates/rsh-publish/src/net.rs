//! Addresses, networks and the ranges that must never appear in an outgoing indicator.
//!
//! Protected ranges are the first guard rail of the feed compiler: an address or a network that
//! touches one of them is rejected whatever its evidence. The built-in set covers private,
//! loopback, link-local, multicast, documentation, carrier-grade NAT and other non-global
//! special-purpose blocks, for IPv4 and IPv6; operators add their own ranges (company egress,
//! partner networks, decoy sensor addresses) through policy.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 or IPv6 network in canonical form: host bits cleared, IPv4-mapped IPv6 turned into
/// IPv4. Deserialises from `a.b.c.d/n`, `x::y/n` or a bare address (a host network).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr(IpNet);

/// A string is not an address or a network.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not an IP address or CIDR network")]
pub struct CidrError;

impl Cidr {
    /// Canonicalises `net`.
    pub fn new(net: IpNet) -> Self {
        Cidr(canonical_net(net))
    }

    /// A host network (`/32` or `/128`) for `addr`.
    pub fn host(addr: IpAddr) -> Self {
        let addr = addr.to_canonical();
        Cidr(IpNet::from(addr))
    }

    /// The network.
    pub fn net(&self) -> IpNet {
        self.0
    }

    /// Whether `addr` is inside.
    pub fn contains(&self, addr: IpAddr) -> bool {
        self.0.contains(&addr.to_canonical())
    }

    /// Whether the two networks share at least one address.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        nets_overlap(&self.0, &other.0)
    }

    /// Parses an address or a CIDR network, with a length bound.
    pub fn parse(s: &str) -> Result<Self, CidrError> {
        if s.is_empty() || s.len() > 64 {
            return Err(CidrError);
        }
        if let Ok(net) = IpNet::from_str(s) {
            return Ok(Cidr::new(net));
        }
        IpAddr::from_str(s).map(Cidr::host).map_err(|_| CidrError)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cidr({})", self.0)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Cidr::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Clears host bits and maps `::ffff:a.b.c.d/n` (n ≥ 96) to `a.b.c.d/(n-96)`.
pub fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(n) => IpNet::V4(n.trunc()),
        IpNet::V6(n) => {
            let n = n.trunc();
            if n.prefix_len() >= 96
                && let Some(v4) = n.network().to_ipv4_mapped()
            {
                let prefix = n.prefix_len().saturating_sub(96);
                if let Ok(v4net) = Ipv4Net::new(v4, prefix) {
                    return IpNet::V4(v4net.trunc());
                }
            }
            IpNet::V6(n)
        }
    }
}

/// Whether two networks share an address. CIDR blocks either nest or are disjoint.
pub fn nets_overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Why a range is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedCategory {
    /// RFC 1918 private space and IPv6 unique-local addresses.
    Private,
    /// Loopback.
    Loopback,
    /// Link-local.
    LinkLocal,
    /// Multicast.
    Multicast,
    /// Documentation ranges (RFC 5737, RFC 3849, RFC 9637).
    Documentation,
    /// Shared address space for carrier-grade NAT (RFC 6598).
    CarrierGradeNat,
    /// Unspecified, "this network", reserved, broadcast, discard-only and translation prefixes.
    Reserved,
    /// Declared by the operator: own egress, partners, decoy sensors.
    Operator,
}

/// One protected network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedRange {
    /// The network.
    pub network: Cidr,
    /// Why it is protected.
    pub category: ProtectedCategory,
}

fn v4(a: u8, b: u8, c: u8, d: u8, p: u8) -> Option<IpNet> {
    Ipv4Net::new(Ipv4Addr::new(a, b, c, d), p)
        .ok()
        .map(IpNet::V4)
}

fn v6(s: &str, p: u8) -> Option<IpNet> {
    Ipv6Addr::from_str(s)
        .ok()
        .and_then(|a| Ipv6Net::new(a, p).ok())
        .map(IpNet::V6)
}

/// The built-in protected ranges, IPv4 then IPv6. These always win over any evidence.
pub fn builtin_protected_ranges() -> Vec<ProtectedRange> {
    use ProtectedCategory::*;
    // IPv4-mapped IPv6 (`::ffff:0:0/96`) is not listed: every value is canonicalised to IPv4
    // first, and the mapped prefix as a whole would canonicalise to `0.0.0.0/0`.
    let table: [(Option<IpNet>, ProtectedCategory); 24] = [
        (v4(0, 0, 0, 0, 8), Reserved),
        (v4(10, 0, 0, 0, 8), Private),
        (v4(100, 64, 0, 0, 10), CarrierGradeNat),
        (v4(127, 0, 0, 0, 8), Loopback),
        (v4(169, 254, 0, 0, 16), LinkLocal),
        (v4(172, 16, 0, 0, 12), Private),
        (v4(192, 0, 0, 0, 24), Reserved),
        (v4(192, 0, 2, 0, 24), Documentation),
        (v4(192, 168, 0, 0, 16), Private),
        (v4(198, 51, 100, 0, 24), Documentation),
        (v4(203, 0, 113, 0, 24), Documentation),
        (v4(224, 0, 0, 0, 4), Multicast),
        (v4(240, 0, 0, 0, 4), Reserved),
        (v6("::", 128), Reserved),
        (v6("::1", 128), Loopback),
        (v6("64:ff9b::", 96), Reserved),
        (v6("64:ff9b:1::", 48), Reserved),
        (v6("100::", 64), Reserved),
        (v6("2001:db8::", 32), Documentation),
        (v6("3fff::", 20), Documentation),
        (v6("fc00::", 7), Private),
        (v6("fe80::", 10), LinkLocal),
        (v6("ff00::", 8), Multicast),
        (v6("fec0::", 10), Reserved),
    ];
    table
        .into_iter()
        .filter_map(|(net, category)| {
            net.map(|n| ProtectedRange {
                network: Cidr::new(n),
                category,
            })
        })
        .collect()
}

/// Domain suffixes that are never published: special-use and private-use names. Matching is
/// label-aware (`lan` matches `printer.lan`, not `plan`).
pub const BUILTIN_PROTECTED_DOMAIN_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "corp",
    "home",
    "lan",
    "arpa",
    "test",
    "example",
    "invalid",
    "example.com",
    "example.net",
    "example.org",
];

/// Whether `domain` equals `suffix` or is a subdomain of it. Both must be lower case.
pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let suffix = suffix.trim_start_matches('.');
    if suffix.is_empty() {
        return false;
    }
    if domain == suffix {
        return true;
    }
    domain
        .strip_suffix(suffix)
        .is_some_and(|head| head.ends_with('.'))
}

/// Digests of empty input. Publishing one would flag every empty file on every endpoint.
pub const EMPTY_INPUT_DIGESTS: &[&str] = &[
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
];

/// The smallest network of `prefix` bits that contains `addr`.
pub fn enclosing_net(addr: IpAddr, prefix: u8) -> Option<IpNet> {
    match addr.to_canonical() {
        IpAddr::V4(a) => Ipv4Net::new(a, prefix).ok().map(|n| IpNet::V4(n.trunc())),
        IpAddr::V6(a) => Ipv6Net::new(a, prefix).ok().map(|n| IpNet::V6(n.trunc())),
    }
}

/// Address as a sortable number with its family: (4 or 6, value).
pub fn addr_sort_key(addr: IpAddr) -> (u8, u128) {
    match addr.to_canonical() {
        IpAddr::V4(a) => (4, u128::from(u32::from(a))),
        IpAddr::V6(a) => (6, u128::from(a)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_addresses_become_ipv4() {
        let c = Cidr::parse("::ffff:10.1.2.3").unwrap();
        assert_eq!(c.to_string(), "10.1.2.3/32");
        let c = Cidr::parse("::ffff:10.1.2.0/120").unwrap();
        assert_eq!(c.to_string(), "10.1.2.0/24");
        let c = Cidr::parse("198.18.7.9/16").unwrap();
        assert_eq!(c.to_string(), "198.18.0.0/16");
    }

    #[test]
    fn overlap_is_symmetric() {
        let a = Cidr::parse("10.0.0.0/8").unwrap();
        let b = Cidr::parse("10.20.0.0/16").unwrap();
        let c = Cidr::parse("11.0.0.0/8").unwrap();
        assert!(a.overlaps(&b) && b.overlaps(&a));
        assert!(!a.overlaps(&c));
        let v6 = Cidr::parse("fc00::/7").unwrap();
        assert!(!a.overlaps(&v6));
    }

    #[test]
    fn builtin_table_is_complete() {
        let ranges = builtin_protected_ranges();
        assert_eq!(ranges.len(), 24);
        // No range may swallow public space: the broadest are 224.0.0.0/4 and 240.0.0.0/4 for
        // IPv4 and fc00::/7 for IPv6.
        for r in &ranges {
            let n = r.network.net();
            let floor = match n {
                IpNet::V4(_) => 4,
                IpNet::V6(_) => 7,
            };
            assert!(n.prefix_len() >= floor, "{n}");
        }
        let public = Cidr::parse("198.18.0.1").unwrap();
        assert!(!ranges.iter().any(|r| r.network.overlaps(&public)));
    }

    #[test]
    fn domain_suffix_is_label_aware() {
        assert!(domain_matches_suffix("printer.lan", "lan"));
        assert!(domain_matches_suffix("lan", "lan"));
        assert!(!domain_matches_suffix("plan", "lan"));
        assert!(domain_matches_suffix("a.b.example.com", ".example.com"));
        assert!(!domain_matches_suffix("example.com", ""));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Cidr::parse("").is_err());
        assert!(Cidr::parse("1.2.3.4/33").is_err());
        assert!(Cidr::parse("not-an-ip").is_err());
    }
}
