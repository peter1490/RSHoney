//! Networks and the protected address space.
//!
//! [`Cidr`] is a canonical network (host bits cleared, IPv4-mapped IPv6 folded to IPv4).
//! [`builtin_protected`] lists the ranges no feed may ever carry: private, loopback, link-local,
//! carrier-grade NAT, documentation, multicast and reserved space. The table mirrors
//! `rsh_publish::net::builtin_protected_ranges` (same 24 ranges, same categories) so the
//! control plane refuses what the feed compiler would refuse, without depending on that crate.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::macros::api_enum;

/// A network in canonical form: host bits cleared, IPv4-mapped IPv6 folded to IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

/// Folds IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn mask_v4(a: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(a);
    let mask = u32::MAX
        .checked_shl(32u32.saturating_sub(u32::from(prefix)))
        .unwrap_or(0);
    Ipv4Addr::from(bits & mask)
}

fn mask_v6(a: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(a);
    let mask = u128::MAX
        .checked_shl(128u32.saturating_sub(u32::from(prefix)))
        .unwrap_or(0);
    Ipv6Addr::from(bits & mask)
}

impl Cidr {
    /// The network of `addr`/`prefix`, canonicalised; `None` when the prefix is too long.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let (addr, prefix) = match addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                // `::ffff:a.b.c.d/p` with p >= 96 is the IPv4 network a.b.c.d/(p-96).
                Some(v4) if prefix >= 96 => (IpAddr::V4(v4), prefix.saturating_sub(96)),
                _ => (IpAddr::V6(v6), prefix),
            },
            v4 => (v4, prefix),
        };
        match addr {
            IpAddr::V4(a) if prefix <= 32 => Some(Self {
                addr: IpAddr::V4(mask_v4(a, prefix)),
                prefix,
            }),
            IpAddr::V6(a) if prefix <= 128 => Some(Self {
                addr: IpAddr::V6(mask_v6(a, prefix)),
                prefix,
            }),
            _ => None,
        }
    }

    /// The host network of one address.
    pub fn host(addr: IpAddr) -> Self {
        let addr = canonical_ip(addr);
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Self { addr, prefix }
    }

    /// Network address.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether this is a single address.
    pub fn is_host(&self) -> bool {
        self.prefix == if self.addr.is_ipv4() { 32 } else { 128 }
    }

    /// The highest address inside.
    pub(super) fn last(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let mask = u32::from(mask_v4(Ipv4Addr::BROADCAST, self.prefix));
                IpAddr::V4(Ipv4Addr::from(u32::from(a) | !mask))
            }
            IpAddr::V6(a) => {
                let ones = Ipv6Addr::from(u128::MAX);
                let mask = u128::from(mask_v6(ones, self.prefix));
                IpAddr::V6(Ipv6Addr::from(u128::from(a) | !mask))
            }
        }
    }

    /// Whether `ip` lies inside.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => mask_v4(a, self.prefix) == n,
            (IpAddr::V6(n), IpAddr::V6(a)) => mask_v6(a, self.prefix) == n,
            _ => false,
        }
    }

    /// Whether the two networks share at least one address.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        let shorter = if self.prefix <= other.prefix {
            self
        } else {
            other
        };
        let longer = if self.prefix <= other.prefix {
            other
        } else {
            self
        };
        shorter.contains(longer.addr)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Why a network or address text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadCidr;

impl FromStr for Cidr {
    type Err = BadCidr;

    /// `a.b.c.d/p`, `x::y/p` or a bare address (a host network). At most 64 bytes.
    fn from_str(s: &str) -> Result<Self, BadCidr> {
        if s.is_empty() || s.len() > 64 {
            return Err(BadCidr);
        }
        match s.split_once('/') {
            Some((a, p)) => {
                if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BadCidr);
                }
                let addr: IpAddr = a.parse().map_err(|_| BadCidr)?;
                let prefix: u8 = p.parse().map_err(|_| BadCidr)?;
                Cidr::new(addr, prefix).ok_or(BadCidr)
            }
            None => s.parse::<IpAddr>().map(Cidr::host).map_err(|_| BadCidr),
        }
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str> as Deserialize>::deserialize(d)?;
        s.parse()
            .map_err(|_| serde::de::Error::custom("expects an address or a network in CIDR form"))
    }
}

impl JsonSchema for Cidr {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Cidr".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "maxLength": 64,
            "description": "An address or a network in CIDR form (`198.51.100.0/24`, `2001:db8::/32`).",
            "examples": ["198.51.100.0/24"]
        })
    }
}

api_enum! {
    /// Why an address is protected.
    pub enum ProtectedCategory {
        /// RFC 1918 private space and IPv6 unique-local addresses.
        Private => "private",
        /// Loopback.
        Loopback => "loopback",
        /// Link-local.
        LinkLocal => "link_local",
        /// Multicast.
        Multicast => "multicast",
        /// Documentation ranges (RFC 5737, RFC 3849, RFC 9637).
        Documentation => "documentation",
        /// Shared address space for carrier-grade NAT (RFC 6598).
        CarrierGradeNat => "carrier_grade_nat",
        /// Unspecified, "this network", reserved, broadcast, discard-only and translation prefixes.
        Reserved => "reserved",
        /// A decoy, a sensor or another object of the platform's own inventory.
        Decoy => "decoy",
        /// A special-use or internal name (`localhost`, `*.internal`, an internal DNS suffix).
        InternalName => "internal_name",
        /// The digest of empty input.
        EmptyDigest => "empty_digest",
    }
}

/// One built-in protected range.
#[derive(Clone, Copy, Debug)]
pub struct ProtectedRange {
    /// The network.
    pub net: Cidr,
    /// Its category.
    pub category: ProtectedCategory,
}

fn v4(a: u8, b: u8, c: u8, d: u8, p: u8) -> Option<Cidr> {
    Cidr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), p)
}

fn v6(s: &str, p: u8) -> Option<Cidr> {
    Ipv6Addr::from_str(s)
        .ok()
        .and_then(|a| Cidr::new(IpAddr::V6(a), p))
}

/// The built-in protected ranges, IPv4 then IPv6. They always win over any evidence.
pub fn builtin_protected() -> &'static [ProtectedRange] {
    static TABLE: LazyLock<Vec<ProtectedRange>> = LazyLock::new(|| {
        use ProtectedCategory::*;
        let table: [(Option<Cidr>, ProtectedCategory); 24] = [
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
            (v6("fec0::", 10), Reserved),
            (v6("ff00::", 8), Multicast),
        ];
        table
            .into_iter()
            .filter_map(|(n, category)| n.map(|net| ProtectedRange { net, category }))
            .collect()
    });
    &TABLE
}

/// The built-in range `net` touches, if any.
pub fn protected_category(net: &Cidr) -> Option<(ProtectedCategory, Cidr)> {
    builtin_protected()
        .iter()
        .find(|r| r.net.overlaps(net))
        .map(|r| (r.category, r.net))
}

/// Whether `ip` is internal (private, loopback, link-local, unique-local, carrier-grade NAT,
/// unspecified): such addresses never leave the organisation in clear.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    matches!(
        protected_category(&Cidr::host(ip)),
        Some((
            ProtectedCategory::Private
                | ProtectedCategory::Loopback
                | ProtectedCategory::LinkLocal
                | ProtectedCategory::CarrierGradeNat,
            _
        ))
    ) || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forms() {
        let c: Cidr = "10.1.2.3/8".parse().unwrap();
        assert_eq!(c.to_string(), "10.0.0.0/8");
        let m: Cidr = "::ffff:192.168.1.1".parse().unwrap();
        assert_eq!(m.to_string(), "192.168.1.1/32");
        let m: Cidr = "::ffff:10.0.0.0/104".parse().unwrap();
        assert_eq!(m.to_string(), "10.0.0.0/8");
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("10.0.0.0/".parse::<Cidr>().is_err());
        assert!("10.0.0.0/+8".parse::<Cidr>().is_err());
        assert!("x".parse::<Cidr>().is_err());
    }

    #[test]
    fn overlap_and_protection() {
        assert_eq!(builtin_protected().len(), 24);
        let wide: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(
            protected_category(&wide).is_some(),
            "a /0 overlaps private space"
        );
        let public: Cidr = "8.8.8.8".parse().unwrap();
        assert!(protected_category(&public).is_none());
        let ll: Cidr = "fe80::1".parse().unwrap();
        assert_eq!(
            protected_category(&ll).map(|p| p.0),
            Some(ProtectedCategory::LinkLocal)
        );
        assert!(is_internal_ip("172.20.1.1".parse().unwrap()));
        assert!(!is_internal_ip("203.0.113.9".parse().unwrap()));
    }
}
