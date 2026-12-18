//! The set of decoy addresses a sensor owns, with constant-time-per-prefix-length lookup.
//!
//! Entries are single addresses or prefixes, IPv4 and IPv6. Lookup masks the address once per
//! distinct prefix length present and probes a hash set: with the handful of lengths a real
//! deployment uses this is a few hash probes per packet, independent of the number of entries.

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;

/// Errors building a [`DecoySet`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecoyError {
    #[error("no decoy address configured")]
    Empty,
    #[error("{count} decoy entries exceed the limit of {max}")]
    TooMany { count: usize, max: usize },
    #[error("decoy {entry} is in a reserved range ({why})")]
    Reserved { entry: IpNet, why: &'static str },
}

#[derive(Clone, Debug, Default)]
struct Family {
    /// (prefix length, set of masked network values), sorted by length, longest first.
    by_len: Vec<(u8, HashSet<u128>)>,
}

impl Family {
    fn insert(&mut self, len: u8, masked: u128) {
        match self.by_len.iter_mut().find(|(l, _)| *l == len) {
            Some((_, set)) => {
                set.insert(masked);
            }
            None => {
                let mut set = HashSet::new();
                set.insert(masked);
                self.by_len.push((len, set));
                self.by_len.sort_by_key(|e| std::cmp::Reverse(e.0));
            }
        }
    }

    fn contains(&self, value: u128, bits: u8) -> bool {
        self.by_len
            .iter()
            .any(|(len, set)| set.contains(&mask(value, *len, bits)))
    }
}

fn mask(value: u128, len: u8, bits: u8) -> u128 {
    if len == 0 {
        return 0;
    }
    let shift = u32::from(bits.saturating_sub(len));
    if shift >= 128 {
        return 0;
    }
    (value >> shift) << shift
}

fn addr_value(ip: IpAddr) -> (u128, u8, bool) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32, false),
        IpAddr::V6(a) => (u128::from(a), 128, true),
    }
}

/// Reasons a range may never be a decoy. The sensor would otherwise capture traffic that is
/// not attacker traffic (its own control envelope, loopback, multicast) or claim addresses
/// that cannot be owned.
pub fn reserved_reason(net: &IpNet) -> Option<&'static str> {
    let control = crate::frame::control_prefix();
    match net {
        IpNet::V4(n) => {
            let a = n.network();
            let b = n.broadcast();
            if n.prefix_len() < 8 {
                Some("prefix shorter than /8")
            } else if a.is_unspecified() || a.octets()[0] == 0 {
                Some("0.0.0.0/8")
            } else if a.is_loopback() {
                Some("loopback")
            } else if a.is_multicast() || b.is_multicast() || a.octets()[0] >= 240 {
                Some("multicast or reserved class E")
            } else if a.is_broadcast() {
                Some("broadcast")
            } else if a.is_link_local() {
                Some("link-local")
            } else {
                None
            }
        }
        IpNet::V6(n) => {
            let a = n.network();
            if n.prefix_len() < 16 {
                Some("prefix shorter than /16")
            } else if a.is_unspecified() || a.is_loopback() {
                Some("unspecified or loopback")
            } else if a.is_multicast() {
                Some("multicast")
            } else if (a.segments()[0] & 0xffc0) == 0xfe80 {
                Some("link-local")
            } else if control.contains(&a) || IpNet::V6(control).contains(net) {
                Some("RSHoney control prefix 100::/64 (RFC 6666 discard-only)")
            } else if a.to_ipv4_mapped().is_some() {
                Some("IPv4-mapped")
            } else {
                None
            }
        }
    }
}

/// The decoy address set of a sensor.
#[derive(Clone, Debug, Default)]
pub struct DecoySet {
    v4: Family,
    v6: Family,
    entries: Vec<IpNet>,
}

impl DecoySet {
    /// Builds the set. Entries are normalised to their network address (`198.51.100.7/24`
    /// becomes `198.51.100.0/24`). Fails on an empty list, more than `max` entries, or a
    /// reserved range.
    pub fn new(entries: &[IpNet], max: usize) -> Result<Self, DecoyError> {
        if entries.is_empty() {
            return Err(DecoyError::Empty);
        }
        if entries.len() > max {
            return Err(DecoyError::TooMany {
                count: entries.len(),
                max,
            });
        }
        let mut set = DecoySet::default();
        for entry in entries {
            let net = entry.trunc();
            if let Some(why) = reserved_reason(&net) {
                return Err(DecoyError::Reserved { entry: net, why });
            }
            let (value, bits, v6) = addr_value(net.network());
            let len = net.prefix_len();
            let masked = mask(value, len, bits);
            if v6 {
                set.v6.insert(len, masked);
            } else {
                set.v4.insert(len, masked);
            }
            set.entries.push(net);
        }
        Ok(set)
    }

    /// True when `ip` is a decoy address (inside any entry).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (value, bits, v6) = addr_value(ip);
        if v6 {
            self.v6.contains(value, bits)
        } else {
            self.v4.contains(value, bits)
        }
    }

    /// The normalised entries, in configuration order.
    pub fn entries(&self) -> &[IpNet] {
        &self.entries
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when there is no entry (never the case for a set built by [`DecoySet::new`]).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when any part of `net` overlaps a decoy entry.
    pub fn overlaps(&self, net: &IpNet) -> bool {
        self.entries
            .iter()
            .any(|e| e.contains(net) || net.contains(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn n(s: &str) -> IpNet {
        s.parse().expect("valid prefix")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid address")
    }

    #[test]
    fn lookup_addresses_and_prefixes() {
        let set = DecoySet::new(
            &[
                n("198.51.100.20/32"),
                n("203.0.113.0/28"),
                n("2001:db8::10/128"),
                n("2001:db8:1::/64"),
            ],
            64,
        )
        .expect("valid");
        assert!(set.contains(ip("198.51.100.20")));
        assert!(!set.contains(ip("198.51.100.21")));
        assert!(set.contains(ip("203.0.113.0")));
        assert!(set.contains(ip("203.0.113.15")));
        assert!(!set.contains(ip("203.0.113.16")));
        assert!(set.contains(ip("2001:db8::10")));
        assert!(!set.contains(ip("2001:db8::11")));
        assert!(set.contains(ip("2001:db8:1::ffff:1")));
        assert!(!set.contains(ip("2001:db8:2::1")));
        // Families never cross: the IPv4 value 0xc6336414 as an IPv6 address is not a decoy.
        assert!(!set.contains(ip("::c633:6414")));
        assert_eq!(set.len(), 4);
    }

    #[test]
    fn normalises_host_bits() {
        let set = DecoySet::new(&[n("203.0.113.9/24")], 4).expect("valid");
        assert_eq!(set.entries(), &[n("203.0.113.0/24")]);
        assert!(set.contains(ip("203.0.113.200")));
    }

    #[test]
    fn rejects_reserved_and_limits() {
        assert_eq!(DecoySet::new(&[], 4).unwrap_err(), DecoyError::Empty);
        assert!(matches!(
            DecoySet::new(&[n("198.51.100.1/32"), n("198.51.100.2/32")], 1),
            Err(DecoyError::TooMany { count: 2, max: 1 })
        ));
        for bad in [
            "127.0.0.1/32",
            "224.0.0.1/32",
            "0.0.0.0/0",
            "10.0.0.0/4",
            "169.254.1.1/32",
            "255.255.255.255/32",
            "::1/128",
            "ff02::1/128",
            "fe80::1/128",
            "100::5/128",
            "100::/48",
            "::ffff:198.51.100.1/128",
            "2001::/8",
        ] {
            assert!(
                matches!(
                    DecoySet::new(&[n(bad)], 4),
                    Err(DecoyError::Reserved { .. })
                ),
                "{bad} must be refused"
            );
        }
    }

    proptest! {
        #[test]
        fn matches_linear_scan(
            prefixes in proptest::collection::vec((any::<u32>(), 8u8..=32), 1..12),
            probes in proptest::collection::vec(any::<u32>(), 1..64),
        ) {
            let nets: Vec<IpNet> = prefixes
                .iter()
                .filter_map(|(a, l)| {
                    let net = IpNet::new(IpAddr::V4((*a).into()), *l).ok()?.trunc();
                    reserved_reason(&net).is_none().then_some(net)
                })
                .collect();
            prop_assume!(!nets.is_empty());
            let set = DecoySet::new(&nets, 64).expect("valid");
            for p in probes {
                let addr = IpAddr::V4(p.into());
                let linear = nets.iter().any(|n| n.contains(&addr));
                prop_assert_eq!(set.contains(addr), linear);
            }
        }
    }
}
