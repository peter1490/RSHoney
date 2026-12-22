//! Hard egress rules of the fetch proxy. Nothing here is configurable: policy can add
//! deny rules, never remove these.
//!
//! [`check_address`] is applied to every address the fetch proxy is about to connect to,
//! after resolution and for every hop (including redirects), and the connection is made to
//! exactly that address, so there is no window for DNS rebinding.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::Cidr;

/// Why an address may never be contacted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForbiddenRange {
    Unspecified,
    ThisNetwork,
    Loopback,
    Private,
    CarrierGradeNat,
    LinkLocal,
    CloudMetadata,
    ProtocolAssignments,
    Documentation,
    Benchmarking,
    Multicast,
    Broadcast,
    Reserved,
    UniqueLocal,
    SiteLocal,
    Ipv4Compatible,
    SixToFour,
    Teredo,
    Discard,
    Nat64Local,
    NotGlobalUnicast,
}

impl fmt::Display for ForbiddenRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Unspecified => "unspecified",
            Self::ThisNetwork => "this-network",
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::CarrierGradeNat => "carrier-grade-nat",
            Self::LinkLocal => "link-local",
            Self::CloudMetadata => "cloud-metadata",
            Self::ProtocolAssignments => "ietf-protocol-assignments",
            Self::Documentation => "documentation",
            Self::Benchmarking => "benchmarking",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::Reserved => "reserved",
            Self::UniqueLocal => "unique-local",
            Self::SiteLocal => "site-local",
            Self::Ipv4Compatible => "ipv4-compatible",
            Self::SixToFour => "6to4",
            Self::Teredo => "teredo",
            Self::Discard => "discard-only",
            Self::Nat64Local => "nat64-local-use",
            Self::NotGlobalUnicast => "not-global-unicast",
        };
        f.write_str(s)
    }
}

/// A forbidden address and the range it falls in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{address} is forbidden ({range})")]
pub struct ForbiddenAddress {
    pub address: IpAddr,
    pub range: ForbiddenRange,
}

/// Fixed addresses of cloud platform services: instance metadata, credentials, the host's
/// agent. All but Azure's WireServer are also inside a forbidden range, where listing them
/// gives a precise reason in the logs; 168.63.129.16 looks like any public address and is
/// forbidden by this list alone.
const METADATA_V4: [Ipv4Addr; 6] = [
    Ipv4Addr::new(168, 63, 129, 16), // Azure WireServer (platform agent, DNS)
    Ipv4Addr::new(169, 254, 169, 254), // AWS, Azure, GCP, OpenStack, Oracle
    Ipv4Addr::new(169, 254, 170, 2), // AWS ECS task metadata
    Ipv4Addr::new(169, 254, 170, 23), // AWS EKS Pod Identity
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
    Ipv4Addr::new(192, 0, 0, 192),   // Oracle Cloud (legacy)
];

/// The same over IPv6, all inside unique-local space.
const METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), // AWS instance metadata
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023), // AWS EKS Pod Identity
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254), // Google Compute Engine
];

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8, range: ForbiddenRange) -> V4Rule {
    V4Rule {
        net: u32::from_be_bytes([a, b, c, d]),
        prefix,
        range,
    }
}

struct V4Rule {
    net: u32,
    prefix: u8,
    range: ForbiddenRange,
}

/// IPv4 special-purpose ranges (IANA IPv4 Special-Purpose Address Registry and RFC 6890),
/// all forbidden regardless of their "globally reachable" flag.
const V4_RULES: [V4Rule; 19] = [
    v4(0, 0, 0, 0, 8, ForbiddenRange::ThisNetwork),
    v4(10, 0, 0, 0, 8, ForbiddenRange::Private),
    v4(100, 64, 0, 0, 10, ForbiddenRange::CarrierGradeNat),
    v4(127, 0, 0, 0, 8, ForbiddenRange::Loopback),
    v4(169, 254, 0, 0, 16, ForbiddenRange::LinkLocal),
    v4(172, 16, 0, 0, 12, ForbiddenRange::Private),
    v4(192, 0, 0, 0, 24, ForbiddenRange::ProtocolAssignments),
    v4(192, 0, 2, 0, 24, ForbiddenRange::Documentation),
    v4(192, 31, 196, 0, 24, ForbiddenRange::Reserved), // AS112-v4
    v4(192, 52, 193, 0, 24, ForbiddenRange::Reserved), // AMT
    v4(192, 88, 99, 0, 24, ForbiddenRange::SixToFour), // deprecated 6to4 relay anycast
    v4(192, 168, 0, 0, 16, ForbiddenRange::Private),
    v4(192, 175, 48, 0, 24, ForbiddenRange::Reserved), // AS112 direct delegation
    v4(198, 18, 0, 0, 15, ForbiddenRange::Benchmarking),
    v4(198, 51, 100, 0, 24, ForbiddenRange::Documentation),
    v4(203, 0, 113, 0, 24, ForbiddenRange::Documentation),
    v4(224, 0, 0, 0, 4, ForbiddenRange::Multicast),
    v4(255, 255, 255, 255, 32, ForbiddenRange::Broadcast),
    v4(240, 0, 0, 0, 4, ForbiddenRange::Reserved),
];

struct V6Rule {
    net: u128,
    prefix: u8,
    range: ForbiddenRange,
}

const fn v6(segments: [u16; 8], prefix: u8, range: ForbiddenRange) -> V6Rule {
    let mut net: u128 = 0;
    let mut i = 0;
    while i < 8 {
        net = (net << 16) | segments[i] as u128;
        i += 1;
    }
    V6Rule { net, prefix, range }
}

/// IPv6 ranges forbidden inside global unicast `2000::/3` (everything outside it is
/// forbidden anyway). Teredo and 6to4 embed IPv4 addresses and could tunnel to private
/// space, so they are refused outright.
const V6_GLOBAL_RULES: [V6Rule; 6] = [
    v6([0x2001, 0, 0, 0, 0, 0, 0, 0], 32, ForbiddenRange::Teredo),
    v6(
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0],
        32,
        ForbiddenRange::Documentation,
    ),
    v6(
        [0x2001, 0, 0, 0, 0, 0, 0, 0],
        23,
        ForbiddenRange::ProtocolAssignments,
    ),
    v6([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, ForbiddenRange::SixToFour),
    // AS112 direct delegation, as its IPv4 counterpart.
    v6(
        [0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0],
        48,
        ForbiddenRange::Reserved,
    ),
    v6(
        [0x3fff, 0, 0, 0, 0, 0, 0, 0],
        20,
        ForbiddenRange::Documentation,
    ),
];

fn in_v4(addr: u32, net: u32, prefix: u8) -> bool {
    addr & crate::config::mask32(prefix) == net
}

fn in_v6(addr: u128, net: u128, prefix: u8) -> bool {
    addr & crate::config::mask128(prefix) == net
}

const NAT64: u128 = 0x0064_ff9b_u128 << 96;
const MAPPED: u128 = 0xffff_u128 << 32;

/// `ip` and every IPv4 address written inside it: IPv4-mapped, IPv4-compatible,
/// IPv4-translated, NAT64 (`64:ff9b::/96`), 6to4 and Teredo (server and client).
fn forms(ip: IpAddr) -> impl Iterator<Item = IpAddr> {
    let embedded = match ip {
        IpAddr::V4(_) => [None, None],
        IpAddr::V6(a) => {
            let n = u128::from(a);
            let low = Ipv4Addr::from(n as u32);
            if in_v6(n, MAPPED, 96)
                || in_v6(n, NAT64, 96)
                || in_v6(n, 0xffff_u128 << 48, 96)
                || (in_v6(n, 0, 96) && n > 1)
            {
                [Some(low), None]
            } else if in_v6(n, 0x2002_u128 << 112, 16) {
                [Some(Ipv4Addr::from((n >> 80) as u32)), None]
            } else if in_v6(n, 0x2001_u128 << 112, 32) {
                [
                    Some(Ipv4Addr::from((n >> 64) as u32)),
                    Some(Ipv4Addr::from(!(n as u32))),
                ]
            } else {
                [None, None]
            }
        }
    };
    std::iter::once(ip).chain(embedded.into_iter().flatten().map(IpAddr::V4))
}

/// A block, and the IPv4 block it is when written as IPv4-mapped or NAT64 addresses.
fn block_forms(block: Cidr) -> impl Iterator<Item = Cidr> {
    let v4 = match block.network {
        IpAddr::V6(a) if block.prefix >= 96 => {
            let n = u128::from(a);
            (in_v6(n, MAPPED, 96) || in_v6(n, NAT64, 96))
                .then(|| Cidr::new(Ipv4Addr::from(n as u32).into(), block.prefix - 96))
                .flatten()
        }
        _ => None,
    };
    std::iter::once(block).chain(v4)
}

/// Whether a deny list holds `ip`, however either of them is written: an IPv4 block also
/// denies the IPv6 addresses that carry one of its addresses, and the reverse. For deny lists
/// only: an allow list read this way would let an address in that merely embeds an allowed
/// one.
pub(crate) fn denied(blocks: &[Cidr], ip: IpAddr) -> bool {
    blocks
        .iter()
        .any(|b| block_forms(*b).any(|b| forms(ip).any(|a| b.contains(a))))
}

/// Checks an address against the hard rules.
pub fn check_address(ip: IpAddr) -> Result<(), ForbiddenAddress> {
    match ip {
        IpAddr::V4(a) => check_v4(a).map_err(|range| ForbiddenAddress { address: ip, range }),
        IpAddr::V6(a) => check_v6(a).map_err(|range| ForbiddenAddress { address: ip, range }),
    }
}

/// Whether `ip` passes the hard rules.
pub fn is_allowed(ip: IpAddr) -> bool {
    check_address(ip).is_ok()
}

fn check_v4(a: Ipv4Addr) -> Result<(), ForbiddenRange> {
    if METADATA_V4.contains(&a) {
        return Err(ForbiddenRange::CloudMetadata);
    }
    let n = u32::from(a);
    match V4_RULES.iter().find(|r| in_v4(n, r.net, r.prefix)) {
        Some(rule) => Err(rule.range),
        None => Ok(()),
    }
}

fn check_v6(a: Ipv6Addr) -> Result<(), ForbiddenRange> {
    if METADATA_V6.contains(&a) {
        return Err(ForbiddenRange::CloudMetadata);
    }
    let n = u128::from(a);
    if n == 0 {
        return Err(ForbiddenRange::Unspecified);
    }
    if n == 1 {
        return Err(ForbiddenRange::Loopback);
    }
    // IPv4-mapped ::ffff:a.b.c.d: the connection would go to the IPv4 address.
    if let Some(mapped) = a.to_ipv4_mapped() {
        return check_v4(mapped);
    }
    // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765 / SIIT).
    if in_v6(n, 0xffff_u128 << 48, 96) {
        return check_v4(Ipv4Addr::from(n as u32)).and(Err(ForbiddenRange::Reserved));
    }
    // Deprecated IPv4-compatible ::a.b.c.d.
    if in_v6(n, 0, 96) {
        return Err(ForbiddenRange::Ipv4Compatible);
    }
    // NAT64 well-known prefix: the real destination is the embedded IPv4 address.
    if in_v6(n, 0x0064_ff9b_u128 << 96, 96) {
        return check_v4(Ipv4Addr::from(n as u32));
    }
    if in_v6(n, (0x0064_ff9b_0001_u128) << 80, 48) {
        return Err(ForbiddenRange::Nat64Local);
    }
    if in_v6(n, 0x0100_u128 << 112, 64) {
        return Err(ForbiddenRange::Discard);
    }
    let first = (n >> 112) as u16;
    if first & 0xff00 == 0xff00 {
        return Err(ForbiddenRange::Multicast);
    }
    if first & 0xffc0 == 0xfe80 {
        return Err(ForbiddenRange::LinkLocal);
    }
    if first & 0xffc0 == 0xfec0 {
        return Err(ForbiddenRange::SiteLocal);
    }
    if first & 0xfe00 == 0xfc00 {
        return Err(ForbiddenRange::UniqueLocal);
    }
    if first & 0xe000 != 0x2000 {
        return Err(ForbiddenRange::NotGlobalUnicast);
    }
    match V6_GLOBAL_RULES.iter().find(|r| in_v6(n, r.net, r.prefix)) {
        Some(rule) => Err(rule.range),
        None => Ok(()),
    }
}

/// Host names refused before any resolution, whatever they resolve to.
pub fn check_host_name(host: &str) -> Result<(), String> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    const EXACT: [&str; 4] = [
        "localhost",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    ];
    const SUFFIXES: [&str; 6] = [
        ".localhost",
        ".internal",
        ".local",
        ".home.arpa",
        ".onion",
        ".invalid",
    ];
    if h.is_empty() {
        return Err("empty host".into());
    }
    if EXACT.contains(&h.as_str()) {
        return Err(format!("host {h} is forbidden"));
    }
    if let Some(s) = SUFFIXES
        .iter()
        .find(|s| h.ends_with(*s) || h == s.trim_start_matches('.'))
    {
        return Err(format!("host {h} is under forbidden suffix {s}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ForbiddenRange::*;

    fn range(s: &str) -> Option<ForbiddenRange> {
        let ip: IpAddr = s.parse().unwrap();
        check_address(ip).err().map(|e| e.range)
    }

    #[test]
    fn ipv4_table() {
        let table: &[(&str, Option<ForbiddenRange>)] = &[
            ("0.0.0.0", Some(ThisNetwork)),
            ("0.1.2.3", Some(ThisNetwork)),
            ("10.0.0.1", Some(Private)),
            ("10.255.255.255", Some(Private)),
            ("100.64.0.1", Some(CarrierGradeNat)),
            ("100.127.255.254", Some(CarrierGradeNat)),
            ("100.100.100.200", Some(CloudMetadata)),
            ("100.128.0.1", None),
            ("127.0.0.1", Some(Loopback)),
            ("127.255.255.254", Some(Loopback)),
            ("169.254.0.1", Some(LinkLocal)),
            ("169.254.169.254", Some(CloudMetadata)),
            ("169.254.170.2", Some(CloudMetadata)),
            ("172.16.0.1", Some(Private)),
            ("172.31.255.255", Some(Private)),
            ("172.32.0.1", None),
            ("172.15.255.255", None),
            ("192.0.0.8", Some(ProtocolAssignments)),
            ("192.0.0.192", Some(CloudMetadata)),
            ("192.0.2.10", Some(Documentation)),
            ("192.88.99.1", Some(SixToFour)),
            ("192.168.1.1", Some(Private)),
            ("198.18.0.1", Some(Benchmarking)),
            ("198.19.255.255", Some(Benchmarking)),
            ("198.20.0.1", None),
            ("198.51.100.7", Some(Documentation)),
            ("203.0.113.9", Some(Documentation)),
            ("224.0.0.1", Some(Multicast)),
            ("239.255.255.250", Some(Multicast)),
            ("240.0.0.1", Some(Reserved)),
            ("255.255.255.255", Some(Broadcast)),
            ("1.1.1.1", None),
            ("8.8.8.8", None),
            ("93.184.215.14", None),
            ("223.255.255.255", None),
        ];
        for (addr, expected) in table {
            assert_eq!(range(addr), *expected, "{addr}");
        }
    }

    #[test]
    fn ipv6_table() {
        let table: &[(&str, Option<ForbiddenRange>)] = &[
            ("::", Some(Unspecified)),
            ("::1", Some(Loopback)),
            // IPv4-mapped: judged by the embedded IPv4 address.
            ("::ffff:127.0.0.1", Some(Loopback)),
            ("::ffff:10.1.2.3", Some(Private)),
            ("::ffff:169.254.169.254", Some(CloudMetadata)),
            ("::ffff:192.168.0.1", Some(Private)),
            ("::ffff:100.64.1.1", Some(CarrierGradeNat)),
            ("::ffff:8.8.8.8", None),
            // IPv4-translated and IPv4-compatible.
            ("::ffff:0:8.8.8.8", Some(Reserved)),
            ("::ffff:0:127.0.0.1", Some(Loopback)),
            ("::127.0.0.1", Some(Ipv4Compatible)),
            ("::8.8.8.8", Some(Ipv4Compatible)),
            // NAT64: judged by the embedded IPv4 address.
            ("64:ff9b::10.0.0.1", Some(Private)),
            ("64:ff9b::7f00:1", Some(Loopback)),
            ("64:ff9b::8.8.8.8", None),
            ("64:ff9b:1::1", Some(Nat64Local)),
            ("100::1", Some(Discard)),
            ("fe80::1", Some(LinkLocal)),
            ("febf::1", Some(LinkLocal)),
            ("fec0::1", Some(SiteLocal)),
            ("fc00::1", Some(UniqueLocal)),
            ("fd12:3456::1", Some(UniqueLocal)),
            ("fd00:ec2::254", Some(CloudMetadata)),
            ("ff02::1", Some(Multicast)),
            ("ff05::1:3", Some(Multicast)),
            ("2001::1", Some(Teredo)),
            ("2001:db8::1", Some(Documentation)),
            ("2001:2::1", Some(ProtocolAssignments)),
            ("2002:c0a8:101::1", Some(SixToFour)),
            ("3fff::1", Some(Documentation)),
            ("2620:4f:8000::1", Some(Reserved)),
            ("2620:4f:8001::1", None),
            ("4000::1", Some(NotGlobalUnicast)),
            ("1::1", Some(NotGlobalUnicast)),
            ("2606:4700:4700::1111", None),
            ("2a00:1450:4007:80c::200e", None),
            ("2001:4860:4860::8888", None),
        ];
        for (addr, expected) in table {
            assert_eq!(range(addr), *expected, "{addr}");
        }
    }

    #[test]
    fn platform_addresses_outside_the_reserved_ranges() {
        for a in [
            "168.63.129.16",
            "169.254.170.23",
            "fd00:ec2::23",
            "fd20:ce::254",
            "::ffff:168.63.129.16",
            "64:ff9b::168.63.129.16",
        ] {
            assert_eq!(range(a), Some(CloudMetadata), "{a}");
        }
        for a in ["168.63.129.17", "168.63.129.15"] {
            assert_eq!(range(a), None, "{a}");
        }
    }

    fn blocks(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn a_deny_list_holds_an_address_however_it_is_written() {
        let v4 = blocks(&["93.184.0.0/16"]);
        for a in [
            "93.184.215.14",
            "::ffff:93.184.215.14",
            "::93.184.215.14",
            "::ffff:0:93.184.215.14",
            "64:ff9b::93.184.215.14",
            "2002:5db8:d70e::1",
            // Teredo: the server, then the client with its bits inverted.
            "2001:0:5db8:d70e::1",
            "2001:0:808:808:0:0:a247:28f1",
        ] {
            assert!(denied(&v4, a.parse().unwrap()), "{a}");
        }
        for a in [
            "93.185.0.1",
            "64:ff9b::93.185.0.1",
            "2002:5db9::1",
            "2606:4700::5db8:d70e",
            "::1",
        ] {
            assert!(!denied(&v4, a.parse().unwrap()), "{a}");
        }
        // Written as IPv6, the block denies the IPv4 address too.
        for block in ["::ffff:93.184.0.0/112", "64:ff9b::5db8:0/112"] {
            let list = blocks(&[block]);
            assert!(denied(&list, "93.184.215.14".parse().unwrap()), "{block}");
            assert!(!denied(&list, "93.185.0.1".parse().unwrap()), "{block}");
        }
        assert!(!denied(
            &blocks(&["::/1"]),
            "93.184.215.14".parse().unwrap()
        ));
    }

    proptest::proptest! {
        #[test]
        fn any_address_and_block(a in proptest::num::u128::ANY, b in proptest::num::u128::ANY, p in 0u8..=128) {
            let ip = IpAddr::V6(Ipv6Addr::from(a));
            let list: Vec<Cidr> = Cidr::new(Ipv6Addr::from(b).into(), p).into_iter().collect();
            let _ = denied(&list, ip);
            // A block holding the address itself always denies it.
            let own: Vec<Cidr> = Cidr::new(ip, p).into_iter().collect();
            proptest::prop_assert!(denied(&own, ip));
        }
    }

    #[test]
    fn host_names() {
        for bad in [
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "metadata.google.internal",
            "x.internal",
            "printer.local",
            "router.home.arpa",
            "abc.onion",
            "",
        ] {
            assert!(check_host_name(bad).is_err(), "{bad}");
        }
        for good in ["example.com", "localhost.example.com", "internal.example"] {
            assert!(check_host_name(good).is_ok(), "{good}");
        }
    }
}
