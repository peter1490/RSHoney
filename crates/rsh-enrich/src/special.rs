//! Addresses that are not public internet sources, and addresses that must not be told to a
//! third party.
//!
//! Three kinds of range:
//!
//! * special-purpose ranges of the IANA registries (private, loopback, link-local, …): flagged
//!   [`crate::ListClass::Internal`] and never sent to providers;
//! * translation and tunnel prefixes whose addresses embed an IPv4 address (NAT64
//!   `64:ff9b::/96`, 6to4, Teredo): never sent, and flagged internal when the embedded
//!   address is one of the first kind. Local-use NAT64 (`64:ff9b:1::/48`) is of the first
//!   kind. A network-specific NAT64 prefix cannot be recognised: list it in
//!   `providers.never_send`;
//! * documentation ranges: never sent unless `providers.send_documentation` says otherwise,
//!   and not flagged internal (tests and examples use them as stand-ins for public sources).
//!
//! `providers.send_non_public` lifts all three. IPv4-mapped addresses (`::ffff:0:0/96`) are
//! judged, and looked up, as the IPv4 address they carry.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use ipnet::IpNet;

use crate::prefix::PrefixTable;

const RANGES: &[&str] = &[
    "0.0.0.0/8",       // "this network"
    "10.0.0.0/8",      // private
    "100.64.0.0/10",   // shared address space (carrier-grade NAT)
    "127.0.0.0/8",     // loopback
    "169.254.0.0/16",  // link-local
    "172.16.0.0/12",   // private
    "192.0.0.0/24",    // IETF protocol assignments
    "192.168.0.0/16",  // private
    "198.18.0.0/15",   // benchmarking
    "224.0.0.0/4",     // multicast
    "240.0.0.0/4",     // reserved, limited broadcast
    "::/96",           // IPv4-compatible (deprecated), with :: in it
    "::/128",          // unspecified
    "::1/128",         // loopback
    "::ffff:0:0:0/96", // IPv4-translated
    "64:ff9b:1::/48",  // local-use IPv4/IPv6 translation
    "100::/64",        // discard-only
    "2001:2::/48",     // benchmarking
    "fc00::/7",        // unique local
    "fe80::/10",       // link-local
    "fec0::/10",       // site-local (deprecated)
    "ff00::/8",        // multicast
];

const DOCUMENTATION: &[&str] = &[
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8::/32",
    "3fff::/20",
];

const NAT64: &str = "64:ff9b::/96";
const SIX_TO_FOUR: &str = "2002::/16";
const TEREDO: &str = "2001::/32";

fn table(ranges: &[&str]) -> PrefixTable<()> {
    PrefixTable::build(
        ranges
            .iter()
            .filter_map(|r| r.parse::<IpNet>().ok())
            .map(|n| (n, ())),
        |_, _| {},
    )
    .unwrap_or_default()
}

static TABLE: LazyLock<PrefixTable<()>> = LazyLock::new(|| table(RANGES));
static DOCS: LazyLock<PrefixTable<()>> = LazyLock::new(|| table(DOCUMENTATION));
static EMBEDDING: LazyLock<PrefixTable<()>> =
    LazyLock::new(|| table(&[NAT64, SIX_TO_FOUR, TEREDO]));

fn special(ip: IpAddr) -> Option<IpNet> {
    TABLE.longest_match(ip).map(|m| m.prefix)
}

/// The IPv4 addresses an address of a translation or tunnel prefix carries.
fn embedded(prefix: IpNet, ip: IpAddr) -> [Option<Ipv4Addr>; 2] {
    let IpAddr::V6(v6) = ip else {
        return [None, None];
    };
    let bits = v6.to_bits();
    let at = |shift: u32| Ipv4Addr::from_bits((bits >> shift) as u32);
    match prefix.prefix_len() {
        96 => [Some(at(0)), None],
        16 => [Some(at(80)), None],
        // Teredo: the server, and the client with its bits inverted.
        _ => [Some(at(64)), Some(Ipv4Addr::from_bits(!(bits as u32)))],
    }
}

/// The range that makes `ip` something other than a public source: it is of a
/// special-purpose range, or embeds an IPv4 address that is.
pub fn non_public_range(ip: IpAddr) -> Option<IpNet> {
    if let Some(range) = special(ip) {
        return Some(range);
    }
    let prefix = EMBEDDING.longest_match(ip)?.prefix;
    embedded(prefix, ip.to_canonical())
        .into_iter()
        .flatten()
        .any(|v4| special(IpAddr::V4(v4)).is_some())
        .then_some(prefix)
}

/// The range that keeps `ip` from being told to a provider: any non-public one, any
/// translation or tunnel prefix, and (unless `send_documentation`) documentation ranges.
pub fn withheld_range(ip: IpAddr, send_documentation: bool) -> Option<IpNet> {
    non_public_range(ip)
        .or_else(|| EMBEDDING.longest_match(ip).map(|m| m.prefix))
        .or_else(|| {
            (!send_documentation)
                .then(|| DOCS.longest_match(ip).map(|m| m.prefix))
                .flatten()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().expect("net")
    }

    #[test]
    fn classifies() {
        for (ip, expect) in [
            ("10.1.2.3", Some("10.0.0.0/8")),
            ("::ffff:192.168.1.1", Some("192.168.0.0/16")),
            ("fe80::1", Some("fe80::/10")),
            ("fec0::1", Some("fec0::/10")),
            ("fd00::1", Some("fc00::/7")),
            ("::10.0.0.1", Some("::/96")),
            ("::", Some("::/128")),
            ("::ffff:0:10.0.0.1", Some("::ffff:0:0:0/96")),
            ("255.255.255.255", Some("240.0.0.0/4")),
            ("64:ff9b::a00:1", Some("64:ff9b::/96")),
            ("64:ff9b:1::a00:1", Some("64:ff9b:1::/48")),
            ("2002:a00:1::1", Some("2002::/16")),
            ("2002:c0a8:101::", Some("2002::/16")),
            ("2001:0:a00:1::1", Some("2001::/32")),
            // Teredo client 10.0.0.1, obfuscated.
            ("2001:0:5ef5:79fd:0:0:f5ff:fffe", Some("2001::/32")),
            ("64:ff9b::808:808", None),
            ("2002:808:808::1", None),
            ("203.0.113.5", None),
            ("8.8.8.8", None),
            ("2001:db8::1", None),
            ("2a00:1450::1", None),
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert_eq!(non_public_range(ip), expect.map(net), "{ip}");
        }
    }

    #[test]
    fn withholds_more_than_it_calls_internal() {
        for (ip, range) in [
            ("64:ff9b::808:808", "64:ff9b::/96"),
            ("2002:808:808::1", "2002::/16"),
            ("2001:0:808:808::f7f7:f7f7", "2001::/32"),
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert_eq!(withheld_range(ip, true), Some(net(range)), "{ip}");
        }
        for ip in [
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.5",
            "2001:db8::1",
            "3fff::1",
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert!(withheld_range(ip, false).is_some(), "{ip}");
            assert_eq!(withheld_range(ip, true), None, "{ip}");
        }
        for ip in ["8.8.8.8", "::ffff:8.8.8.8", "2a00:1450::1"] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert_eq!(withheld_range(ip, false), None, "{ip}");
        }
        assert_eq!(TABLE.len(), RANGES.len());
        assert_eq!(DOCS.len(), DOCUMENTATION.len());
        assert_eq!(EMBEDDING.len(), 3);
    }
}
