//! Special-purpose address ranges (IANA registries) that are not public internet sources.
//!
//! Addresses in these ranges are flagged [`crate::ListClass::Internal`] and are never sent
//! to providers unless configuration says otherwise. Documentation ranges (192.0.2.0/24,
//! 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are deliberately not included: they are
//! never real sources, and tests use them as stand-ins for public addresses.

use std::net::IpAddr;
use std::sync::LazyLock;

use ipnet::IpNet;

use crate::prefix::PrefixTable;

const RANGES: &[&str] = &[
    "0.0.0.0/8",      // "this network"
    "10.0.0.0/8",     // private
    "100.64.0.0/10",  // shared address space (carrier-grade NAT)
    "127.0.0.0/8",    // loopback
    "169.254.0.0/16", // link-local
    "172.16.0.0/12",  // private
    "192.0.0.0/24",   // IETF protocol assignments
    "192.168.0.0/16", // private
    "198.18.0.0/15",  // benchmarking
    "224.0.0.0/4",    // multicast
    "240.0.0.0/4",    // reserved, limited broadcast
    "::/128",         // unspecified
    "::1/128",        // loopback
    "64:ff9b:1::/48", // local-use IPv4/IPv6 translation
    "100::/64",       // discard-only
    "fc00::/7",       // unique local
    "fe80::/10",      // link-local
    "ff00::/8",       // multicast
];

static TABLE: LazyLock<PrefixTable<()>> = LazyLock::new(|| {
    PrefixTable::build(
        RANGES
            .iter()
            .filter_map(|r| r.parse::<IpNet>().ok())
            .map(|n| (n, ())),
        |_, _| {},
    )
    .unwrap_or_default()
});

/// The special-purpose range containing `ip`, if it is not a public address.
pub fn non_public_range(ip: IpAddr) -> Option<IpNet> {
    TABLE.longest_match(ip).map(|m| m.prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        for (ip, expect) in [
            ("10.1.2.3", Some("10.0.0.0/8")),
            ("::ffff:192.168.1.1", Some("192.168.0.0/16")),
            ("fe80::1", Some("fe80::/10")),
            ("255.255.255.255", Some("240.0.0.0/4")),
            ("203.0.113.5", None),
            ("8.8.8.8", None),
            ("2a00:1450::1", None),
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert_eq!(
                non_public_range(ip),
                expect.map(|e| e.parse::<IpNet>().expect("net")),
                "{ip}"
            );
        }
        assert_eq!(TABLE.len(), RANGES.len());
    }
}
