//! The addresses of the sensor's own network, read from the text Linux publishes: the
//! gateways of its routing tables and the resolvers it asks. A document that named one of
//! them as a decoy would cut the sensor off (see [`crate::control`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Lines read of any of these files.
const MAX_LINES: usize = 4096;

/// Gateways of `/proc/net/route`: the third column, hexadecimal in the machine's byte order.
pub fn route4_gateways(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .take(MAX_LINES)
        .filter_map(|line| {
            let field = line.split_whitespace().nth(2)?;
            let raw = u32::from_str_radix(field, 16).ok()?;
            (raw != 0).then(|| IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        })
        .collect()
}

/// Gateways of `/proc/net/ipv6_route`: the fifth column, 32 hexadecimal digits.
pub fn route6_gateways(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .take(MAX_LINES)
        .filter_map(|line| {
            let field = line.split_whitespace().nth(4)?;
            if field.len() != 32 {
                return None;
            }
            let raw = u128::from_str_radix(field, 16).ok()?;
            (raw != 0).then(|| IpAddr::V6(Ipv6Addr::from(raw)))
        })
        .collect()
}

/// The host and port of an `https://` URL.
pub fn https_endpoint(url: &str) -> Option<(&str, u16)> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']')?;
            (host, after.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        None | Some("") => 443,
        Some(p) => p.parse().ok()?,
    };
    (!host.is_empty()).then_some((host, port))
}

/// The `nameserver` lines of `resolv.conf` (a zone suffix is dropped).
pub fn resolvers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .take(MAX_LINES)
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then_some(())?;
            words.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn gateways_and_resolvers_are_read() {
        let gateway = u32::from_ne_bytes([192, 168, 1, 1]);
        let route = format!(
            "Iface\tDestination\tGateway\tFlags\n\
             eth0\t00000000\t{gateway:08X}\t0003\n\
             eth0\t0001A8C0\t00000000\t0001\n"
        );
        assert_eq!(
            route4_gateways(&route),
            ["192.168.1.1".parse::<IpAddr>().unwrap()]
        );
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                  fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
                  fe800000000000000000000000000000 40 00000000000000000000000000000000 00 \
                  00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n";
        assert_eq!(route6_gateways(v6), ["fe80::1".parse::<IpAddr>().unwrap()]);
        let conf = "# comment\nsearch example\nnameserver 10.0.0.53\nnameserver fe80::53%eth0\n\
                    nameserver junk\n";
        assert_eq!(
            resolvers(conf),
            [
                "10.0.0.53".parse::<IpAddr>().unwrap(),
                "fe80::53".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn the_control_plane_is_found_in_its_url() {
        for (url, endpoint) in [
            (
                "https://control.example/api/v1/x",
                Some(("control.example", 443)),
            ),
            ("https://10.0.0.1:8443", Some(("10.0.0.1", 8443))),
            ("https://[2001:db8::1]:9/x", Some(("2001:db8::1", 9))),
            ("https://[::1]/", Some(("::1", 443))),
            ("https://u:p@host:1?q", Some(("host", 1))),
            ("http://host/", None),
            ("https://host:99999/", None),
            ("https:///x", None),
        ] {
            assert_eq!(https_endpoint(url), endpoint, "{url}");
        }
    }

    proptest! {
        #[test]
        fn arbitrary_text_never_panics(text in "\\PC{0,400}", hex in "[0-9a-fA-F \t\n]{0,400}") {
            for t in [text.as_str(), hex.as_str()] {
                let _ = (route4_gateways(t), route6_gateways(t), resolvers(t));
                let _ = https_endpoint(&format!("https://{t}"));
            }
        }
    }
}
