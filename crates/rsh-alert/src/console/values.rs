//! The values of the console's known-scanner and allow lists, read one way by the API, which
//! stores what these functions return, and by the workers, which apply it. A list that means
//! one thing where it is written and another where it is applied lets an address the
//! organisation allowed be blocked.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

/// Most allow-list entries, and most known scanners, that the console takes.
pub const MAX_LIST_ENTRIES: usize = 10_000;

/// Longest network read, bytes.
const MAX_NETWORK: usize = 64;

/// A network in its one form: host bits cleared, an IPv4-mapped IPv6 address as IPv4.
/// Displayed as `address/prefix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    /// Its first address.
    pub addr: IpAddr,
    /// Its prefix length.
    pub prefix: u8,
}

impl Network {
    fn masked(addr: IpAddr, prefix: u8) -> Self {
        let addr = match addr {
            IpAddr::V4(a) => {
                let host = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                IpAddr::V4((u32::from(a) & !host).into())
            }
            IpAddr::V6(a) => {
                let host = u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(a) & !host).into())
            }
        };
        Self { addr, prefix }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Why a value is not a network of a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    /// Neither an address nor a network in CIDR form.
    #[error("an address or a network in CIDR form")]
    NotANetwork,
    /// An IPv4-mapped address with a prefix shorter than 96: as written this is a network of
    /// IPv6, although it reads as one of IPv4.
    #[error("an IPv4-mapped address needs a prefix of at least 96: write the IPv4 network")]
    MappedPrefix {
        /// The network as written.
        written: Network,
        /// The IPv4 network it looks like, when the prefix is at most 32.
        looks_like: Option<Network>,
    },
    /// An IPv6 network at `::` with a prefix of 1 to 95: it is also what an IPv4-mapped value
    /// becomes once its host bits are cleared (`::ffff:192.0.2.0/24` is `::/24`), so which
    /// IPv4 network was meant, if one was, is not known.
    #[error(
        "a network at :: with a prefix under 96 may be an IPv4 network written mapped: \
         write the IPv4 network"
    )]
    Ambiguous,
}

/// Reads a network: `192.0.2.0/24`, `2001:db8::/32` or a bare address (a host network),
/// white space around it ignored. Leading zeros of the prefix are dropped.
///
/// # Errors
///
/// [`NetworkError`] when the value is not one network that can only be meant one way.
pub fn network(value: &str) -> Result<Network, NetworkError> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_NETWORK {
        return Err(NetworkError::NotANetwork);
    }
    let (addr, prefix) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    let addr: IpAddr = addr.parse().map_err(|_| NetworkError::NotANetwork)?;
    let bits: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => bits,
        Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => p
            .parse::<u8>()
            .ok()
            .filter(|n| *n <= bits)
            .ok_or(NetworkError::NotANetwork)?,
        Some(_) => return Err(NetworkError::NotANetwork),
    };
    if let IpAddr::V6(v6) = addr
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return match prefix.checked_sub(96) {
            Some(prefix) => Ok(Network::masked(IpAddr::V4(v4), prefix)),
            None => Err(NetworkError::MappedPrefix {
                written: Network::masked(addr, prefix),
                looks_like: (prefix <= 32).then(|| Network::masked(IpAddr::V4(v4), prefix)),
            }),
        };
    }
    let read = Network::masked(addr, prefix);
    if read.addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && (1..96).contains(&read.prefix) {
        return Err(NetworkError::Ambiguous);
    }
    Ok(read)
}

/// Every network a stored value may have been meant as: one, or both readings of an
/// IPv4-mapped value that can no longer be written ([`NetworkError::MappedPrefix`]). `None`
/// when what it covers is not known.
#[must_use]
pub fn covered(value: &str) -> Option<Vec<Network>> {
    match network(value) {
        Ok(n) => Some(vec![n]),
        Err(NetworkError::MappedPrefix {
            written,
            looks_like: Some(v4),
        }) => Some(vec![v4, written]),
        Err(_) => None,
    }
}

/// Whether `value` names an address or a network, however written: what a list entry of
/// another kind meant when it holds one.
#[must_use]
pub fn names_an_address(value: &str) -> bool {
    !matches!(network(value), Err(NetworkError::NotANetwork))
        || labels(value).is_some_and(|l| l.parse::<IpAddr>().is_ok())
}

/// A file digest of `hex_len` hexadecimal digits, in lower case, white space around it
/// ignored; `None` when the value is not one.
#[must_use]
pub fn digest(value: &str, hex_len: usize) -> Option<String> {
    let value = value.trim();
    (value.len() == hex_len && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

/// A client fingerprint as it is stored and compared: one made of hexadecimal digits only
/// (JA3, HASSH and the like) in lower case, any other as written.
#[must_use]
pub fn fingerprint(value: &str) -> String {
    if value.bytes().all(|b| b.is_ascii_hexdigit()) {
        value.to_ascii_lowercase()
    } else {
        value.to_owned()
    }
}

/// `value` as lower-case dot-separated labels of 1 to 63 `[a-z0-9_-]` that neither start nor
/// end with `-`, without the final dot; `None` when it is not written like that. Such a value
/// may still not be a name ([`name`]).
#[must_use]
pub fn labels(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    lower
        .split('.')
        .all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .then_some(lower)
}

/// Reads a domain name (ASCII or punycode): [`labels`], the last one not a number, and one
/// the URL standard reads as a name, so that every `xn--` label decodes and `name.0x1` (an
/// address in disguise) is refused.
#[must_use]
pub fn name(value: &str) -> Option<String> {
    let lower = labels(value)?;
    let numeric = lower
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    match url::Host::parse(&lower) {
        Ok(url::Host::Domain(d)) if !numeric && d == lower => Some(lower),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: &str) -> Option<String> {
        network(value).ok().map(|n| n.to_string())
    }

    #[test]
    fn a_network_has_one_form() {
        for (written, stored) in [
            ("192.0.2.0/24 ", "192.0.2.0/24"),
            (" 192.0.2.7", "192.0.2.7/32"),
            ("192.0.2.0/024", "192.0.2.0/24"),
            ("192.0.2.9/24", "192.0.2.0/24"),
            ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
            ("::ffff:192.0.2.7", "192.0.2.7/32"),
            ("2001:DB8::1/32", "2001:db8::/32"),
            ("0.0.0.0/0", "0.0.0.0/0"),
        ] {
            assert_eq!(read(written).as_deref(), Some(stored), "{written:?}");
        }
        for bad in [
            "",
            "nope",
            "192.0.2.0/",
            "192.0.2.0/+24",
            "192.0.2.0/33",
            "192.0.2.0/0024",
            "192.0.2.0 /24",
            "fe80::1%eth0",
        ] {
            assert_eq!(network(bad), Err(NetworkError::NotANetwork), "{bad:?}");
            assert_eq!(covered(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_mapped_address_with_a_short_prefix_is_read_both_ways() {
        let both: Vec<String> = covered("::ffff:192.0.2.0/24")
            .expect("known")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(both, ["192.0.2.0/24", "::/24"]);
        assert!(network("::ffff:192.0.2.0/24").is_err());
        // Nothing it could look like.
        assert_eq!(covered("::ffff:192.0.2.0/64"), None);
    }

    #[test]
    fn a_network_at_zero_may_have_been_one_of_ipv4() {
        for bad in ["::/24", "::/1", "::/95", "::1/24", "0:0::/64"] {
            assert_eq!(network(bad), Err(NetworkError::Ambiguous), "{bad}");
            assert_eq!(covered(bad), None, "{bad}");
        }
        for fine in ["::/0", "::/96", "::/128", "::1", "100::/8", "0.0.0.0/8"] {
            assert!(network(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn digests_and_hexadecimal_fingerprints_have_one_form() {
        assert_eq!(digest(" AbCd ", 4).as_deref(), Some("abcd"));
        for bad in ["abc", "abcde", "abcg", ""] {
            assert_eq!(digest(bad, 4), None, "{bad:?}");
        }
        assert_eq!(fingerprint("E7D705A3286E"), "e7d705a3286e");
        for kept in ["t13d1516h2_8daaf6152771", "SSH-2.0-OpenSSH_9.6"] {
            assert_eq!(fingerprint(kept), kept);
        }
    }

    #[test]
    fn a_name_is_one_the_publisher_reads() {
        assert_eq!(
            name(" Partner.Example. ").as_deref(),
            Some("partner.example")
        );
        assert_eq!(name("com").as_deref(), Some("com"));
        assert_eq!(
            name("_dmarc.partner.example").as_deref(),
            Some("_dmarc.partner.example")
        );
        assert_eq!(
            name("xn--bcher-kva.de").as_deref(),
            Some("xn--bcher-kva.de")
        );
        for bad in [
            "",
            "a..b",
            "-a.example",
            "192.0.2.1",
            "partner.0x1",
            "a.123",
            "xn--a.example-partner.com",
            "bücher.de",
            "*.example.com",
        ] {
            assert_eq!(name(bad), None, "{bad:?}");
        }
    }
}
