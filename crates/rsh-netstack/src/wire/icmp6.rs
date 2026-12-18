//! ICMPv6 messages (RFC 4443) and neighbour discovery (RFC 4861).
//!
//! The message format is that of ICMPv4 ([`super::icmp::parse`] reads both); the checksum
//! covers the IPv6 pseudo-header.

use std::net::{IpAddr, Ipv6Addr};

use super::checksum;
use super::ipv6::next;

/// ICMPv6 types the stack handles.
pub mod kind {
    /// Destination unreachable.
    pub const DEST_UNREACHABLE: u8 = 1;
    /// Packet too big.
    pub const PACKET_TOO_BIG: u8 = 2;
    /// Time exceeded.
    pub const TIME_EXCEEDED: u8 = 3;
    /// Parameter problem.
    pub const PARAMETER_PROBLEM: u8 = 4;
    /// Echo request.
    pub const ECHO_REQUEST: u8 = 128;
    /// Echo reply.
    pub const ECHO_REPLY: u8 = 129;
    /// Router solicitation.
    pub const ROUTER_SOLICITATION: u8 = 133;
    /// Router advertisement.
    pub const ROUTER_ADVERTISEMENT: u8 = 134;
    /// Neighbour solicitation.
    pub const NEIGHBOR_SOLICITATION: u8 = 135;
    /// Neighbour advertisement.
    pub const NEIGHBOR_ADVERTISEMENT: u8 = 136;
}

/// Destination-unreachable codes.
pub mod unreach {
    /// No route to destination.
    pub const NO_ROUTE: u8 = 0;
    /// Communication administratively prohibited.
    pub const ADMIN_PROHIBITED: u8 = 1;
    /// Address unreachable.
    pub const ADDRESS: u8 = 3;
    /// Port unreachable.
    pub const PORT: u8 = 4;
}

/// Neighbour-discovery option types.
pub mod nd_option {
    /// Source link-layer address.
    pub const SOURCE_LLA: u8 = 1;
    /// Target link-layer address.
    pub const TARGET_LLA: u8 = 2;
}

/// True when the ICMPv6 checksum of `msg` from `src` to `dst` verifies.
pub fn checksum_ok(src: Ipv6Addr, dst: Ipv6Addr, msg: &[u8]) -> bool {
    checksum::transport_checksum_ok(IpAddr::V6(src), IpAddr::V6(dst), next::ICMPV6, msg)
}

/// Builds an ICMPv6 message with a correct checksum for `src` → `dst`.
pub fn build(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    kind: u8,
    code: u8,
    rest: [u8; 4],
    data: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + data.len());
    m.push(kind);
    m.push(code);
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&rest);
    m.extend_from_slice(data);
    let csum = checksum::transport_checksum(IpAddr::V6(src), IpAddr::V6(dst), next::ICMPV6, &m);
    if let Some(c) = m.get_mut(2..4) {
        c.copy_from_slice(&csum.to_be_bytes());
    }
    m
}

/// A neighbour solicitation's body (the data after the 8-byte header).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Solicitation {
    /// Target address.
    pub target: Ipv6Addr,
    /// Source link-layer address option, if present.
    pub source_lla: Option<Vec<u8>>,
    /// An option had a zero or overrunning length.
    pub malformed_options: bool,
}

/// Parses the body of a neighbour solicitation.
pub fn parse_solicitation(data: &[u8]) -> Option<Solicitation> {
    let t = data.get(..16)?;
    let mut target = [0u8; 16];
    target.copy_from_slice(t);
    let mut s = Solicitation {
        target: Ipv6Addr::from(target),
        source_lla: None,
        malformed_options: false,
    };
    let mut opts = data.get(16..).unwrap_or(&[]);
    let mut count = 0usize;
    while !opts.is_empty() && count < 16 {
        count += 1;
        let (Some(&kind), Some(&len)) = (opts.first(), opts.get(1)) else {
            s.malformed_options = true;
            break;
        };
        let n = usize::from(len) * 8;
        if n == 0 || n > opts.len() {
            s.malformed_options = true;
            break;
        }
        if kind == nd_option::SOURCE_LLA && s.source_lla.is_none() {
            s.source_lla = opts.get(2..n).map(<[u8]>::to_vec);
        }
        opts = opts.get(n..).unwrap_or(&[]);
    }
    Some(s)
}

/// Body of a neighbour advertisement: flags word, target, optional target link-layer address.
pub fn advertisement(
    router: bool,
    solicited: bool,
    override_flag: bool,
    target: Ipv6Addr,
    link_address: Option<&[u8]>,
) -> ([u8; 4], Vec<u8>) {
    let mut flags = 0u8;
    if router {
        flags |= 0x80;
    }
    if solicited {
        flags |= 0x40;
    }
    if override_flag {
        flags |= 0x20;
    }
    let mut data = target.octets().to_vec();
    if let Some(l) = link_address {
        let total = (l.len() + 2).div_ceil(8) * 8;
        data.push(nd_option::TARGET_LLA);
        data.push(u8::try_from(total / 8).unwrap_or(1));
        data.extend_from_slice(l);
        data.resize(16 + total, 0);
    }
    ([flags, 0, 0, 0], data)
}
