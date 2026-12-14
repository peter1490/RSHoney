//! Minimal IPv4/IPv6 + TCP/UDP packet construction with correct lengths and checksums.
//!
//! Only what the synthesiser needs: no IP options, no fragmentation, one optional TCP option
//! (MSS on SYN segments). Sizes are bounded by the callers; anything that would overflow a
//! length field is cut, never wrapped.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// IP protocol number of TCP.
pub const IPPROTO_TCP: u8 = 6;
/// IP protocol number of UDP.
pub const IPPROTO_UDP: u8 = 17;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// TCP flag bits.
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
}

/// A pair of endpoints in one address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpPair {
    V4 { src: Ipv4Addr, dst: Ipv4Addr },
    V6 { src: Ipv6Addr, dst: Ipv6Addr },
}

impl IpPair {
    /// Normalises two addresses to one family: IPv4-mapped IPv6 addresses become IPv4 when the
    /// other side is IPv4 (or also mapped); a genuine mix maps the IPv4 side into IPv6.
    pub fn new(src: IpAddr, dst: IpAddr) -> Self {
        let src4 = as_v4(src);
        let dst4 = as_v4(dst);
        match (src4, dst4) {
            (Some(s), Some(d)) => Self::V4 { src: s, dst: d },
            _ => Self::V6 {
                src: as_v6(src),
                dst: as_v6(dst),
            },
        }
    }

    /// The same pair in the other direction.
    pub fn reversed(self) -> Self {
        match self {
            Self::V4 { src, dst } => Self::V4 { src: dst, dst: src },
            Self::V6 { src, dst } => Self::V6 { src: dst, dst: src },
        }
    }

    /// Bytes of IP header this family uses.
    pub fn header_len(self) -> usize {
        match self {
            Self::V4 { .. } => IPV4_HEADER,
            Self::V6 { .. } => IPV6_HEADER,
        }
    }

    /// Largest transport segment (header + payload) one IP packet of this family can carry.
    pub fn max_transport_len(self) -> usize {
        match self {
            Self::V4 { .. } => usize::from(u16::MAX) - IPV4_HEADER,
            Self::V6 { .. } => usize::from(u16::MAX),
        }
    }
}

fn as_v4(a: IpAddr) -> Option<Ipv4Addr> {
    match a {
        IpAddr::V4(v) => Some(v),
        IpAddr::V6(v) => v.to_ipv4_mapped(),
    }
}

fn as_v6(a: IpAddr) -> Ipv6Addr {
    match a {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    }
}

/// Endpoints of a transport conversation (addresses normalised to one family, plus ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub ips: IpPair,
    pub src_port: u16,
    pub dst_port: u16,
}

impl Endpoints {
    /// From two socket addresses.
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            ips: IpPair::new(src.ip(), dst.ip()),
            src_port: src.port(),
            dst_port: dst.port(),
        }
    }

    /// The reverse direction.
    pub fn reversed(self) -> Self {
        Self {
            ips: self.ips.reversed(),
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}

/// Per-packet IP header fields that vary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpFields {
    /// IPv4 identification (ignored for IPv6).
    pub id: u16,
    /// TTL or hop limit.
    pub ttl: u8,
}

/// Fields of a TCP segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpFields {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    /// MSS option to include (SYN segments).
    pub mss_option: Option<u16>,
}

/// One's-complement sum accumulator (RFC 1071).
#[derive(Clone, Copy, Debug, Default)]
struct Checksum {
    sum: u64,
}

impl Checksum {
    fn add(&mut self, data: &[u8]) {
        let mut chunks = data.chunks_exact(2);
        for c in &mut chunks {
            if let [a, b] = c {
                self.sum = self
                    .sum
                    .wrapping_add(u64::from(u16::from_be_bytes([*a, *b])));
            }
        }
        if let [last] = chunks.remainder() {
            self.sum = self
                .sum
                .wrapping_add(u64::from(u16::from_be_bytes([*last, 0])));
        }
    }

    fn add_u16(&mut self, v: u16) {
        self.sum = self.sum.wrapping_add(u64::from(v));
    }

    fn add_u32(&mut self, v: u32) {
        self.add_u16((v >> 16) as u16);
        self.add_u16((v & 0xFFFF) as u16);
    }

    fn finish(self) -> u16 {
        let mut s = self.sum;
        while s > 0xFFFF {
            s = (s & 0xFFFF) + (s >> 16);
        }
        !(s as u16)
    }
}

/// RFC 1071 Internet checksum of `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut c = Checksum::default();
    c.add(data);
    c.finish()
}

fn pseudo_header(ips: IpPair, proto: u8, transport_len: u32) -> Checksum {
    let mut c = Checksum::default();
    match ips {
        IpPair::V4 { src, dst } => {
            c.add(&src.octets());
            c.add(&dst.octets());
            c.add_u16(u16::from(proto));
            c.add_u16((transport_len & 0xFFFF) as u16);
        }
        IpPair::V6 { src, dst } => {
            c.add(&src.octets());
            c.add(&dst.octets());
            c.add_u32(transport_len);
            c.add_u16(u16::from(proto));
        }
    }
    c
}

fn push_ip_header(out: &mut Vec<u8>, ips: IpPair, proto: u8, transport_len: usize, f: IpFields) {
    match ips {
        IpPair::V4 { src, dst } => {
            let total = u16::try_from(IPV4_HEADER + transport_len).unwrap_or(u16::MAX);
            let start = out.len();
            out.push(0x45); // version 4, IHL 5
            out.push(0); // DSCP/ECN
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(&f.id.to_be_bytes());
            out.extend_from_slice(&0x4000u16.to_be_bytes()); // DF, offset 0
            out.push(f.ttl);
            out.push(proto);
            out.extend_from_slice(&[0, 0]); // checksum placeholder
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
            let sum = out
                .get(start..start + IPV4_HEADER)
                .map(internet_checksum)
                .unwrap_or(0);
            if let Some(slot) = out.get_mut(start + 10..start + 12) {
                slot.copy_from_slice(&sum.to_be_bytes());
            }
        }
        IpPair::V6 { src, dst } => {
            let plen = u16::try_from(transport_len).unwrap_or(u16::MAX);
            out.extend_from_slice(&0x6000_0000u32.to_be_bytes());
            out.extend_from_slice(&plen.to_be_bytes());
            out.push(proto);
            out.push(f.ttl);
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
        }
    }
}

/// Builds a complete IP packet carrying one TCP segment. A payload longer than the family
/// allows is cut to fit.
pub fn tcp_packet(ep: Endpoints, ip: IpFields, tcp: TcpFields, payload: &[u8]) -> Vec<u8> {
    let opt_len = if tcp.mss_option.is_some() { 4 } else { 0 };
    let hdr = TCP_HEADER + opt_len;
    let max_payload = ep.ips.max_transport_len().saturating_sub(hdr);
    let payload = payload.get(..max_payload).unwrap_or(payload);
    let seg_len = hdr + payload.len();
    let mut out = Vec::with_capacity(ep.ips.header_len() + seg_len);
    push_ip_header(&mut out, ep.ips, IPPROTO_TCP, seg_len, ip);
    let tcp_start = out.len();
    out.extend_from_slice(&ep.src_port.to_be_bytes());
    out.extend_from_slice(&ep.dst_port.to_be_bytes());
    out.extend_from_slice(&tcp.seq.to_be_bytes());
    out.extend_from_slice(&tcp.ack.to_be_bytes());
    let data_offset_words = (hdr / 4) as u8;
    out.push(data_offset_words << 4);
    out.push(tcp.flags);
    out.extend_from_slice(&tcp.window.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // checksum placeholder
    out.extend_from_slice(&[0, 0]); // urgent pointer
    if let Some(mss) = tcp.mss_option {
        out.extend_from_slice(&[2, 4]);
        out.extend_from_slice(&mss.to_be_bytes());
    }
    out.extend_from_slice(payload);
    let mut c = pseudo_header(ep.ips, IPPROTO_TCP, seg_len as u32);
    c.add(out.get(tcp_start..).unwrap_or(&[]));
    let sum = c.finish();
    if let Some(slot) = out.get_mut(tcp_start + 16..tcp_start + 18) {
        slot.copy_from_slice(&sum.to_be_bytes());
    }
    out
}

/// Builds a complete IP packet carrying one UDP datagram. Returns the packet and whether the
/// payload had to be cut to fit the length fields.
pub fn udp_packet(ep: Endpoints, ip: IpFields, payload: &[u8]) -> (Vec<u8>, bool) {
    let max_payload = ep
        .ips
        .max_transport_len()
        .min(usize::from(u16::MAX))
        .saturating_sub(UDP_HEADER);
    let cut = payload.len() > max_payload;
    let payload = payload.get(..max_payload).unwrap_or(payload);
    let dgram_len = UDP_HEADER + payload.len();
    let mut out = Vec::with_capacity(ep.ips.header_len() + dgram_len);
    push_ip_header(&mut out, ep.ips, IPPROTO_UDP, dgram_len, ip);
    let udp_start = out.len();
    let len16 = u16::try_from(dgram_len).unwrap_or(u16::MAX);
    out.extend_from_slice(&ep.src_port.to_be_bytes());
    out.extend_from_slice(&ep.dst_port.to_be_bytes());
    out.extend_from_slice(&len16.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    let mut c = pseudo_header(ep.ips, IPPROTO_UDP, dgram_len as u32);
    c.add(out.get(udp_start..).unwrap_or(&[]));
    let mut sum = c.finish();
    if sum == 0 {
        sum = 0xFFFF; // zero means "no checksum" in UDP
    }
    if let Some(slot) = out.get_mut(udp_start + 6..udp_start + 8) {
        slot.copy_from_slice(&sum.to_be_bytes());
    }
    (out, cut)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // Example from RFC 1071 §3: 0001 f203 f4f5 f6f7 -> sum ddf2, checksum 220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn mapped_addresses_normalise_to_v4() {
        let a: IpAddr = "::ffff:192.0.2.1"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let b: IpAddr = "198.51.100.2"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(matches!(IpPair::new(a, b), IpPair::V4 { .. }));
        let c: IpAddr = "2001:db8::1"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(matches!(IpPair::new(c, b), IpPair::V6 { .. }));
    }

    #[test]
    fn ipv4_header_checksum_verifies_to_zero() {
        let ep = Endpoints::new(
            "203.0.113.57:51844"
                .parse()
                .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0))),
            "198.51.100.20:443"
                .parse()
                .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0))),
        );
        let p = tcp_packet(
            ep,
            IpFields { id: 7, ttl: 64 },
            TcpFields {
                seq: 1,
                ack: 2,
                flags: tcp_flags::ACK,
                window: 1000,
                mss_option: None,
            },
            b"hello",
        );
        assert_eq!(internet_checksum(&p[..20]), 0);
        assert_eq!(p.len(), 20 + 20 + 5);
    }
}
