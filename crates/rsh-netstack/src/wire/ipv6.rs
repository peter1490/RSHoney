//! IPv6 parsing and building (RFC 8200): the fixed header, a bounded walk of extension
//! headers, and packet construction.

use std::net::Ipv6Addr;

use super::WireError;

/// Fixed header length.
pub const HEADER_LEN: usize = 40;

/// Next-header values the stack recognises.
pub mod next {
    /// Hop-by-hop options.
    pub const HOP_BY_HOP: u8 = 0;
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
    /// Routing header.
    pub const ROUTING: u8 = 43;
    /// Fragment header.
    pub const FRAGMENT: u8 = 44;
    /// Encapsulating security payload.
    pub const ESP: u8 = 50;
    /// Authentication header.
    pub const AH: u8 = 51;
    /// ICMPv6.
    pub const ICMPV6: u8 = 58;
    /// No next header.
    pub const NO_NEXT: u8 = 59;
    /// Destination options.
    pub const DEST_OPTS: u8 = 60;
}

/// A parsed IPv6 packet (fixed header; see [`walk`] for extension headers).
#[derive(Clone, Debug)]
pub struct Ipv6Packet<'a> {
    /// Traffic class.
    pub traffic_class: u8,
    /// Flow label (20 bits).
    pub flow_label: u32,
    /// Payload length field.
    pub payload_length: u16,
    /// Next header.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address.
    pub src: Ipv6Addr,
    /// Destination address.
    pub dst: Ipv6Addr,
    /// Payload, delimited by the payload-length field when consistent.
    pub payload: &'a [u8],
    /// The packet: fixed header and payload, without trailing bytes.
    pub packet: &'a [u8],
    /// Bytes after the payload length (link-layer padding), kept for anomaly reporting.
    pub trailing: &'a [u8],
}

/// Parses the fixed IPv6 header.
pub fn parse(buf: &[u8]) -> Result<Ipv6Packet<'_>, WireError> {
    let h = buf.get(..HEADER_LEN).ok_or(WireError::Truncated)?;
    let version = h[0] >> 4;
    if version != 6 {
        return Err(WireError::BadVersion(version));
    }
    let traffic_class = ((h[0] & 0x0f) << 4) | (h[1] >> 4);
    let flow_label = (u32::from(h[1] & 0x0f) << 16) | (u32::from(h[2]) << 8) | u32::from(h[3]);
    let payload_length = u16::from_be_bytes([h[4], h[5]]);
    let end = HEADER_LEN.saturating_add(usize::from(payload_length));
    let payload = buf.get(HEADER_LEN..end).ok_or(WireError::Truncated)?;
    let mut src = [0u8; 16];
    src.copy_from_slice(&h[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&h[24..40]);
    Ok(Ipv6Packet {
        traffic_class,
        flow_label,
        payload_length,
        next_header: h[6],
        hop_limit: h[7],
        src: Ipv6Addr::from(src),
        dst: Ipv6Addr::from(dst),
        payload,
        packet: buf.get(..end).unwrap_or(buf),
        trailing: buf.get(end..).unwrap_or(&[]),
    })
}

/// A fragment header (RFC 8200 §4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentHeader {
    /// Next header of the fragmentable part.
    pub next_header: u8,
    /// Fragment offset in 8-byte units.
    pub offset: u16,
    /// More-fragments flag.
    pub more: bool,
    /// Identification.
    pub id: u32,
    /// Index in the packet of the next-header byte that names the fragment header.
    pub nh_index: usize,
    /// Index in the packet where the fragment header starts (the unfragmentable part ends).
    pub header_at: usize,
}

impl FragmentHeader {
    /// True for an atomic fragment (offset zero, no more fragments: RFC 6946).
    pub fn atomic(&self) -> bool {
        self.offset == 0 && !self.more
    }
}

/// The extension-header chain of a packet.
#[derive(Clone, Debug)]
pub struct Ipv6Chain<'a> {
    /// Upper-layer protocol (the fragment header's next header for a fragment).
    pub protocol: u8,
    /// Extension headers, verbatim.
    pub extensions: &'a [u8],
    /// Types of the extension headers, in order.
    pub kinds: Vec<u8>,
    /// Upper-layer payload (fragment data after a fragment header).
    pub payload: &'a [u8],
    /// Index in the packet where `payload` starts.
    pub payload_at: usize,
    /// The fragment header, if any (the walk stops there).
    pub fragment: Option<FragmentHeader>,
    /// Segments left of the first routing header, if any.
    pub routing_segments_left: Option<u8>,
    /// A hop-by-hop header appeared other than first.
    pub misplaced_hop_by_hop: bool,
    /// Index in the packet of the next-header byte naming `protocol`.
    pub next_header_index: usize,
}

/// Walks the extension headers of `p`, at most `max_headers` of them.
pub fn walk<'a>(p: &Ipv6Packet<'a>, max_headers: usize) -> Result<Ipv6Chain<'a>, WireError> {
    let buf = p.packet;
    let mut nh = p.next_header;
    let mut nh_index = 6usize;
    let mut at = HEADER_LEN;
    let mut kinds = Vec::new();
    let mut fragment = None;
    let mut routing_segments_left = None;
    let mut misplaced_hop_by_hop = false;
    loop {
        match nh {
            next::HOP_BY_HOP | next::ROUTING | next::DEST_OPTS | next::AH | next::FRAGMENT => {}
            _ => break,
        }
        if kinds.len() >= max_headers {
            return Err(WireError::BadHeaderLength);
        }
        let h = buf
            .get(at..at.saturating_add(8))
            .ok_or(WireError::Truncated)?;
        if nh == next::HOP_BY_HOP && !kinds.is_empty() {
            misplaced_hop_by_hop = true;
        }
        kinds.push(nh);
        if nh == next::FRAGMENT {
            let off_flags = u16::from_be_bytes([h[2], h[3]]);
            fragment = Some(FragmentHeader {
                next_header: h[0],
                offset: off_flags >> 3,
                more: off_flags & 1 != 0,
                id: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
                nh_index,
                header_at: at,
            });
            nh_index = at;
            nh = h[0];
            at = at.saturating_add(8);
            break;
        }
        let len = if nh == next::AH {
            (usize::from(h[1]) + 2) * 4
        } else {
            (usize::from(h[1]) + 1) * 8
        };
        if nh == next::ROUTING && routing_segments_left.is_none() {
            routing_segments_left = Some(h[3]);
        }
        if buf.len() < at.saturating_add(len) {
            return Err(WireError::Truncated);
        }
        nh_index = at;
        nh = h[0];
        at = at.saturating_add(len);
    }
    Ok(Ipv6Chain {
        protocol: nh,
        extensions: buf.get(HEADER_LEN..at).unwrap_or(&[]),
        kinds,
        payload: buf.get(at..).unwrap_or(&[]),
        payload_at: at,
        fragment,
        routing_segments_left,
        misplaced_hop_by_hop,
        next_header_index: nh_index,
    })
}

/// Fields of an IPv6 header to emit. The payload length is computed by [`build`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Out {
    /// Traffic class.
    pub traffic_class: u8,
    /// Flow label (low 20 bits used).
    pub flow_label: u32,
    /// Next header.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address.
    pub src: Ipv6Addr,
    /// Destination address.
    pub dst: Ipv6Addr,
}

/// Builds an IPv6 packet (no extension headers) around `payload`, truncated to 65535 bytes.
pub fn build(out: &Ipv6Out, payload: &[u8]) -> Vec<u8> {
    let payload = payload
        .get(..payload.len().min(usize::from(u16::MAX)))
        .unwrap_or(&[]);
    let mut pkt = Vec::with_capacity(HEADER_LEN + payload.len());
    let flow = out.flow_label & 0x000f_ffff;
    let word = (6u32 << 28) | (u32::from(out.traffic_class) << 20) | flow;
    pkt.extend_from_slice(&word.to_be_bytes());
    pkt.extend_from_slice(
        &u16::try_from(payload.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    pkt.push(out.next_header);
    pkt.push(out.hop_limit);
    pkt.extend_from_slice(&out.src.octets());
    pkt.extend_from_slice(&out.dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

/// The solicited-node multicast address of `a` (RFC 4291 §2.7.1).
pub fn solicited_node(a: Ipv6Addr) -> Ipv6Addr {
    let o = a.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(o[13]),
        u16::from_be_bytes([o[14], o[15]]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixed_header() {
        let mut p = vec![0u8; 44];
        p[0] = 0x60;
        p[5] = 4;
        p[6] = 6;
        p[7] = 64;
        p[23] = 1;
        p[39] = 2;
        let v = parse(&p).expect("parse");
        assert_eq!(v.next_header, 6);
        assert_eq!(v.payload.len(), 4);
        assert_eq!(v.src, Ipv6Addr::LOCALHOST);
        p[0] = 0x40;
        assert!(parse(&p).is_err());
    }
}
