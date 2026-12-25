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
    /// Type of the first routing header and the index in the packet where it starts.
    pub routing: Option<(u8, usize)>,
    /// A hop-by-hop header appeared other than first.
    pub misplaced_hop_by_hop: bool,
    /// Index in the packet of the next-header byte naming `protocol`.
    pub next_header_index: usize,
}

/// What the options of the Hop-by-Hop and Destination Options headers ask of a receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionVerdict {
    /// Every option is known or may be skipped.
    Accept,
    /// Drop the packet silently (also a malformed option list).
    Discard,
    /// Drop it and report the option at `pointer` (parameter problem, code 2); `multicast`
    /// says whether this also applies to a multicast destination.
    Report {
        /// Offset of the option type byte from the start of the packet.
        pointer: u32,
        /// Also report when the packet was sent to a multicast address.
        multicast: bool,
    },
    /// Drop it and report an erroneous header field (parameter problem, code 0) at
    /// `pointer`.
    FieldError {
        /// Offset of the field from the start of the packet.
        pointer: u32,
    },
    /// A Hop-by-Hop header that is not the first one.
    MisplacedHopByHop {
        /// Offset of the next-header byte that names it.
        pointer: u32,
    },
}

/// What a receiver asks of the options of one header.
#[derive(Clone, Copy, Debug, Default)]
pub struct OptionRules<'a> {
    /// Option types accepted besides Pad1 and PadN.
    pub recognised: &'a [u8],
    /// Most bytes of padding in a row.
    pub max_padding: Option<u8>,
    /// PadN may hold zeroes only.
    pub zero_padding: bool,
    /// Most options other than padding in one header.
    pub max_options: Option<u8>,
    /// Report a Jumbo Payload option of 65,535 or less in a Hop-by-Hop header.
    pub report_small_jumbo: bool,
}

/// Examines the options of the packet's Hop-by-Hop and Destination Options headers, up to a
/// fragment header that is not atomic. Pad1 (0) and PadN (1) are always known, the rest only when listed.
pub fn check_options(p: &Ipv6Packet<'_>, max_headers: usize, recognised: &[u8]) -> OptionVerdict {
    check_options_with(
        p,
        max_headers,
        &OptionRules {
            recognised,
            ..OptionRules::default()
        },
    )
}

/// [`check_options`] with the limits a receiver puts on the lists themselves.
pub fn check_options_with(
    p: &Ipv6Packet<'_>,
    max_headers: usize,
    rules: &OptionRules<'_>,
) -> OptionVerdict {
    let buf = p.packet;
    let mut nh = p.next_header;
    let mut at = HEADER_LEN;
    let mut named_at = 6usize;
    let mut seen = 0usize;
    while let next::HOP_BY_HOP | next::ROUTING | next::DEST_OPTS | next::AH | next::FRAGMENT = nh {
        // Past an atomic fragment header the packet goes on.
        if nh == next::FRAGMENT {
            let Some(&[following, _, hi, lo]) = buf.get(at..at.saturating_add(4)) else {
                return OptionVerdict::Discard;
            };
            seen += 1;
            if seen > max_headers {
                return OptionVerdict::Discard;
            }
            // A real fragment: the options behind it are looked at after reassembly.
            if hi != 0 || lo & 0xf9 != 0 {
                break;
            }
            nh = following;
            named_at = at;
            at = at.saturating_add(8);
            continue;
        }
        if nh == next::HOP_BY_HOP && seen > 0 {
            let pointer = u32::try_from(named_at).unwrap_or(u32::MAX);
            return OptionVerdict::MisplacedHopByHop { pointer };
        }
        let (Some(&following), Some(&units)) = (buf.get(at), buf.get(at.saturating_add(1))) else {
            return OptionVerdict::Discard;
        };
        let len = if nh == next::AH {
            (usize::from(units) + 2) * 4
        } else {
            (usize::from(units) + 1) * 8
        };
        let end = at.saturating_add(len);
        seen += 1;
        if seen > max_headers || end > buf.len() {
            return OptionVerdict::Discard;
        }
        if nh == next::HOP_BY_HOP || nh == next::DEST_OPTS {
            let mut o = at.saturating_add(2);
            // Padding in a row, and options other than padding.
            let (mut padding, mut options) = (0usize, 0usize);
            let too_much = |padding: usize| rules.max_padding.is_some_and(|m| padding > m.into());
            while o < end {
                let Some(&kind) = buf.get(o) else {
                    return OptionVerdict::Discard;
                };
                if kind == 0 {
                    o += 1;
                    padding += 1;
                    if too_much(padding) {
                        return OptionVerdict::Discard;
                    }
                    continue;
                }
                let Some(&olen) = buf.get(o.saturating_add(1)).filter(|_| o + 1 < end) else {
                    return OptionVerdict::Discard;
                };
                let after = o.saturating_add(2 + usize::from(olen));
                if after > end {
                    return OptionVerdict::Discard;
                }
                if kind == 1 {
                    padding += after - o;
                    let data = buf.get(o + 2..after).unwrap_or(&[]);
                    if too_much(padding) || (rules.zero_padding && data.iter().any(|&b| b != 0)) {
                        return OptionVerdict::Discard;
                    }
                    o = after;
                    continue;
                }
                padding = 0;
                options += 1;
                if rules.max_options.is_some_and(|m| options > m.into()) {
                    return OptionVerdict::Discard;
                }
                if kind == 0xc2 && rules.report_small_jumbo && nh == next::HOP_BY_HOP {
                    // RFC 2675 §2: four bytes of length, at 4n+2 from the start.
                    let value = buf
                        .get(o + 2..after)
                        .and_then(|v| <[u8; 4]>::try_from(v).ok());
                    return match value {
                        Some(v)
                            if (o - at) % 4 == 2
                                && u32::from_be_bytes(v) <= u32::from(u16::MAX) =>
                        {
                            OptionVerdict::FieldError {
                                pointer: u32::try_from(o + 2).unwrap_or(u32::MAX),
                            }
                        }
                        _ => OptionVerdict::Discard,
                    };
                }
                if !rules.recognised.contains(&kind) {
                    let pointer = u32::try_from(o).unwrap_or(u32::MAX);
                    match kind >> 6 {
                        1 => return OptionVerdict::Discard,
                        2 => {
                            return OptionVerdict::Report {
                                pointer,
                                multicast: true,
                            };
                        }
                        3 => {
                            return OptionVerdict::Report {
                                pointer,
                                multicast: false,
                            };
                        }
                        _ => {}
                    }
                }
                o = after;
            }
        }
        nh = following;
        named_at = at;
        at = end;
    }
    OptionVerdict::Accept
}

/// Walks the extension headers of `p`, at most `max_headers` of them.
pub fn walk<'a>(p: &Ipv6Packet<'a>, max_headers: usize) -> Result<Ipv6Chain<'a>, WireError> {
    walk_until(p, max_headers, &[])
}

/// [`walk`], stopping at the first header whose number is in `unprocessed`, which counts as
/// the upper layer.
pub fn walk_until<'a>(
    p: &Ipv6Packet<'a>,
    max_headers: usize,
    unprocessed: &[u8],
) -> Result<Ipv6Chain<'a>, WireError> {
    let buf = p.packet;
    let mut nh = p.next_header;
    let mut nh_index = 6usize;
    let mut at = HEADER_LEN;
    let mut kinds = Vec::new();
    let mut fragment = None;
    let mut routing_segments_left = None;
    let mut routing = None;
    let mut misplaced_hop_by_hop = false;
    while let next::HOP_BY_HOP | next::ROUTING | next::DEST_OPTS | next::AH | next::FRAGMENT = nh {
        if unprocessed.contains(&nh) {
            break;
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
            if off_flags & 0xfff9 != 0 {
                break;
            }
            continue;
        }
        let len = if nh == next::AH {
            (usize::from(h[1]) + 2) * 4
        } else {
            (usize::from(h[1]) + 1) * 8
        };
        if nh == next::ROUTING && routing_segments_left.is_none() {
            routing_segments_left = Some(h[3]);
            routing = Some((h[2], at));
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
        routing,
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

/// Splits `payload` into the fragments of one datagram of at most `mtu` bytes each, with the
/// fragment identification `id` (RFC 8200 §4.5). `out.next_header` names the fragmented
/// protocol.
pub(crate) fn fragments(out: &Ipv6Out, payload: &[u8], mtu: u16, id: u32) -> Vec<Vec<u8>> {
    let payload = payload
        .get(..payload.len().min(usize::from(u16::MAX)))
        .unwrap_or(&[]);
    // Every fragment but the last carries a multiple of 8 bytes.
    let last = usize::from(mtu).saturating_sub(HEADER_LEN + 8).max(8);
    let room = last & !7;
    let header = Ipv6Out {
        next_header: next::FRAGMENT,
        ..*out
    };
    let mut pieces = Vec::with_capacity(payload.len() / room + 1);
    let mut rest = payload;
    let mut offset = 0u16;
    loop {
        let more = rest.len() > last;
        let (piece, after) = rest.split_at(if more { room } else { rest.len() });
        let mut body = Vec::with_capacity(8 + piece.len());
        body.extend_from_slice(&[out.next_header, 0]);
        // The offset counts 8-byte units from bit 3 up; bit 0 says more fragments follow.
        body.extend_from_slice(&(offset.saturating_mul(8) | u16::from(more)).to_be_bytes());
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(piece);
        pieces.push(build(&header, &body));
        offset = offset.saturating_add(u16::try_from(room / 8).unwrap_or(u16::MAX));
        rest = after;
        if !more {
            return pieces;
        }
    }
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
