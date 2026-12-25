//! IPv4 header parsing and building (RFC 791).

use std::net::Ipv4Addr;

use super::{WireError, checksum};

/// Minimum header length in bytes.
pub const MIN_HEADER_LEN: usize = 20;
/// "Don't fragment" flag bit within the 3-bit flags field.
pub const FLAG_DF: u8 = 0b010;
/// "More fragments" flag bit.
pub const FLAG_MF: u8 = 0b001;
/// Reserved ("evil") flag bit.
pub const FLAG_RESERVED: u8 = 0b100;

/// IP protocol numbers used by the stack.
pub mod proto {
    /// ICMP.
    pub const ICMP: u8 = 1;
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
}

/// A decoded IPv4 header. Every field is kept as received, including the checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Header length in 32-bit words.
    pub ihl: u8,
    /// Type of service / DSCP+ECN byte.
    pub tos: u8,
    /// Total length field as received.
    pub total_length: u16,
    /// Identification.
    pub id: u16,
    /// The three flag bits (reserved, DF, MF).
    pub flags: u8,
    /// Fragment offset in 8-byte units.
    pub frag_offset: u16,
    /// Time to live.
    pub ttl: u8,
    /// Payload protocol.
    pub protocol: u8,
    /// Header checksum as received.
    pub checksum: u16,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// Don't-fragment bit.
    pub fn df(&self) -> bool {
        self.flags & FLAG_DF != 0
    }

    /// More-fragments bit.
    pub fn mf(&self) -> bool {
        self.flags & FLAG_MF != 0
    }

    /// True when this packet is a fragment (offset non-zero or MF set).
    pub fn is_fragment(&self) -> bool {
        self.mf() || self.frag_offset != 0
    }
}

/// A parsed IPv4 packet borrowing the input buffer.
#[derive(Clone, Debug)]
pub struct Ipv4Packet<'a> {
    /// The header fields.
    pub header: Ipv4Header,
    /// The verbatim header bytes, options included.
    pub raw_header: &'a [u8],
    /// IP options (may be empty).
    pub options: &'a [u8],
    /// Payload, trimmed to the total-length field.
    pub payload: &'a [u8],
    /// Bytes after `total_length` (link-layer padding), kept for anomaly reporting.
    pub trailing: &'a [u8],
}

impl Ipv4Packet<'_> {
    /// True when the header checksum verifies.
    pub fn checksum_ok(&self) -> bool {
        checksum::fold(checksum::accumulate(0, self.raw_header)) == 0xffff
    }
}

/// Parses an IPv4 packet. Rejects headers that cannot be delimited; keeps everything else.
pub fn parse(buf: &[u8]) -> Result<Ipv4Packet<'_>, WireError> {
    let fixed = buf.get(..MIN_HEADER_LEN).ok_or(WireError::Truncated)?;
    let version = fixed[0] >> 4;
    if version != 4 {
        return Err(WireError::BadVersion(version));
    }
    let ihl = fixed[0] & 0x0f;
    let header_len = usize::from(ihl) * 4;
    if header_len < MIN_HEADER_LEN {
        return Err(WireError::BadHeaderLength);
    }
    let raw_header = buf.get(..header_len).ok_or(WireError::Truncated)?;
    let total_length = u16::from_be_bytes([fixed[2], fixed[3]]);
    let total = usize::from(total_length);
    if total < header_len {
        return Err(WireError::BadTotalLength);
    }
    let packet = buf.get(..total).ok_or(WireError::Truncated)?;
    let trailing = buf.get(total..).unwrap_or(&[]);
    let flags_frag = u16::from_be_bytes([fixed[6], fixed[7]]);
    let header = Ipv4Header {
        ihl,
        tos: fixed[1],
        total_length,
        id: u16::from_be_bytes([fixed[4], fixed[5]]),
        flags: u8::try_from(flags_frag >> 13).unwrap_or(0),
        frag_offset: flags_frag & 0x1fff,
        ttl: fixed[8],
        protocol: fixed[9],
        checksum: u16::from_be_bytes([fixed[10], fixed[11]]),
        src: Ipv4Addr::new(fixed[12], fixed[13], fixed[14], fixed[15]),
        dst: Ipv4Addr::new(fixed[16], fixed[17], fixed[18], fixed[19]),
    };
    Ok(Ipv4Packet {
        header,
        raw_header,
        options: raw_header.get(MIN_HEADER_LEN..).unwrap_or(&[]),
        payload: packet.get(header_len..).unwrap_or(&[]),
        trailing,
    })
}

/// Fields of an IPv4 header to emit. Length and checksum are computed by [`build`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Out {
    /// Type of service byte.
    pub tos: u8,
    /// Identification.
    pub id: u16,
    /// Don't-fragment bit.
    pub df: bool,
    /// Time to live.
    pub ttl: u8,
    /// Payload protocol.
    pub protocol: u8,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
}

/// Builds a complete IPv4 packet (no options) around `payload`.
///
/// Payloads that would not fit the 16-bit length field are truncated.
pub fn build(out: &Ipv4Out, payload: &[u8]) -> Vec<u8> {
    let flags: u16 = if out.df { u16::from(FLAG_DF) << 13 } else { 0 };
    build_raw(out, flags, payload)
}

/// The fragments of the datagram [`build`] would make, none longer than `mtu` (at least 28),
/// in order, cut as RFC 791 §3.2 does: what is left goes out whole once it fits. They carry
/// the identification of `out` and never its don't-fragment bit.
pub(crate) fn fragments(out: &Ipv4Out, payload: &[u8], mtu: u16) -> Vec<Vec<u8>> {
    let max_payload = usize::from(u16::MAX) - MIN_HEADER_LEN;
    let payload = payload.get(..payload.len().min(max_payload)).unwrap_or(&[]);
    // Every fragment but the last carries a multiple of 8 bytes.
    let last = usize::from(mtu).saturating_sub(MIN_HEADER_LEN).max(8);
    let room = last & !7;
    let mut pieces = Vec::with_capacity(payload.len() / room + 1);
    let mut rest = payload;
    let mut offset = 0u16;
    while rest.len() > last {
        let (piece, after) = rest.split_at(room);
        pieces.push(build_raw(out, u16::from(FLAG_MF) << 13 | offset, piece));
        offset = offset.saturating_add(u16::try_from(room / 8).unwrap_or(u16::MAX));
        rest = after;
    }
    pieces.push(build_raw(out, offset, rest));
    pieces
}

fn build_raw(out: &Ipv4Out, flags_fragment: u16, payload: &[u8]) -> Vec<u8> {
    let max_payload = usize::from(u16::MAX) - MIN_HEADER_LEN;
    let payload = payload.get(..payload.len().min(max_payload)).unwrap_or(&[]);
    let total = MIN_HEADER_LEN + payload.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.push(0x45);
    pkt.push(out.tos);
    pkt.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    pkt.extend_from_slice(&out.id.to_be_bytes());
    pkt.extend_from_slice(&flags_fragment.to_be_bytes());
    pkt.push(out.ttl);
    pkt.push(out.protocol);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&out.src.octets());
    pkt.extend_from_slice(&out.dst.octets());
    let csum = checksum::checksum(&pkt[..MIN_HEADER_LEN]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Checks an options area the way Linux does before it uses a received datagram
/// (`ip_options_compile`, on a system with no CIPSO domain configured): `Ok` says whether it
/// asks for a source route, `Err` gives the offset inside the area of the byte that makes it
/// unusable.
pub fn check_options(options: &[u8]) -> Result<bool, usize> {
    check_options_routed(options).map_err(|(at, _)| at)
}

/// [`check_options`], with a refusal also saying whether a source route was accepted before
/// the refused option: the error about it would have to travel back along that route.
pub(crate) fn check_options_routed(options: &[u8]) -> Result<bool, (usize, bool)> {
    let (mut at, mut source_route) = (0usize, false);
    let (mut record_route, mut timestamp) = (false, false);
    while let Some(&kind) = options.get(at) {
        match kind {
            0 => break,
            1 => {
                at += 1;
                continue;
            }
            _ => {}
        }
        let left = options.len() - at;
        let length = usize::from(options.get(at + 1).copied().unwrap_or(0));
        if left < 2 || length < 2 || length > left {
            return Err((at, source_route));
        }
        let byte = |n: usize| options.get(at + n).map_or(0, |&b| usize::from(b));
        match kind {
            // Loose and strict source route.
            131 | 137 => {
                if length < 3 {
                    return Err((at + 1, source_route));
                }
                if byte(2) < 4 {
                    return Err((at + 2, source_route));
                }
                if source_route {
                    return Err((at, source_route));
                }
                source_route = true;
            }
            // Record route: the pointer must leave room for a whole entry, or none.
            7 => {
                if std::mem::replace(&mut record_route, true) {
                    return Err((at, source_route));
                }
                if length < 3 {
                    return Err((at + 1, source_route));
                }
                let pointer = byte(2);
                if pointer < 4 || (pointer <= length && pointer + 3 > length) {
                    return Err((at + 2, source_route));
                }
            }
            // Time stamp.
            68 => {
                if std::mem::replace(&mut timestamp, true) {
                    return Err((at, source_route));
                }
                if length < 4 {
                    return Err((at + 1, source_route));
                }
                let pointer = byte(2);
                if pointer < 5 {
                    return Err((at + 2, source_route));
                }
                // With addresses (flags 1 and 3) an entry is 8 bytes.
                let flags = byte(3) & 0x0f;
                if pointer <= length {
                    let entry = if flags == 1 || flags == 3 { 8 } else { 4 };
                    if pointer + entry - 1 > length {
                        return Err((at + 2, source_route));
                    }
                } else if flags != 3 && byte(3) >> 4 == 15 {
                    // Full, and the count of those left out cannot grow.
                    return Err((at + 3, source_route));
                }
            }
            // CIPSO: no domain of interpretation is configured, so every label is refused.
            134 => return Err((at + if length < 8 { 1 } else { 2 }, source_route)),
            // Router alert.
            148 if length < 4 => return Err((at + 1, source_route)),
            _ => {}
        }
        at += length;
    }
    Ok(source_route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_refused_at_the_byte_linux_points_at() {
        // Time stamp: a full area whose count of addresses left out is already 15, a
        // pointer too close to the end for one entry, and one with addresses.
        assert_eq!(check_options(&[68, 8, 9, 0xf0, 0, 0, 0, 0]), Err(3));
        assert_eq!(check_options(&[68, 8, 9, 0xe0, 0, 0, 0, 0]), Ok(false));
        assert_eq!(check_options(&[68, 8, 9, 0xf3, 0, 0, 0, 0]), Ok(false));
        assert_eq!(check_options(&[68, 8, 7, 0, 0, 0, 0, 0]), Err(2));
        assert_eq!(check_options(&[68, 8, 5, 1, 0, 0, 0, 0]), Err(2));
        assert_eq!(check_options(&[68, 8, 5, 5, 0, 0, 0, 0]), Ok(false));
        assert_eq!(check_options(&[68, 3, 5, 0]), Err(1));
        // CIPSO with no domain configured.
        assert_eq!(check_options(&[134, 6, 0, 0, 0, 1, 0, 0]), Err(1));
        assert_eq!(check_options(&[134, 10, 0, 0, 0, 1, 1, 4, 0, 1]), Err(2));
        // A stream identifier is ignored.
        assert_eq!(check_options(&[136, 4, 0, 1]), Ok(false));
    }

    #[test]
    fn build_then_parse_round_trips() {
        let out = Ipv4Out {
            tos: 0x10,
            id: 0x1234,
            df: true,
            ttl: 64,
            protocol: proto::UDP,
            src: Ipv4Addr::new(192, 0, 2, 1),
            dst: Ipv4Addr::new(198, 51, 100, 2),
        };
        let pkt = build(&out, b"hello");
        let p = parse(&pkt).expect("parse");
        assert!(p.checksum_ok());
        assert_eq!(p.header.id, 0x1234);
        assert!(p.header.df());
        assert!(!p.header.is_fragment());
        assert_eq!(p.payload, b"hello");
        assert_eq!(p.header.total_length, 25);
    }

    #[test]
    fn fragments_cover_the_payload_in_multiples_of_eight() {
        let out = Ipv4Out {
            tos: 0,
            id: 7,
            df: true,
            ttl: 64,
            protocol: proto::UDP,
            src: Ipv4Addr::new(192, 0, 2, 1),
            dst: Ipv4Addr::new(198, 51, 100, 2),
        };
        let payload: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        for mtu in [28u16, 68, 576, 1000, 1500, 2019, 2020] {
            let pieces = fragments(&out, &payload, mtu);
            let mut whole = Vec::new();
            for (i, piece) in pieces.iter().enumerate() {
                assert!(piece.len() <= usize::from(mtu.max(28)), "mtu {mtu}");
                let p = parse(piece).expect("parse");
                assert!(p.checksum_ok() && !p.header.df() && p.header.id == 7);
                assert_eq!(usize::from(p.header.frag_offset) * 8, whole.len());
                assert_eq!(p.header.flags & 1 != 0, i + 1 < pieces.len(), "mtu {mtu}");
                whole.extend_from_slice(p.payload);
            }
            assert_eq!(whole, payload, "mtu {mtu}");
        }
        // Linux 7.2 was seen to do the same: the last fragment fills the MTU.
        for (mtu, len, sizes) in [
            (552u16, 532usize, &[532usize][..]),
            (552, 533, &[528, 5]),
            (552, 1060, &[528, 532]),
            (552, 1061, &[528, 528, 5]),
            (1003, 983, &[983]),
            (1003, 1959, &[976, 983]),
            (1003, 1960, &[976, 976, 8]),
            (1500, 1480, &[1480]),
            (1500, 2960, &[1480, 1480]),
        ] {
            let got: Vec<usize> = fragments(&out, &payload.repeat(2)[..len], mtu)
                .iter()
                .map(|p| p.len() - 20)
                .collect();
            assert_eq!(got, sizes, "mtu {mtu}, {len} bytes");
        }
        // The longest datagram there is.
        let pieces = fragments(&out, &vec![7; 70_000], 68);
        let last = parse(pieces.last().expect("some")).expect("parse");
        let end = usize::from(last.header.frag_offset) * 8 + last.payload.len();
        assert_eq!((end, last.header.flags & 1), (65_515, 0));
    }

    #[test]
    fn options_are_checked_as_linux_checks_them() {
        // As captured: profiles/tcpip/linux-6.18, ipopt4/*. The pointer counts from the
        // start of the header, twenty bytes before the options.
        for (options, want) in [
            (&[131, 7, 4, 10, 1, 2, 3, 0][..], Ok(true)),
            (&[137, 7, 8, 10, 1, 2, 3, 0], Ok(true)),
            (&[1, 1, 1, 1], Ok(false)),
            (&[0x5e, 4, 0, 0, 1, 1, 1, 1], Ok(false)),
            (&[7, 2, 4, 0, 0, 0, 0, 0], Err(1)),
            (&[148, 1, 0, 0, 0, 0, 0, 0], Err(0)),
            (&[68, 15, 5, 0, 0, 0, 0, 0], Err(0)),
            (&[7, 7, 1, 0, 0, 0, 0, 0], Err(2)),
            (&[68, 3, 5, 0, 0, 0, 0, 0], Err(1)),
            (&[148, 3, 0, 0, 0, 0, 0, 0], Err(1)),
            // Cut off after the kind, and the end of the list.
            (&[1, 1, 1, 7], Err(3)),
            (&[0, 7, 0, 0], Ok(false)),
        ] {
            assert_eq!(check_options(options), want, "{options:?}");
        }
    }

    #[test]
    fn rejects_short_and_inconsistent_headers() {
        assert_eq!(parse(&[0x45; 10]).unwrap_err(), WireError::Truncated);
        let mut pkt = build(
            &Ipv4Out {
                tos: 0,
                id: 1,
                df: false,
                ttl: 1,
                protocol: 6,
                src: Ipv4Addr::LOCALHOST,
                dst: Ipv4Addr::LOCALHOST,
            },
            &[],
        );
        pkt[0] = 0x44;
        assert_eq!(parse(&pkt).unwrap_err(), WireError::BadHeaderLength);
        pkt[0] = 0x65;
        assert_eq!(parse(&pkt).unwrap_err(), WireError::BadVersion(6));
    }
}
