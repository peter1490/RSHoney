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
    let max_payload = usize::from(u16::MAX) - MIN_HEADER_LEN;
    let payload = payload.get(..payload.len().min(max_payload)).unwrap_or(&[]);
    let total = MIN_HEADER_LEN + payload.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.push(0x45);
    pkt.push(out.tos);
    pkt.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    pkt.extend_from_slice(&out.id.to_be_bytes());
    let flags: u16 = if out.df { u16::from(FLAG_DF) << 13 } else { 0 };
    pkt.extend_from_slice(&flags.to_be_bytes());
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

#[cfg(test)]
mod tests {
    use super::*;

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
