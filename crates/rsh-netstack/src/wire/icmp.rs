//! ICMPv4 message parsing and building (RFC 792).

use super::{WireError, checksum};

/// ICMP header length (type, code, checksum, 4 bytes of "rest of header").
pub const HEADER_LEN: usize = 8;

/// ICMPv4 types the stack handles.
pub mod kind {
    /// Echo reply.
    pub const ECHO_REPLY: u8 = 0;
    /// Destination unreachable.
    pub const DEST_UNREACHABLE: u8 = 3;
    /// Echo request.
    pub const ECHO_REQUEST: u8 = 8;
    /// Time exceeded.
    pub const TIME_EXCEEDED: u8 = 11;
    /// Parameter problem.
    pub const PARAMETER_PROBLEM: u8 = 12;
    /// Timestamp request.
    pub const TIMESTAMP: u8 = 13;
    /// Timestamp reply.
    pub const TIMESTAMP_REPLY: u8 = 14;
    /// Address mask request.
    pub const ADDRESS_MASK: u8 = 17;
    /// Address mask reply.
    pub const ADDRESS_MASK_REPLY: u8 = 18;
}

/// Destination-unreachable codes.
pub mod unreach {
    /// Port unreachable.
    pub const PORT: u8 = 3;
    /// Communication administratively prohibited.
    pub const ADMIN_PROHIBITED: u8 = 13;
}

/// A parsed ICMP message.
#[derive(Clone, Debug)]
pub struct IcmpMessage<'a> {
    /// Type.
    pub kind: u8,
    /// Code.
    pub code: u8,
    /// Checksum as received.
    pub checksum: u16,
    /// The four bytes after the checksum (identifier and sequence for echo).
    pub rest: [u8; 4],
    /// Data after the 8-byte header.
    pub data: &'a [u8],
}

impl IcmpMessage<'_> {
    /// Identifier of an echo/timestamp/mask message.
    pub fn ident(&self) -> u16 {
        u16::from_be_bytes([self.rest[0], self.rest[1]])
    }

    /// Sequence number of an echo/timestamp/mask message.
    pub fn sequence(&self) -> u16 {
        u16::from_be_bytes([self.rest[2], self.rest[3]])
    }
}

/// Parses an ICMP message.
pub fn parse(buf: &[u8]) -> Result<IcmpMessage<'_>, WireError> {
    let h = buf.get(..HEADER_LEN).ok_or(WireError::Truncated)?;
    Ok(IcmpMessage {
        kind: h[0],
        code: h[1],
        checksum: u16::from_be_bytes([h[2], h[3]]),
        rest: [h[4], h[5], h[6], h[7]],
        data: buf.get(HEADER_LEN..).unwrap_or(&[]),
    })
}

/// True when the ICMP checksum over `buf` verifies.
pub fn checksum_ok(buf: &[u8]) -> bool {
    checksum::fold(checksum::accumulate(0, buf)) == 0xffff
}

/// Builds an ICMP message with a correct checksum.
pub fn build(kind: u8, code: u8, rest: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER_LEN + data.len());
    m.push(kind);
    m.push(code);
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&rest);
    m.extend_from_slice(data);
    let csum = checksum::checksum(&m);
    m[2..4].copy_from_slice(&csum.to_be_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let m = build(kind::ECHO_REQUEST, 9, [0x12, 0x34, 0x01, 0x27], &[0; 120]);
        assert!(checksum_ok(&m));
        let p = parse(&m).expect("parse");
        assert_eq!(p.ident(), 0x1234);
        assert_eq!(p.sequence(), 295);
        assert_eq!(p.code, 9);
        assert_eq!(p.data.len(), 120);
    }
}
