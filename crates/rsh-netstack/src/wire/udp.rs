//! UDP header parsing and building (RFC 768).

use std::net::IpAddr;

use super::{WireError, checksum, ipv4::proto};

/// UDP header length.
pub const HEADER_LEN: usize = 8;

/// A parsed UDP datagram.
#[derive(Clone, Debug)]
pub struct UdpDatagram<'a> {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Length field as received.
    pub length: u16,
    /// Checksum as received (0 means "none" over IPv4).
    pub checksum: u16,
    /// Payload, delimited by the length field when it is consistent, else by the buffer.
    pub payload: &'a [u8],
    /// True when the length field disagreed with the IP payload length.
    pub length_mismatch: bool,
}

/// Parses a UDP datagram.
pub fn parse(buf: &[u8]) -> Result<UdpDatagram<'_>, WireError> {
    let h = buf.get(..HEADER_LEN).ok_or(WireError::Truncated)?;
    let length = u16::from_be_bytes([h[4], h[5]]);
    let declared = usize::from(length);
    let (payload, mismatch) = if declared >= HEADER_LEN && declared <= buf.len() {
        (
            buf.get(HEADER_LEN..declared).unwrap_or(&[]),
            declared != buf.len(),
        )
    } else {
        (buf.get(HEADER_LEN..).unwrap_or(&[]), true)
    };
    Ok(UdpDatagram {
        src_port: u16::from_be_bytes([h[0], h[1]]),
        dst_port: u16::from_be_bytes([h[2], h[3]]),
        length,
        checksum: u16::from_be_bytes([h[6], h[7]]),
        payload,
        length_mismatch: mismatch,
    })
}

/// The part of an IP payload `buf` that a datagram covers by its length field, which is what a
/// receiver checksums and delivers. `None` when the field is below the header length or past
/// the payload, and the datagram is to be dropped. Over IPv6 a zero stands for the whole
/// payload (RFC 2675).
pub fn covered(src: IpAddr, buf: &[u8]) -> Option<&[u8]> {
    let field = buf.get(4..6)?;
    let mut length = usize::from(u16::from_be_bytes([field[0], field[1]]));
    if length == 0 && src.is_ipv6() {
        length = buf.len();
    }
    if length < HEADER_LEN {
        return None;
    }
    buf.get(..length)
}

/// True when the checksum verifies, or is absent (zero) over IPv4.
pub fn checksum_ok(src: IpAddr, dst: IpAddr, datagram: &[u8]) -> bool {
    let csum = datagram
        .get(6..8)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .unwrap_or(0);
    if csum == 0 && src.is_ipv4() {
        return true;
    }
    checksum::transport_checksum_ok(src, dst, proto::UDP, datagram)
}

/// Builds a UDP datagram with a correct checksum.
pub fn build(src_port: u16, dst_port: u16, payload: &[u8], src: IpAddr, dst: IpAddr) -> Vec<u8> {
    let max_payload = usize::from(u16::MAX) - HEADER_LEN - 40;
    let payload = payload.get(..payload.len().min(max_payload)).unwrap_or(&[]);
    let len = HEADER_LEN + payload.len();
    let mut d = Vec::with_capacity(len);
    d.extend_from_slice(&src_port.to_be_bytes());
    d.extend_from_slice(&dst_port.to_be_bytes());
    d.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    let mut csum = checksum::transport_checksum(src, dst, proto::UDP, &d);
    if csum == 0 {
        csum = 0xffff;
    }
    d[6..8].copy_from_slice(&csum.to_be_bytes());
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn round_trip() {
        let s = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let t = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
        let d = build(53, 4000, b"abc", s, t);
        assert!(checksum_ok(s, t, &d));
        let p = parse(&d).expect("parse");
        assert_eq!(p.payload, b"abc");
        assert!(!p.length_mismatch);
    }

    #[test]
    fn the_length_field_says_what_is_covered() {
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let v6 = IpAddr::V6("fd00::1".parse().expect("address"));
        let mut d = build(1, 2, b"0123456789", v4, v4);
        assert_eq!(covered(v4, &d).map(<[u8]>::len), Some(18));
        for (length, want) in [(12u16, Some(12)), (8, Some(8)), (7, None), (19, None)] {
            d[4..6].copy_from_slice(&length.to_be_bytes());
            assert_eq!(covered(v4, &d).map(<[u8]>::len), want, "length {length}");
            assert_eq!(covered(v6, &d).map(<[u8]>::len), want, "length {length}");
        }
        // Zero is no length over IPv4, and the whole payload over IPv6.
        d[4..6].copy_from_slice(&[0, 0]);
        assert_eq!(covered(v4, &d), None);
        assert_eq!(covered(v6, &d).map(<[u8]>::len), Some(18));
        assert_eq!(covered(v4, &d[..5]), None);
    }
}
