//! IPv6 fixed-header parsing (RFC 8200).
//!
//! The stack does not serve IPv6 yet: packets are parsed so that they can be reported and
//! dropped, and so that the address-family-neutral parts of the stack (pseudo-header checksum,
//! connection keys, persona classes) are already exercised with [`std::net::IpAddr`].

use std::net::Ipv6Addr;

use super::WireError;

/// Fixed header length.
pub const HEADER_LEN: usize = 40;

/// A parsed IPv6 packet (fixed header only; extension headers are not walked).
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
    })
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
