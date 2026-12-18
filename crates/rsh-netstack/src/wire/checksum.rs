//! The Internet checksum (RFC 1071) and transport pseudo-headers.

use std::net::IpAddr;

/// Adds `data` to a running one's-complement sum. Odd trailing bytes are padded with zero.
pub fn accumulate(mut sum: u64, data: &[u8]) -> u64 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum = sum.wrapping_add(u64::from(u16::from_be_bytes([pair[0], pair[1]])));
    }
    if let [last] = chunks.remainder() {
        sum = sum.wrapping_add(u64::from(u16::from_be_bytes([*last, 0])));
    }
    sum
}

/// Folds a running sum to 16 bits.
pub fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    // The loop leaves at most 16 significant bits.
    u16::try_from(sum).unwrap_or(0xffff)
}

/// The Internet checksum of `data`.
pub fn checksum(data: &[u8]) -> u16 {
    !fold(accumulate(0, data))
}

/// Running sum of the transport pseudo-header for `src`, `dst`, `protocol` and `length`.
///
/// Mixed address families yield the IPv4 form for the IPv4 side only; callers never mix them.
pub fn pseudo_header(src: IpAddr, dst: IpAddr, protocol: u8, length: u32) -> u64 {
    let mut sum = 0u64;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = accumulate(sum, &s.octets());
            sum = accumulate(sum, &d.octets());
            sum = sum.wrapping_add(u64::from(protocol));
            sum = sum.wrapping_add(u64::from(length));
        }
        (s, d) => {
            sum = accumulate(sum, &ip_octets16(s));
            sum = accumulate(sum, &ip_octets16(d));
            sum = accumulate(sum, &length.to_be_bytes());
            sum = sum.wrapping_add(u64::from(protocol));
        }
    }
    sum
}

/// Checksum of a transport segment (TCP, UDP) including its pseudo-header.
pub fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let len = u32::try_from(segment.len()).unwrap_or(u32::MAX);
    !fold(accumulate(pseudo_header(src, dst, protocol, len), segment))
}

/// True when `segment` (with its checksum field in place) verifies against the pseudo-header.
pub fn transport_checksum_ok(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> bool {
    let len = u32::try_from(segment.len()).unwrap_or(u32::MAX);
    fold(accumulate(pseudo_header(src, dst, protocol, len), segment)) == 0xffff
}

fn ip_octets16(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // Example from RFC 1071 §3: sum of 0001 f203 f4f5 f6f7 = 0xddf2 (before complement).
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(accumulate(0, &data)), 0xddf2);
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn odd_length_is_padded() {
        assert_eq!(fold(accumulate(0, &[0xab])), 0xab00);
    }
}
