//! TPKT framing (RFC 1006 / T.123): `03 00 LL LL` followed by `LLLL - 4` bytes.

use super::reader::{DecodeError, EncodeError};

/// TPKT version byte.
pub const VERSION: u8 = 3;
/// Size of the TPKT header.
pub const HEADER_LEN: usize = 4;
/// Largest TPKT packet (the length field is 16 bits).
pub const MAX_PACKET_LEN: usize = u16::MAX as usize;

/// Validates a TPKT header and returns the total packet length (header included).
pub fn parse_header(header: [u8; HEADER_LEN]) -> Result<usize, DecodeError> {
    let [version, _reserved, hi, lo] = header;
    if version != VERSION {
        return Err(DecodeError::Invalid {
            context: "tpkt version",
            offset: 0,
            detail: format!("0x{version:02x}"),
        });
    }
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if len < HEADER_LEN {
        return Err(DecodeError::Invalid {
            context: "tpkt length",
            offset: 2,
            detail: format!("{len} is shorter than the header"),
        });
    }
    Ok(len)
}

/// Wraps `payload` in a TPKT header.
pub fn encode(payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let total = payload
        .len()
        .checked_add(HEADER_LEN)
        .filter(|&n| n <= MAX_PACKET_LEN)
        .ok_or(EncodeError("tpkt packet"))?;
    let len = u16::try_from(total).map_err(|_| EncodeError("tpkt packet"))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[VERSION, 0]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let pkt = encode(&[0xaa; 8]).unwrap();
        assert_eq!(pkt.get(..4).unwrap(), &[3, 0, 0, 12]);
        assert_eq!(parse_header([3, 0, 0, 12]).unwrap(), 12);
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(parse_header([0x16, 3, 1, 0]).is_err());
        assert!(parse_header([3, 0, 0, 3]).is_err());
        assert!(encode(&vec![0; MAX_PACKET_LEN]).is_err());
    }
}
