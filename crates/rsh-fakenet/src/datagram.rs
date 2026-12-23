//! Framing of UDP datagrams relayed by a twin gateway over one TCP stream.
//!
//! A gateway listener with `datagrams: true` expects, after the PROXY header, the four bytes
//! [`MAGIC`] and then frames in both directions. A frame is a two-byte big-endian length
//! followed by that many bytes:
//!
//! ```text
//! type      1 byte   1 = datagram
//! family    1 byte   4 or 6
//! port      2 bytes  the twin's port
//! rport     2 bytes  the remote port
//! remote    4 or 16  the remote address
//! payload   the rest
//! ```
//!
//! From the gateway the frame is a datagram the twin sent from `port` to `remote:rport`; to the
//! gateway it is an answer from `remote:rport` for the twin's `port`. The same framing is
//! written by the relay of `rsh-twin` (`udp_relay`); the two are kept equal by a test vector
//! present in both crates.
//!
//! The parser is sans-IO, bounded and never panics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Starts the stream, after the PROXY header.
pub const MAGIC: [u8; 4] = *b"RUD1";

const TYPE_DATAGRAM: u8 = 1;
/// Bytes of a frame body before the address.
const FIXED: usize = 6;

/// One relayed datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// The twin's port.
    pub port: u16,
    /// The other end: the original destination, or the source of an answer.
    pub remote: SocketAddr,
    pub payload: Vec<u8>,
}

/// Result of feeding bytes to [`parse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameParse {
    /// A complete frame occupying the first `consumed` bytes.
    Complete { datagram: Datagram, consumed: usize },
    /// The bytes so far are a valid prefix.
    NeedMore,
    /// The stream is not this framing; it cannot be resynchronised.
    Invalid(&'static str),
}

/// Encodes one frame. `None` when it does not fit the two-byte length.
pub fn encode(port: u16, remote: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let (family, address): (u8, Vec<u8>) = match remote.ip() {
        IpAddr::V4(a) => (4, a.octets().to_vec()),
        IpAddr::V6(a) => (6, a.octets().to_vec()),
    };
    let body = FIXED
        .checked_add(address.len())?
        .checked_add(payload.len())?;
    let length = u16::try_from(body).ok()?;
    let mut out = Vec::with_capacity(body.saturating_add(2));
    out.extend_from_slice(&length.to_be_bytes());
    out.push(TYPE_DATAGRAM);
    out.push(family);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&remote.port().to_be_bytes());
    out.extend_from_slice(&address);
    out.extend_from_slice(payload);
    Some(out)
}

/// Parses the frame at the start of `buf`. A payload over `max_payload` bytes is invalid, and
/// is refused as soon as the length says so.
pub fn parse(buf: &[u8], max_payload: usize) -> FrameParse {
    let Some(length) = buf.get(..2).and_then(|b| <[u8; 2]>::try_from(b).ok()) else {
        return FrameParse::NeedMore;
    };
    let length = usize::from(u16::from_be_bytes(length));
    let Some(&kind) = buf.get(2) else {
        return FrameParse::NeedMore;
    };
    if kind != TYPE_DATAGRAM {
        return FrameParse::Invalid("unknown frame type");
    }
    let Some(&family) = buf.get(3) else {
        return FrameParse::NeedMore;
    };
    let address = match family {
        4 => 4,
        6 => 16,
        _ => return FrameParse::Invalid("unknown address family"),
    };
    let header = FIXED.saturating_add(address);
    let Some(payload) = length.checked_sub(header) else {
        return FrameParse::Invalid("frame shorter than its header");
    };
    if payload > max_payload {
        return FrameParse::Invalid("datagram over the size limit");
    }
    let consumed = length.saturating_add(2);
    let Some(body) = buf.get(2..consumed) else {
        return FrameParse::NeedMore;
    };
    let (Some(ports), Some(remote), Some(payload)) = (
        body.get(2..FIXED).and_then(|b| <[u8; 4]>::try_from(b).ok()),
        body.get(FIXED..header),
        body.get(header..),
    ) else {
        return FrameParse::Invalid("frame shorter than its header");
    };
    let remote = match <[u8; 4]>::try_from(remote) {
        Ok(v4) => IpAddr::V4(Ipv4Addr::from(v4)),
        Err(_) => match <[u8; 16]>::try_from(remote) {
            Ok(v6) => IpAddr::V6(Ipv6Addr::from(v6)),
            Err(_) => return FrameParse::Invalid("bad address"),
        },
    };
    let [p0, p1, r0, r1] = ports;
    FrameParse::Complete {
        datagram: Datagram {
            port: u16::from_be_bytes([p0, p1]),
            remote: SocketAddr::new(remote, u16::from_be_bytes([r0, r1])),
            payload: payload.to_vec(),
        },
        consumed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The same bytes are asserted in `rsh-twin` (`udp_relay`), which writes this framing.
    #[test]
    fn test_vector_shared_with_the_relay() {
        let bytes = [
            0, 12, 1, 4, 0xc0, 0x01, 0, 123, 192, 0, 2, 7, b'h', b'i', //
        ];
        let remote: SocketAddr = "192.0.2.7:123".parse().unwrap();
        assert_eq!(encode(49153, remote, b"hi").unwrap(), bytes);
        assert_eq!(
            parse(&bytes, 2),
            FrameParse::Complete {
                datagram: Datagram {
                    port: 49153,
                    remote,
                    payload: b"hi".to_vec()
                },
                consumed: bytes.len()
            }
        );
        assert_eq!(
            parse(&bytes, 1),
            FrameParse::Invalid("datagram over the size limit")
        );
    }

    #[test]
    fn refuses_what_is_not_a_frame() {
        for (bytes, why) in [
            (vec![0, 10, 2], "unknown frame type"),
            (vec![0, 10, 1, 5], "unknown address family"),
            (vec![0, 9, 1, 4], "frame shorter than its header"),
            (vec![0, 21, 1, 6], "frame shorter than its header"),
        ] {
            assert_eq!(parse(&bytes, 100), FrameParse::Invalid(why), "{bytes:?}");
        }
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\n", 100),
            FrameParse::Invalid("unknown frame type")
        );
        assert_eq!(parse(&[], 100), FrameParse::NeedMore);
        // Too big to encode.
        let remote: SocketAddr = "192.0.2.7:1".parse().unwrap();
        assert!(encode(1, remote, &vec![0; 65_526]).is_none());
        assert!(encode(1, remote, &vec![0; 65_525]).is_some());
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..300),
                                       max in 0usize..300) {
            if let FrameParse::Complete { datagram, consumed } = parse(&data, max) {
                prop_assert!(consumed <= data.len());
                prop_assert!(datagram.payload.len() <= max);
            }
        }

        #[test]
        fn round_trips(port: u16, rport: u16, v6: bool, a: [u8; 16],
                       payload in proptest::collection::vec(any::<u8>(), 0..2000),
                       cut in 0usize..2000) {
            let ip = if v6 {
                IpAddr::from(a)
            } else {
                IpAddr::from([a[0], a[1], a[2], a[3]])
            };
            let remote = SocketAddr::new(ip, rport);
            let bytes = encode(port, remote, &payload).unwrap();
            prop_assert_eq!(
                parse(&bytes, payload.len()),
                FrameParse::Complete {
                    datagram: Datagram { port, remote, payload: payload.clone() },
                    consumed: bytes.len()
                }
            );
            let cut = cut % bytes.len();
            prop_assert_eq!(parse(&bytes[..cut], payload.len()), FrameParse::NeedMore);
        }
    }
}
