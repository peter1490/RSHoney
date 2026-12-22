//! What travels inside the tunnel, and the control envelope.
//!
//! # Data packets travel bare
//!
//! An attacker packet whose IP length field matches its captured length crosses the tunnel as
//! the WireGuard plaintext, byte for byte, with **zero bytes of framing**. The two pieces of
//! metadata an inner frame could carry are not worth their cost:
//!
//! * *sensor id* — the hub already knows which sensor sent a datagram: each sensor has its own
//!   WireGuard key, and the key authenticates every packet;
//! * *sensor receive time* — the farm stamps packets on arrival; the difference is the one-way
//!   tunnel delay, which the heartbeat lets the farm estimate (it carries the sensor clock).
//!
//! Every byte of framing would come out of the 1 500-byte inner budget the emulated product's
//! segment size depends on, so none is spent on data packets.
//!
//! # The control envelope
//!
//! WireGuard implementations (boringtun included) trim a decrypted packet to its IP length
//! field and refuse one whose length field exceeds the bytes present. Anything that must not
//! be trimmed, and every control message, is therefore carried in an *envelope* that is
//! itself a well-formed IPv6 packet:
//!
//! ```text
//! IPv6 header (40 bytes)
//!   version 6, traffic class 0, flow label 0
//!   payload length  = length of the envelope body
//!   next header     = 253 (RFC 3692, experimentation and testing)
//!   hop limit       = 0   (never forwardable, even if it leaked)
//!   source          = 100::1 (sensor) or 100::2 (hub)
//!   destination     = 100::2 (hub)    or 100::1 (sensor)
//! body
//!   version (1 byte, = 1) | kind (1 byte) | kind-specific bytes
//! ```
//!
//! `100::/64` is the IPv6 discard-only prefix (RFC 6666): no decoy may lie in it (the decoy
//! set refuses it) and a sensor never forwards a captured packet whose source lies in it, so
//! an attacker cannot make a captured packet look like control traffic.
//!
//! The envelope costs 42 bytes and is used only for malformed-length packets (rare), path
//! probes and heartbeats.

use std::net::Ipv6Addr;

use ipnet::Ipv6Net;

use crate::packet::{IPV6_HEADER, PacketInfo, classify};

/// Next-header value of control envelopes (RFC 3692).
pub const CONTROL_NEXT_HEADER: u8 = 253;
/// Envelope body format version.
pub const CONTROL_VERSION: u8 = 1;
/// Bytes an envelope adds around its body: IPv6 header, version, kind.
pub const ENVELOPE_OVERHEAD: usize = IPV6_HEADER + 2;
/// Largest envelope body (the IPv6 payload length is 16 bits).
pub const MAX_ENVELOPE_PAYLOAD: usize = u16::MAX as usize;

/// `100::/64`, the RFC 6666 discard-only prefix used for control addresses.
pub fn control_prefix() -> Ipv6Net {
    // A constant, valid prefix: construction cannot fail; the fallback is never taken.
    Ipv6Net::new(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64).unwrap_or_default()
}

/// Control address of the sensor end.
pub const SENSOR_CONTROL_ADDR: Ipv6Addr = Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1);
/// Control address of the hub end.
pub const HUB_CONTROL_ADDR: Ipv6Addr = Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 2);

/// Which end produced a control message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Sensor,
    Hub,
}

impl Origin {
    fn addrs(self) -> (Ipv6Addr, Ipv6Addr) {
        match self {
            Origin::Sensor => (SENSOR_CONTROL_ADDR, HUB_CONTROL_ADDR),
            Origin::Hub => (HUB_CONTROL_ADDR, SENSOR_CONTROL_ADDR),
        }
    }
}

/// Envelope kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Sensor health counters (JSON body), sensor → hub.
    Heartbeat = 1,
    /// A packet carried losslessly (its length field disagrees with its length).
    Wrapped = 2,
    /// Path-capacity probe, sensor → hub: id (u32 BE), requested reply length (u16 BE), padding.
    ProbeRequest = 3,
    /// Path-capacity probe reply, hub → sensor: id (u32 BE), length received (u16 BE), padding.
    ProbeReply = 4,
    /// Heartbeat acknowledgement, hub → sensor: sequence number (u64 BE). Gives the sensor a
    /// positive liveness signal from each node.
    HeartbeatAck = 5,
    /// The sensor's datagrams now arrive from another address (a roam, a NAT rebinding),
    /// hub → sensor, empty body: the path the sensor probed may not be the path in use.
    PathChanged = 6,
}

impl Kind {
    fn from_u8(v: u8) -> Option<Kind> {
        match v {
            1 => Some(Kind::Heartbeat),
            2 => Some(Kind::Wrapped),
            3 => Some(Kind::ProbeRequest),
            4 => Some(Kind::ProbeReply),
            5 => Some(Kind::HeartbeatAck),
            6 => Some(Kind::PathChanged),
            _ => None,
        }
    }
}

/// A decoded control message, borrowing from the decrypted packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control<'a> {
    Heartbeat(&'a [u8]),
    Wrapped(&'a [u8]),
    ProbeRequest {
        id: u32,
        reply_len: u16,
        total_len: usize,
    },
    ProbeReply {
        id: u32,
        received_len: u16,
        total_len: usize,
    },
    HeartbeatAck {
        seq: u64,
    },
    PathChanged,
    /// An envelope of a version or kind this build does not know.
    Unknown {
        version: u8,
        kind: u8,
    },
}

/// Errors building an envelope.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("envelope body of {0} bytes exceeds the 65 535-byte IPv6 payload limit")]
    TooLarge(usize),
    #[error("probe length {0} is below the minimum envelope size")]
    ProbeTooSmall(usize),
}

/// Writes an envelope with `kind` and `body` into `out` (cleared first).
pub fn encode(
    origin: Origin,
    kind: Kind,
    body: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let payload_len = body
        .len()
        .checked_add(2)
        .filter(|l| *l <= MAX_ENVELOPE_PAYLOAD)
        .ok_or(FrameError::TooLarge(body.len()))?;
    let plen = u16::try_from(payload_len).map_err(|_| FrameError::TooLarge(body.len()))?;
    let (src, dst) = origin.addrs();
    out.clear();
    out.reserve(IPV6_HEADER + payload_len);
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&plen.to_be_bytes());
    out.push(CONTROL_NEXT_HEADER);
    out.push(0);
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.push(CONTROL_VERSION);
    out.push(kind as u8);
    out.extend_from_slice(body);
    Ok(())
}

/// Builds a probe envelope (request or reply) of exactly `total_len` bytes.
pub fn encode_probe(
    origin: Origin,
    kind: Kind,
    id: u32,
    len_field: u16,
    total_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let min = ENVELOPE_OVERHEAD + 6;
    if total_len < min {
        return Err(FrameError::ProbeTooSmall(total_len));
    }
    let mut body = Vec::with_capacity(total_len - ENVELOPE_OVERHEAD);
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&len_field.to_be_bytes());
    body.resize(total_len - ENVELOPE_OVERHEAD, 0);
    encode(origin, kind, &body, out)
}

/// Decodes `packet` if it is a control envelope from `expected` (the other end). Returns
/// `None` for a data packet. Never panics.
pub fn decode(packet: &[u8], expected: Origin) -> Option<Control<'_>> {
    if packet.len() < IPV6_HEADER || packet.first()? >> 4 != 6 {
        return None;
    }
    if *packet.get(6)? != CONTROL_NEXT_HEADER || *packet.get(7)? != 0 {
        return None;
    }
    let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    let (want_src, want_dst) = expected.addrs();
    if Ipv6Addr::from(src) != want_src || Ipv6Addr::from(dst) != want_dst {
        return None;
    }
    let plen = usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
    let body = packet.get(IPV6_HEADER..IPV6_HEADER.checked_add(plen)?)?;
    let version = *body.first()?;
    let kind = *body.get(1)?;
    let rest = body.get(2..)?;
    if version != CONTROL_VERSION {
        return Some(Control::Unknown { version, kind });
    }
    let total_len = packet.len();
    Some(match Kind::from_u8(kind) {
        Some(Kind::Heartbeat) => Control::Heartbeat(rest),
        Some(Kind::Wrapped) => Control::Wrapped(rest),
        Some(Kind::ProbeRequest) => {
            let id = u32::from_be_bytes(rest.get(0..4)?.try_into().ok()?);
            let reply_len = u16::from_be_bytes(rest.get(4..6)?.try_into().ok()?);
            Control::ProbeRequest {
                id,
                reply_len,
                total_len,
            }
        }
        Some(Kind::ProbeReply) => {
            let id = u32::from_be_bytes(rest.get(0..4)?.try_into().ok()?);
            let received_len = u16::from_be_bytes(rest.get(4..6)?.try_into().ok()?);
            Control::ProbeReply {
                id,
                received_len,
                total_len,
            }
        }
        Some(Kind::PathChanged) => Control::PathChanged,
        Some(Kind::HeartbeatAck) => Control::HeartbeatAck {
            seq: u64::from_be_bytes(rest.get(0..8)?.try_into().ok()?),
        },
        None => Control::Unknown { version, kind },
    })
}

/// True when `packet` must travel in a [`Kind::Wrapped`] envelope rather than bare: its
/// version nibble is not 4 or 6, it is shorter than a fixed header, or its length field does
/// not equal its length (the tunnel would trim or refuse it).
pub fn needs_wrap(packet: &[u8]) -> bool {
    match classify(packet) {
        Ok(info) => !wire_safe(&info),
        Err(_) => true,
    }
}

/// True when a readable packet survives the tunnel bare.
pub fn wire_safe(info: &PacketInfo) -> bool {
    info.length_consistent()
}

/// Puts `packet` into `out`: bare when it is wire-safe, else wrapped. Returns true when it
/// was wrapped.
pub fn frame_packet(origin: Origin, packet: &[u8], out: &mut Vec<u8>) -> Result<bool, FrameError> {
    if needs_wrap(packet) {
        encode(origin, Kind::Wrapped, packet, out)?;
        Ok(true)
    } else {
        out.clear();
        out.extend_from_slice(packet);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::testpkt::v4;

    #[test]
    fn envelope_round_trip() {
        let mut out = Vec::new();
        encode(Origin::Sensor, Kind::Heartbeat, b"{\"v\":1}", &mut out).expect("encodes");
        assert_eq!(out.len(), ENVELOPE_OVERHEAD + 7);
        // The envelope is itself a consistent IPv6 packet, so the tunnel carries it intact.
        assert!(!needs_wrap(&out));
        assert_eq!(
            decode(&out, Origin::Sensor),
            Some(Control::Heartbeat(b"{\"v\":1}"))
        );
        // Wrong direction is not control.
        assert_eq!(decode(&out, Origin::Hub), None);
    }

    #[test]
    fn probe_sizes_are_exact() {
        let mut out = Vec::new();
        encode_probe(Origin::Sensor, Kind::ProbeRequest, 7, 1500, 1500, &mut out).expect("ok");
        assert_eq!(out.len(), 1500);
        assert_eq!(
            decode(&out, Origin::Sensor),
            Some(Control::ProbeRequest {
                id: 7,
                reply_len: 1500,
                total_len: 1500
            })
        );
        assert!(encode_probe(Origin::Hub, Kind::ProbeReply, 1, 0, 10, &mut out).is_err());
    }

    #[test]
    fn data_packets_are_not_control() {
        let p = v4([203, 0, 113, 1], [198, 51, 100, 1], 6, 64, 1, 0, &[0u8; 20]);
        assert_eq!(decode(&p, Origin::Hub), None);
        assert_eq!(decode(&p, Origin::Sensor), None);
        // A spoofed envelope sent to a decoy is not control: destination is not 100::2.
        let mut fake = Vec::new();
        encode(Origin::Sensor, Kind::Heartbeat, b"x", &mut fake).expect("ok");
        fake[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().expect("ip").octets());
        assert_eq!(decode(&fake, Origin::Sensor), None);
    }

    #[test]
    fn wrapping_rule() {
        let good = v4([203, 0, 113, 1], [198, 51, 100, 1], 17, 64, 1, 0, &[0u8; 8]);
        let mut out = Vec::new();
        assert!(!frame_packet(Origin::Sensor, &good, &mut out).expect("ok"));
        assert_eq!(out, good);
        let mut trailing = good.clone();
        trailing.push(0xaa);
        assert!(frame_packet(Origin::Sensor, &trailing, &mut out).expect("ok"));
        assert_eq!(
            decode(&out, Origin::Sensor),
            Some(Control::Wrapped(&trailing[..]))
        );
        let mut truncated = good.clone();
        truncated.truncate(24);
        assert!(needs_wrap(&truncated));
        assert!(needs_wrap(&[0x45]));
    }

    #[test]
    fn decode_never_panics_on_short_or_lying_lengths() {
        let mut out = Vec::new();
        encode(Origin::Hub, Kind::ProbeReply, &[0, 0], &mut out).expect("ok");
        // Too short for the probe fields.
        assert_eq!(decode(&out, Origin::Hub), None);
        // Payload length larger than the buffer.
        out[4] = 0xff;
        assert_eq!(decode(&out, Origin::Hub), None);
        for n in 0..out.len() {
            let _ = decode(&out[..n], Origin::Hub);
        }
    }
}
