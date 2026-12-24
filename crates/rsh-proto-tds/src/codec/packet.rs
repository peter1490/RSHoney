//! Packet header, message reassembly and framing.
//!
//! A TDS message travels in one or more packets of at most the negotiated packet size. Each
//! packet starts with an eight-byte header; the last packet of a message has the
//! end-of-message status bit.

use serde::{Deserialize, Serialize};

/// Size of a packet header.
pub const HEADER_LEN: usize = 8;

/// Packet types.
pub mod ptype {
    /// SQL batch.
    pub const SQL_BATCH: u8 = 0x01;
    /// Login of protocol versions before 7.0.
    pub const PRE_TDS7_LOGIN: u8 = 0x02;
    /// Remote procedure call.
    pub const RPC: u8 = 0x03;
    /// Tabular result (every server response).
    pub const TABULAR_RESULT: u8 = 0x04;
    /// Attention (cancel).
    pub const ATTENTION: u8 = 0x06;
    /// Bulk load data.
    pub const BULK_LOAD: u8 = 0x07;
    /// Federated authentication token.
    pub const FEDAUTH_TOKEN: u8 = 0x08;
    /// Transaction manager request.
    pub const TRANSACTION_MANAGER: u8 = 0x0E;
    /// LOGIN7 record.
    pub const LOGIN7: u8 = 0x10;
    /// SSPI (integrated authentication) token.
    pub const SSPI: u8 = 0x11;
    /// Pre-login, and the TLS handshake carried inside the protocol.
    pub const PRELOGIN: u8 = 0x12;
}

/// Packet status bits.
pub mod status {
    /// Last packet of the message.
    pub const EOM: u8 = 0x01;
    /// The client asks the server to ignore this message.
    pub const IGNORE: u8 = 0x02;
    /// Reset the connection before processing the message.
    pub const RESET_CONNECTION: u8 = 0x08;
    /// Reset the connection but keep the transaction state.
    pub const RESET_CONNECTION_SKIP_TRAN: u8 = 0x10;
}

/// The eight-byte header in front of every packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketHeader {
    /// Packet type ([`ptype`]).
    pub ptype: u8,
    /// Status bits ([`status`]).
    pub status: u8,
    /// Length of the packet including the header (big-endian on the wire).
    pub length: u16,
    /// Server process identifier (big-endian on the wire).
    pub spid: u16,
    /// Packet sequence number.
    pub packet_id: u8,
    /// Unused window byte.
    pub window: u8,
}

impl PacketHeader {
    /// Parses a header from the first eight bytes of `b`.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let h = b.get(..HEADER_LEN)?;
        Some(Self {
            ptype: h[0],
            status: h[1],
            length: u16::from_be_bytes([h[2], h[3]]),
            spid: u16::from_be_bytes([h[4], h[5]]),
            packet_id: h[6],
            window: h[7],
        })
    }

    /// Encodes the header.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let l = self.length.to_be_bytes();
        let s = self.spid.to_be_bytes();
        [
            self.ptype,
            self.status,
            l[0],
            l[1],
            s[0],
            s[1],
            self.packet_id,
            self.window,
        ]
    }

    /// The end-of-message bit is set.
    pub fn is_eom(&self) -> bool {
        self.status & status::EOM != 0
    }

    /// Payload length announced by the header, if the length covers the header.
    pub fn payload_len(&self) -> Option<usize> {
        usize::from(self.length).checked_sub(HEADER_LEN)
    }
}

/// Splits `payload` into packets of at most `packet_size` bytes (header included).
///
/// Returns the bytes and the packet identifier to use for the next packet. An empty payload
/// still produces one header-only packet. `extra_status` bits are set on every packet.
pub fn frame(
    ptype: u8,
    extra_status: u8,
    payload: &[u8],
    packet_size: usize,
    spid: u16,
    first_id: u8,
) -> (Vec<u8>, u8) {
    let room = packet_size
        .clamp(HEADER_LEN + 1, usize::from(u16::MAX))
        .saturating_sub(HEADER_LEN);
    let mut out = Vec::with_capacity(payload.len() + HEADER_LEN * (payload.len() / room + 1));
    let mut id = first_id;
    let mut chunks = payload.chunks(room).peekable();
    if chunks.peek().is_none() {
        let h = PacketHeader {
            ptype,
            status: status::EOM | extra_status,
            length: HEADER_LEN as u16,
            spid,
            packet_id: id,
            window: 0,
        };
        out.extend_from_slice(&h.to_bytes());
        return (out, id.wrapping_add(1));
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        let h = PacketHeader {
            ptype,
            status: if last { status::EOM } else { 0 } | extra_status,
            // `room` is below u16::MAX - HEADER_LEN, so the sum fits.
            length: u16::try_from(chunk.len() + HEADER_LEN).unwrap_or(u16::MAX),
            spid,
            packet_id: id,
            window: 0,
        };
        out.extend_from_slice(&h.to_bytes());
        out.extend_from_slice(chunk);
        id = id.wrapping_add(1);
    }
    (out, id)
}

/// Gives every packet of a framed message the same identifier.
pub(crate) fn set_packet_ids(framed: &mut [u8], id: u8) {
    let mut at = 0;
    while let Some(h) = framed.get(at..).and_then(PacketHeader::parse) {
        if let Some(b) = framed.get_mut(at + 6) {
            *b = id;
        }
        at = at.saturating_add(usize::from(h.length).max(HEADER_LEN));
    }
}

/// A reassembled client message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Packet type shared by all its packets.
    pub ptype: u8,
    /// Status bits of the first packet (reset-connection flags live there).
    pub first_status: u8,
    /// Status bits of the last packet.
    pub last_status: u8,
    /// Concatenated payloads.
    pub payload: Vec<u8>,
    /// Number of packets.
    pub packets: u32,
    /// The client set the ignore bit: the message must be discarded.
    pub ignored: bool,
}

/// A packet sequence that cannot form a message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FramingError {
    /// The length field is shorter than the header.
    #[error("packet length {length} is shorter than the header")]
    ShortLength {
        /// Announced length.
        length: u16,
    },
    /// The length field exceeds the accepted packet size.
    #[error("packet length {length} exceeds the limit of {max}")]
    PacketTooLong {
        /// Announced length.
        length: u16,
        /// Limit.
        max: usize,
    },
    /// The reassembled message exceeds the accepted message size.
    #[error("message exceeds {max} bytes")]
    MessageTooLarge {
        /// Limit.
        max: usize,
    },
    /// A packet of another type arrived before the end of a message.
    #[error("packet type changed from {first:#04x} to {now:#04x} inside a message")]
    TypeChanged {
        /// Type of the message being assembled.
        first: u8,
        /// Type of the new packet.
        now: u8,
    },
}

/// Reassembles packets into messages within a size limit.
#[derive(Debug)]
pub struct Assembler {
    max_message: usize,
    pending: Option<Message>,
    any_type_continues: bool,
}

impl Assembler {
    /// An assembler that refuses messages larger than `max_message` bytes.
    pub fn new(max_message: usize) -> Self {
        Self {
            max_message,
            pending: None,
            any_type_continues: false,
        }
    }

    /// Whether a packet of another type goes on with the message being assembled, which
    /// keeps the type of its first packet, instead of being a [`FramingError::TypeChanged`].
    #[must_use]
    pub fn any_type_continues(mut self, yes: bool) -> Self {
        self.any_type_continues = yes;
        self
    }

    /// Bytes held for an incomplete message.
    pub fn buffered(&self) -> usize {
        self.pending.as_ref().map_or(0, |m| m.payload.len())
    }

    /// A message is partially assembled.
    pub fn has_partial(&self) -> bool {
        self.pending.is_some()
    }

    /// Takes the message being assembled, when the stream ends inside it.
    pub fn take_partial(&mut self) -> Option<Message> {
        self.pending.take()
    }

    /// Adds one packet. Returns the message when this packet ends it.
    pub fn push(
        &mut self,
        header: PacketHeader,
        payload: &[u8],
    ) -> Result<Option<Message>, FramingError> {
        let mut msg = match self.pending.take() {
            Some(m) if m.ptype != header.ptype && !self.any_type_continues => {
                return Err(FramingError::TypeChanged {
                    first: m.ptype,
                    now: header.ptype,
                });
            }
            Some(m) => m,
            None => Message {
                ptype: header.ptype,
                first_status: header.status,
                last_status: header.status,
                payload: Vec::new(),
                packets: 0,
                ignored: false,
            },
        };
        let total = msg.payload.len().saturating_add(payload.len());
        if total > self.max_message {
            return Err(FramingError::MessageTooLarge {
                max: self.max_message,
            });
        }
        msg.payload.extend_from_slice(payload);
        msg.packets = msg.packets.saturating_add(1);
        msg.last_status = header.status;
        if header.status & status::IGNORE != 0 {
            msg.ignored = true;
        }
        if header.is_eom() {
            Ok(Some(msg))
        } else {
            self.pending = Some(msg);
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_known_answer() {
        let raw = [0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00];
        let h = PacketHeader::parse(&raw).expect("eight bytes");
        assert_eq!(h.ptype, ptype::PRELOGIN);
        assert_eq!(h.length, 47);
        assert_eq!(h.payload_len(), Some(39));
        assert!(h.is_eom());
        assert_eq!(h.to_bytes(), raw);
        assert!(PacketHeader::parse(&raw[..7]).is_none());
    }

    #[test]
    fn frames_and_reassembles() {
        let payload: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let (bytes, next) = frame(ptype::TABULAR_RESULT, 0, &payload, 512, 57, 1);
        assert_eq!(next, 3);
        let mut asm = Assembler::new(4096);
        let mut pos = 0;
        let mut done = None;
        while pos < bytes.len() {
            let h = PacketHeader::parse(&bytes[pos..]).expect("header");
            assert!(usize::from(h.length) <= 512);
            assert_eq!(h.spid, 57);
            let end = pos + usize::from(h.length);
            done = asm.push(h, &bytes[pos + HEADER_LEN..end]).expect("valid");
            pos = end;
        }
        let msg = done.expect("complete");
        assert_eq!(msg.payload, payload);
        assert_eq!(msg.packets, 2);
    }

    #[test]
    fn empty_payload_is_one_header() {
        let (bytes, _) = frame(ptype::TABULAR_RESULT, 0, &[], 4096, 0, 1);
        assert_eq!(bytes, vec![0x04, 0x01, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00]);
    }

    #[test]
    fn assembler_limits() {
        let h = |t, s| PacketHeader {
            ptype: t,
            status: s,
            length: 0,
            spid: 0,
            packet_id: 0,
            window: 0,
        };
        let mut asm = Assembler::new(4);
        assert!(asm.push(h(1, 0), &[1, 2]).expect("ok").is_none());
        assert_eq!(
            asm.push(h(3, 1), &[1]),
            Err(FramingError::TypeChanged { first: 1, now: 3 })
        );
        let mut asm = Assembler::new(4);
        assert_eq!(
            asm.push(h(1, 1), &[0; 5]),
            Err(FramingError::MessageTooLarge { max: 4 })
        );
        let mut asm = Assembler::new(4);
        let m = asm
            .push(h(1, status::EOM | status::IGNORE), &[1])
            .expect("ok")
            .expect("eom");
        assert!(m.ignored);
    }
}
