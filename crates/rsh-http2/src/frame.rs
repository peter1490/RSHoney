//! HTTP/2 frame codec (RFC 9113 §4 and §6).
//!
//! Decoding is split in two steps so the engine can apply limits before buffering a payload:
//! [`FrameHeader::parse`] reads the fixed 9-byte header, then [`decode_payload`] interprets the
//! payload once the whole frame is available. Encoding helpers append complete frames to a
//! [`BytesMut`]. Nothing here panics on any input.

use std::fmt;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The client connection preface (RFC 9113 §3.4).
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Length of the fixed frame header.
pub const FRAME_HEADER_LEN: usize = 9;

/// Smallest value of `SETTINGS_MAX_FRAME_SIZE`, and the initial value.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// Largest legal value of `SETTINGS_MAX_FRAME_SIZE` (2^24 - 1).
pub const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;

/// Initial flow-control window of a connection and of every stream.
pub const DEFAULT_INITIAL_WINDOW: u32 = 65_535;

/// Largest legal flow-control window (2^31 - 1).
pub const MAX_WINDOW: u32 = 0x7fff_ffff;

/// Frame flags.
pub mod flags {
    /// DATA, HEADERS: last frame the endpoint sends on the stream.
    pub const END_STREAM: u8 = 0x1;
    /// SETTINGS, PING: acknowledgement.
    pub const ACK: u8 = 0x1;
    /// HEADERS, PUSH_PROMISE, CONTINUATION: the header block ends in this frame.
    pub const END_HEADERS: u8 = 0x4;
    /// DATA, HEADERS, PUSH_PROMISE: a pad-length byte and padding are present.
    pub const PADDED: u8 = 0x8;
    /// HEADERS: a priority block (exclusive bit, dependency, weight) is present.
    pub const PRIORITY: u8 = 0x20;
}

/// Frame type codes.
pub mod kind {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const PRIORITY: u8 = 0x2;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PUSH_PROMISE: u8 = 0x5;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    pub const CONTINUATION: u8 = 0x9;
}

/// Human-readable name of a frame type code (`UNKNOWN` for extension frames).
pub fn kind_name(k: u8) -> &'static str {
    match k {
        kind::DATA => "DATA",
        kind::HEADERS => "HEADERS",
        kind::PRIORITY => "PRIORITY",
        kind::RST_STREAM => "RST_STREAM",
        kind::SETTINGS => "SETTINGS",
        kind::PUSH_PROMISE => "PUSH_PROMISE",
        kind::PING => "PING",
        kind::GOAWAY => "GOAWAY",
        kind::WINDOW_UPDATE => "WINDOW_UPDATE",
        kind::CONTINUATION => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

// ---------------------------------------------------------------------------------------------
// Error codes and setting identifiers (serde as a registered name or a number)
// ---------------------------------------------------------------------------------------------

/// An HTTP/2 error code (RFC 9113 §7). Any 32-bit value is representable, so personas can
/// send codes a product uses even when they are not registered.
///
/// Serialised as the registered name (`"PROTOCOL_ERROR"`) when there is one, otherwise as a
/// number; deserialised from either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    pub const NO_ERROR: ErrorCode = ErrorCode(0x0);
    pub const PROTOCOL_ERROR: ErrorCode = ErrorCode(0x1);
    pub const INTERNAL_ERROR: ErrorCode = ErrorCode(0x2);
    pub const FLOW_CONTROL_ERROR: ErrorCode = ErrorCode(0x3);
    pub const SETTINGS_TIMEOUT: ErrorCode = ErrorCode(0x4);
    pub const STREAM_CLOSED: ErrorCode = ErrorCode(0x5);
    pub const FRAME_SIZE_ERROR: ErrorCode = ErrorCode(0x6);
    pub const REFUSED_STREAM: ErrorCode = ErrorCode(0x7);
    pub const CANCEL: ErrorCode = ErrorCode(0x8);
    pub const COMPRESSION_ERROR: ErrorCode = ErrorCode(0x9);
    pub const CONNECT_ERROR: ErrorCode = ErrorCode(0xa);
    pub const ENHANCE_YOUR_CALM: ErrorCode = ErrorCode(0xb);
    pub const INADEQUATE_SECURITY: ErrorCode = ErrorCode(0xc);
    pub const HTTP_1_1_REQUIRED: ErrorCode = ErrorCode(0xd);

    const NAMES: [(&'static str, u32); 14] = [
        ("NO_ERROR", 0x0),
        ("PROTOCOL_ERROR", 0x1),
        ("INTERNAL_ERROR", 0x2),
        ("FLOW_CONTROL_ERROR", 0x3),
        ("SETTINGS_TIMEOUT", 0x4),
        ("STREAM_CLOSED", 0x5),
        ("FRAME_SIZE_ERROR", 0x6),
        ("REFUSED_STREAM", 0x7),
        ("CANCEL", 0x8),
        ("COMPRESSION_ERROR", 0x9),
        ("CONNECT_ERROR", 0xa),
        ("ENHANCE_YOUR_CALM", 0xb),
        ("INADEQUATE_SECURITY", 0xc),
        ("HTTP_1_1_REQUIRED", 0xd),
    ];

    /// Registered name, if any.
    pub fn name(self) -> Option<&'static str> {
        Self::NAMES
            .iter()
            .find(|(_, v)| *v == self.0)
            .map(|(n, _)| *n)
    }

    /// Code for a registered name (case-sensitive, upper case).
    pub fn from_name(name: &str) -> Option<ErrorCode> {
        Self::NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| ErrorCode(*v))
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "0x{:x}", self.0),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum NameOrNumber {
    Number(u32),
    Name(String),
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.name() {
            Some(n) => s.serialize_str(n),
            None => s.serialize_u32(self.0),
        }
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match NameOrNumber::deserialize(d)? {
            NameOrNumber::Number(n) => Ok(ErrorCode(n)),
            NameOrNumber::Name(s) => ErrorCode::from_name(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("unknown error code `{s}`"))),
        }
    }
}

/// A SETTINGS parameter identifier (RFC 9113 §6.5.2 and later registrations).
///
/// Serialised as the registered name without the `SETTINGS_` prefix (`"MAX_FRAME_SIZE"`) when
/// there is one, otherwise as a number; deserialised from either. Unregistered identifiers are
/// legal on the wire and are preserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SettingId(pub u16);

impl SettingId {
    pub const HEADER_TABLE_SIZE: SettingId = SettingId(0x1);
    pub const ENABLE_PUSH: SettingId = SettingId(0x2);
    pub const MAX_CONCURRENT_STREAMS: SettingId = SettingId(0x3);
    pub const INITIAL_WINDOW_SIZE: SettingId = SettingId(0x4);
    pub const MAX_FRAME_SIZE: SettingId = SettingId(0x5);
    pub const MAX_HEADER_LIST_SIZE: SettingId = SettingId(0x6);
    pub const ENABLE_CONNECT_PROTOCOL: SettingId = SettingId(0x8);
    pub const NO_RFC7540_PRIORITIES: SettingId = SettingId(0x9);

    const NAMES: [(&'static str, u16); 8] = [
        ("HEADER_TABLE_SIZE", 0x1),
        ("ENABLE_PUSH", 0x2),
        ("MAX_CONCURRENT_STREAMS", 0x3),
        ("INITIAL_WINDOW_SIZE", 0x4),
        ("MAX_FRAME_SIZE", 0x5),
        ("MAX_HEADER_LIST_SIZE", 0x6),
        ("ENABLE_CONNECT_PROTOCOL", 0x8),
        ("NO_RFC7540_PRIORITIES", 0x9),
    ];

    /// Registered name, if any.
    pub fn name(self) -> Option<&'static str> {
        Self::NAMES
            .iter()
            .find(|(_, v)| *v == self.0)
            .map(|(n, _)| *n)
    }

    /// Identifier for a registered name (with or without the `SETTINGS_` prefix).
    pub fn from_name(name: &str) -> Option<SettingId> {
        let name = name.strip_prefix("SETTINGS_").unwrap_or(name);
        Self::NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| SettingId(*v))
    }
}

impl fmt::Display for SettingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "0x{:x}", self.0),
        }
    }
}

impl Serialize for SettingId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.name() {
            Some(n) => s.serialize_str(n),
            None => s.serialize_u16(self.0),
        }
    }
}

impl<'de> Deserialize<'de> for SettingId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match NameOrNumber::deserialize(d)? {
            NameOrNumber::Number(n) => u16::try_from(n)
                .map(SettingId)
                .map_err(|_| serde::de::Error::custom("setting identifier exceeds 16 bits")),
            NameOrNumber::Name(s) => SettingId::from_name(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("unknown setting `{s}`"))),
        }
    }
}

/// One SETTINGS parameter as it appears on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingEntry {
    pub id: SettingId,
    pub value: u32,
}

// ---------------------------------------------------------------------------------------------
// Frame header
// ---------------------------------------------------------------------------------------------

/// The fixed 9-byte frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Payload length (24 bits).
    pub length: u32,
    /// Frame type code.
    pub kind: u8,
    pub flags: u8,
    /// Stream identifier with the reserved bit removed.
    pub stream_id: u32,
    /// The reserved high bit of the stream identifier was set.
    pub reserved: bool,
}

impl FrameHeader {
    /// Parses a frame header from the first 9 bytes of `buf`; `None` if fewer are available.
    pub fn parse(buf: &[u8]) -> Option<FrameHeader> {
        let h: &[u8; FRAME_HEADER_LEN] = buf.get(..FRAME_HEADER_LEN)?.try_into().ok()?;
        let length = u32::from_be_bytes([0, h[0], h[1], h[2]]);
        let raw_id = u32::from_be_bytes([h[5], h[6], h[7], h[8]]);
        Some(FrameHeader {
            length,
            kind: h[3],
            flags: h[4],
            stream_id: raw_id & 0x7fff_ffff,
            reserved: raw_id & 0x8000_0000 != 0,
        })
    }

    /// Appends the encoded header. `length` is truncated to 24 bits.
    pub fn encode(&self, dst: &mut BytesMut) {
        let len = self.length & 0x00ff_ffff;
        let [_, a, b, c] = len.to_be_bytes();
        dst.put_slice(&[a, b, c, self.kind, self.flags]);
        let id = (self.stream_id & 0x7fff_ffff) | if self.reserved { 0x8000_0000 } else { 0 };
        dst.put_u32(id);
    }
}

// ---------------------------------------------------------------------------------------------
// Typed frames
// ---------------------------------------------------------------------------------------------

/// Priority information carried by PRIORITY frames and HEADERS with the PRIORITY flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PrioritySpec {
    pub exclusive: bool,
    pub dependency: u32,
    /// The weight byte as sent (the effective weight is this plus one).
    pub weight: u8,
}

impl PrioritySpec {
    fn parse(b: &[u8; 5]) -> PrioritySpec {
        let raw = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        PrioritySpec {
            exclusive: raw & 0x8000_0000 != 0,
            dependency: raw & 0x7fff_ffff,
            weight: b[4],
        }
    }
}

/// A decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Data {
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        /// Pad length when the PADDED flag was set.
        pad_len: Option<u8>,
        /// Bytes counted against flow control (the whole payload, padding included).
        flow_len: u32,
    },
    Headers {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        priority: Option<PrioritySpec>,
        fragment: Bytes,
        pad_len: Option<u8>,
    },
    Priority {
        stream_id: u32,
        spec: PrioritySpec,
    },
    RstStream {
        stream_id: u32,
        code: ErrorCode,
    },
    Settings {
        ack: bool,
        params: Vec<SettingEntry>,
    },
    PushPromise {
        stream_id: u32,
        promised_stream_id: u32,
        fragment: Bytes,
    },
    Ping {
        ack: bool,
        opaque: [u8; 8],
    },
    Goaway {
        last_stream_id: u32,
        code: ErrorCode,
        debug: Bytes,
    },
    WindowUpdate {
        stream_id: u32,
        increment: u32,
    },
    Continuation {
        stream_id: u32,
        end_headers: bool,
        fragment: Bytes,
    },
    /// An extension or unknown frame type; RFC 9113 says to ignore it.
    Unknown {
        kind: u8,
        flags: u8,
        stream_id: u32,
        payload: Bytes,
    },
}

/// Why a frame payload could not be decoded. The engine maps each to a persona reaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameError {
    /// The frame type requires a non-zero stream identifier.
    StreamIdRequired,
    /// The frame type requires stream identifier zero.
    StreamIdForbidden,
    /// The payload length is wrong for the frame type (FRAME_SIZE_ERROR).
    BadLength,
    /// The pad length is not smaller than the payload (PROTOCOL_ERROR).
    BadPadding,
}

/// Decodes `payload` (exactly `header.length` bytes) into a typed frame.
///
/// Stream-identifier checks come before length checks.
pub fn decode_payload(header: &FrameHeader, payload: Bytes) -> Result<Frame, FrameError> {
    let sid = header.stream_id;
    let f = header.flags;
    let need_stream = |ok: bool| {
        if ok {
            Ok(())
        } else {
            Err(FrameError::StreamIdRequired)
        }
    };
    let need_zero = |ok: bool| {
        if ok {
            Ok(())
        } else {
            Err(FrameError::StreamIdForbidden)
        }
    };
    match header.kind {
        kind::DATA => {
            need_stream(sid != 0)?;
            let flow_len = u32::try_from(payload.len()).map_err(|_| FrameError::BadLength)?;
            let (data, pad_len) = strip_padding(f, payload, 0)?;
            Ok(Frame::Data {
                stream_id: sid,
                end_stream: f & flags::END_STREAM != 0,
                data,
                pad_len,
                flow_len,
            })
        }
        kind::HEADERS => {
            need_stream(sid != 0)?;
            let prio_len = if f & flags::PRIORITY != 0 { 5 } else { 0 };
            let (mut body, pad_len) = strip_padding(f, payload, prio_len)?;
            let priority = if prio_len == 5 {
                let p: [u8; 5] = body
                    .get(..5)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError::BadLength)?;
                body = body.slice(5..);
                Some(PrioritySpec::parse(&p))
            } else {
                None
            };
            Ok(Frame::Headers {
                stream_id: sid,
                end_stream: f & flags::END_STREAM != 0,
                end_headers: f & flags::END_HEADERS != 0,
                priority,
                fragment: body,
                pad_len,
            })
        }
        kind::PRIORITY => {
            need_stream(sid != 0)?;
            let p: [u8; 5] = payload[..].try_into().map_err(|_| FrameError::BadLength)?;
            Ok(Frame::Priority {
                stream_id: sid,
                spec: PrioritySpec::parse(&p),
            })
        }
        kind::RST_STREAM => {
            need_stream(sid != 0)?;
            let c: [u8; 4] = payload[..].try_into().map_err(|_| FrameError::BadLength)?;
            Ok(Frame::RstStream {
                stream_id: sid,
                code: ErrorCode(u32::from_be_bytes(c)),
            })
        }
        kind::SETTINGS => {
            need_zero(sid == 0)?;
            let ack = f & flags::ACK != 0;
            if (ack && !payload.is_empty()) || !payload.len().is_multiple_of(6) {
                return Err(FrameError::BadLength);
            }
            let params = payload
                .chunks_exact(6)
                .map(|c| SettingEntry {
                    id: SettingId(u16::from_be_bytes([c[0], c[1]])),
                    value: u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                })
                .collect();
            Ok(Frame::Settings { ack, params })
        }
        kind::PUSH_PROMISE => {
            need_stream(sid != 0)?;
            let (body, _) = strip_padding(f, payload, 4)?;
            let p: [u8; 4] = body
                .get(..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(FrameError::BadLength)?;
            Ok(Frame::PushPromise {
                stream_id: sid,
                promised_stream_id: u32::from_be_bytes(p) & 0x7fff_ffff,
                fragment: body.slice(4..),
            })
        }
        kind::PING => {
            need_zero(sid == 0)?;
            let opaque: [u8; 8] = payload[..].try_into().map_err(|_| FrameError::BadLength)?;
            Ok(Frame::Ping {
                ack: f & flags::ACK != 0,
                opaque,
            })
        }
        kind::GOAWAY => {
            need_zero(sid == 0)?;
            let h: [u8; 8] = payload
                .get(..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(FrameError::BadLength)?;
            Ok(Frame::Goaway {
                last_stream_id: u32::from_be_bytes([h[0], h[1], h[2], h[3]]) & 0x7fff_ffff,
                code: ErrorCode(u32::from_be_bytes([h[4], h[5], h[6], h[7]])),
                debug: payload.slice(8..),
            })
        }
        kind::WINDOW_UPDATE => {
            let c: [u8; 4] = payload[..].try_into().map_err(|_| FrameError::BadLength)?;
            Ok(Frame::WindowUpdate {
                stream_id: sid,
                increment: u32::from_be_bytes(c) & 0x7fff_ffff,
            })
        }
        kind::CONTINUATION => {
            need_stream(sid != 0)?;
            Ok(Frame::Continuation {
                stream_id: sid,
                end_headers: f & flags::END_HEADERS != 0,
                fragment: payload,
            })
        }
        other => Ok(Frame::Unknown {
            kind: other,
            flags: f,
            stream_id: sid,
            payload,
        }),
    }
}

/// Removes the pad-length byte and padding when PADDED is set. `min_rest` is the number of
/// bytes that must remain after the pad-length byte besides the padding itself.
fn strip_padding(
    f: u8,
    payload: Bytes,
    min_rest: usize,
) -> Result<(Bytes, Option<u8>), FrameError> {
    if f & flags::PADDED == 0 {
        if payload.len() < min_rest {
            return Err(FrameError::BadLength);
        }
        return Ok((payload, None));
    }
    let pad = *payload.first().ok_or(FrameError::BadLength)?;
    let rest = payload.len() - 1;
    if rest < min_rest {
        return Err(FrameError::BadLength);
    }
    let pad_usize = usize::from(pad);
    if pad_usize > rest - min_rest {
        return Err(FrameError::BadPadding);
    }
    let end = payload.len() - pad_usize;
    Ok((payload.slice(1..end), Some(pad)))
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

fn put_header(dst: &mut BytesMut, length: usize, kind: u8, flags: u8, stream_id: u32) {
    FrameHeader {
        length: u32::try_from(length).unwrap_or(u32::MAX),
        kind,
        flags,
        stream_id,
        reserved: false,
    }
    .encode(dst);
}

/// Appends a SETTINGS frame with `params` in the given order.
pub fn encode_settings(dst: &mut BytesMut, ack: bool, params: &[SettingEntry]) {
    let len = params
        .len()
        .saturating_mul(6)
        .min(MAX_MAX_FRAME_SIZE as usize)
        / 6
        * 6;
    put_header(
        dst,
        len,
        kind::SETTINGS,
        if ack { flags::ACK } else { 0 },
        0,
    );
    for p in params.iter().take(len / 6) {
        dst.put_u16(p.id.0);
        dst.put_u32(p.value);
    }
}

/// Appends a WINDOW_UPDATE frame (the increment is masked to 31 bits).
pub fn encode_window_update(dst: &mut BytesMut, stream_id: u32, increment: u32) {
    put_header(dst, 4, kind::WINDOW_UPDATE, 0, stream_id);
    dst.put_u32(increment & 0x7fff_ffff);
}

/// Appends a PING frame.
pub fn encode_ping(dst: &mut BytesMut, ack: bool, opaque: [u8; 8]) {
    put_header(dst, 8, kind::PING, if ack { flags::ACK } else { 0 }, 0);
    dst.put_slice(&opaque);
}

/// Appends a GOAWAY frame. `debug` is truncated so the payload fits `max_frame_size`.
pub fn encode_goaway(
    dst: &mut BytesMut,
    last_stream_id: u32,
    code: ErrorCode,
    debug: &[u8],
    max_frame_size: u32,
) {
    let room = usize::try_from(max_frame_size)
        .unwrap_or(usize::MAX)
        .saturating_sub(8);
    let debug = debug.get(..room.min(debug.len())).unwrap_or_default();
    put_header(dst, 8 + debug.len(), kind::GOAWAY, 0, 0);
    dst.put_u32(last_stream_id & 0x7fff_ffff);
    dst.put_u32(code.0);
    dst.put_slice(debug);
}

/// Appends a RST_STREAM frame.
pub fn encode_rst_stream(dst: &mut BytesMut, stream_id: u32, code: ErrorCode) {
    put_header(dst, 4, kind::RST_STREAM, 0, stream_id);
    dst.put_u32(code.0);
}

/// Appends one DATA frame. With `padding > 0` the PADDED flag, the pad-length byte and
/// `padding` zero bytes are added. The caller keeps `data.len() + 1 + padding` within the
/// peer's maximum frame size.
pub fn encode_data(dst: &mut BytesMut, stream_id: u32, data: &[u8], end_stream: bool, padding: u8) {
    let mut f = if end_stream { flags::END_STREAM } else { 0 };
    if padding > 0 {
        f |= flags::PADDED;
        put_header(
            dst,
            data.len() + 1 + usize::from(padding),
            kind::DATA,
            f,
            stream_id,
        );
        dst.put_u8(padding);
        dst.put_slice(data);
        dst.put_bytes(0, usize::from(padding));
    } else {
        put_header(dst, data.len(), kind::DATA, f, stream_id);
        dst.put_slice(data);
    }
}

/// Appends a header block as one HEADERS frame followed by as many CONTINUATION frames as
/// needed so that no fragment exceeds `max_fragment` bytes (at least 1).
pub fn encode_header_block(
    dst: &mut BytesMut,
    stream_id: u32,
    block: &[u8],
    end_stream: bool,
    max_fragment: usize,
) {
    let max_fragment = max_fragment.max(1);
    let mut chunks = block.chunks(max_fragment);
    let first = chunks.next().unwrap_or_default();
    let mut rest = chunks.peekable();
    let mut f = if end_stream { flags::END_STREAM } else { 0 };
    if rest.peek().is_none() {
        f |= flags::END_HEADERS;
    }
    put_header(dst, first.len(), kind::HEADERS, f, stream_id);
    dst.put_slice(first);
    while let Some(chunk) = rest.next() {
        let f = if rest.peek().is_none() {
            flags::END_HEADERS
        } else {
            0
        };
        put_header(dst, chunk.len(), kind::CONTINUATION, f, stream_id);
        dst.put_slice(chunk);
    }
}

/// Writes a PUSH_PROMISE on `stream_id` reserving `promised` (RFC 9113 §6.6), then
/// CONTINUATION frames, each fragment at most `max_fragment` bytes (the first one counts the
/// 4-byte promised stream identifier). Returns the frames written.
pub fn encode_push_promise(
    dst: &mut BytesMut,
    stream_id: u32,
    promised: u32,
    block: &[u8],
    max_fragment: usize,
) -> usize {
    let first_room = max_fragment.saturating_sub(4).max(1);
    let (first, rest) = block.split_at(first_room.min(block.len()));
    let mut chunks = rest.chunks(max_fragment.max(1)).peekable();
    let f = if chunks.peek().is_none() {
        flags::END_HEADERS
    } else {
        0
    };
    put_header(
        dst,
        first.len().saturating_add(4),
        kind::PUSH_PROMISE,
        f,
        stream_id,
    );
    dst.put_u32(promised & 0x7fff_ffff);
    dst.put_slice(first);
    let mut frames = 1usize;
    while let Some(chunk) = chunks.next() {
        let f = if chunks.peek().is_none() {
            flags::END_HEADERS
        } else {
            0
        };
        put_header(dst, chunk.len(), kind::CONTINUATION, f, stream_id);
        dst.put_slice(chunk);
        frames = frames.saturating_add(1);
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn decode_all(bytes: &[u8]) -> Result<Frame, FrameError> {
        let h = FrameHeader::parse(bytes).expect("header");
        let payload = Bytes::copy_from_slice(&bytes[FRAME_HEADER_LEN..]);
        assert_eq!(payload.len(), h.length as usize);
        decode_payload(&h, payload)
    }

    #[test]
    fn settings_known_answer() {
        let mut b = BytesMut::new();
        encode_settings(
            &mut b,
            false,
            &[
                SettingEntry {
                    id: SettingId::MAX_CONCURRENT_STREAMS,
                    value: 100,
                },
                SettingEntry {
                    id: SettingId::INITIAL_WINDOW_SIZE,
                    value: 65_535,
                },
            ],
        );
        assert_eq!(
            hex(&b),
            "00000c040000000000".to_owned() + "000300000064" + "00040000ffff"
        );
        // 12-byte payload: the expected string above is checked piecewise for clarity.
        assert_eq!(&b[..9], &[0, 0, 12, 4, 0, 0, 0, 0, 0]);
        assert_eq!(&b[9..15], &[0, 3, 0, 0, 0, 100]);
        assert_eq!(&b[15..], &[0, 4, 0, 0, 0xff, 0xff]);
        let f = decode_all(&b).expect("decode");
        assert_eq!(
            f,
            Frame::Settings {
                ack: false,
                params: vec![
                    SettingEntry {
                        id: SettingId(3),
                        value: 100
                    },
                    SettingEntry {
                        id: SettingId(4),
                        value: 65_535
                    }
                ]
            }
        );
        let mut ack = BytesMut::new();
        encode_settings(&mut ack, true, &[]);
        assert_eq!(hex(&ack), "000000040100000000");
    }

    #[test]
    fn control_frames_known_answer() {
        let mut b = BytesMut::new();
        encode_window_update(&mut b, 0, 15_663_105);
        assert_eq!(hex(&b), "00000408000000000000ef0001");
        let mut b = BytesMut::new();
        encode_ping(&mut b, true, *b"abcdefgh");
        assert_eq!(hex(&b), "0000080601000000006162636465666768");
        let mut b = BytesMut::new();
        encode_goaway(&mut b, 5, ErrorCode::PROTOCOL_ERROR, b"x", 16_384);
        assert_eq!(hex(&b), "000009070000000000000000050000000178");
        let mut b = BytesMut::new();
        encode_rst_stream(&mut b, 3, ErrorCode::REFUSED_STREAM);
        assert_eq!(hex(&b), "00000403000000000300000007");
    }

    #[test]
    fn data_and_headers_known_answer() {
        let mut b = BytesMut::new();
        encode_data(&mut b, 1, b"hi", true, 0);
        assert_eq!(hex(&b), "000002000100000001".to_owned() + "6869");
        let mut b = BytesMut::new();
        encode_data(&mut b, 1, b"hi", false, 2);
        assert_eq!(
            hex(&b),
            "000005000800000001".to_owned() + "02" + "6869" + "0000"
        );
        let f = decode_all(&b).expect("decode");
        assert_eq!(
            f,
            Frame::Data {
                stream_id: 1,
                end_stream: false,
                data: Bytes::from_static(b"hi"),
                pad_len: Some(2),
                flow_len: 5
            }
        );
        let mut b = BytesMut::new();
        encode_header_block(&mut b, 3, &[0x88, 0x76, 0x01], true, 2);
        assert_eq!(
            hex(&b),
            "000002010100000003".to_owned() + "8876" + "000001090400000003" + "01"
        );
    }

    #[test]
    fn headers_with_priority_and_padding_decode() {
        // HEADERS, flags PADDED|PRIORITY|END_HEADERS, stream 1, pad 1, exclusive dep 0 weight 255.
        let bytes = [
            0, 0, 9, 1, 0x2c, 0, 0, 0, 1, // header
            1, 0x80, 0, 0, 0, 255, 0x82, 0x84, 0, // pad len, priority, block, padding
        ];
        let f = decode_all(&bytes).expect("decode");
        assert_eq!(
            f,
            Frame::Headers {
                stream_id: 1,
                end_stream: false,
                end_headers: true,
                priority: Some(PrioritySpec {
                    exclusive: true,
                    dependency: 0,
                    weight: 255
                }),
                fragment: Bytes::from_static(&[0x82, 0x84]),
                pad_len: Some(1)
            }
        );
    }

    #[test]
    fn malformed_frames_are_classified() {
        // PING with 7 bytes.
        let b = [0, 0, 7, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7];
        assert_eq!(decode_all(&b), Err(FrameError::BadLength));
        // SETTINGS on stream 1.
        let b = [0, 0, 0, 4, 0, 0, 0, 0, 1];
        assert_eq!(decode_all(&b), Err(FrameError::StreamIdForbidden));
        // SETTINGS ACK with payload.
        let b = [0, 0, 6, 4, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(decode_all(&b), Err(FrameError::BadLength));
        // DATA on stream 0.
        let b = [0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(decode_all(&b), Err(FrameError::StreamIdRequired));
        // DATA with pad length equal to the remaining payload.
        let b = [0, 0, 2, 0, 0x8, 0, 0, 0, 1, 1, 0];
        assert_eq!(
            decode_all(&b).map(|_| ()),
            Ok(()),
            "pad 1 over 1 remaining byte is legal (empty data)"
        );
        let b = [0, 0, 2, 0, 0x8, 0, 0, 0, 1, 2, 0];
        assert_eq!(decode_all(&b), Err(FrameError::BadPadding));
        // PADDED with no pad-length byte.
        let b = [0, 0, 0, 0, 0x8, 0, 0, 0, 1];
        assert_eq!(decode_all(&b), Err(FrameError::BadLength));
        // Unknown frame type is preserved.
        let b = [0, 0, 1, 0xfa, 0x3, 0x80, 0, 0, 9, 0xaa];
        let h = FrameHeader::parse(&b).expect("header");
        assert!(h.reserved);
        assert_eq!(h.stream_id, 9);
        assert_eq!(
            decode_all(&b),
            Ok(Frame::Unknown {
                kind: 0xfa,
                flags: 3,
                stream_id: 9,
                payload: Bytes::from_static(&[0xaa])
            })
        );
    }

    #[test]
    fn header_parse_needs_nine_bytes() {
        assert_eq!(FrameHeader::parse(&[0; 8]), None);
        let h =
            FrameHeader::parse(&[0xff, 0xff, 0xff, 1, 2, 0xff, 0xff, 0xff, 0xff]).expect("header");
        assert_eq!(h.length, 0xff_ffff);
        assert_eq!(h.stream_id, 0x7fff_ffff);
        assert!(h.reserved);
    }

    #[test]
    fn serde_names_and_numbers() {
        let c: ErrorCode = serde_json::from_str("\"ENHANCE_YOUR_CALM\"").expect("name");
        assert_eq!(c, ErrorCode::ENHANCE_YOUR_CALM);
        let c: ErrorCode = serde_json::from_str("4660").expect("number");
        assert_eq!(serde_json::to_string(&c).expect("ser"), "4660");
        let s: SettingId = serde_json::from_str("\"SETTINGS_MAX_FRAME_SIZE\"").expect("name");
        assert_eq!(s, SettingId::MAX_FRAME_SIZE);
        let s: SettingId = serde_json::from_str("2570").expect("grease");
        assert_eq!(serde_json::to_string(&s).expect("ser"), "2570");
        assert!(serde_json::from_str::<SettingId>("70000").is_err());
        assert!(serde_json::from_str::<ErrorCode>("\"NOPE\"").is_err());
    }
}
