//! HTTP/2 frame reader (RFC 9113 §4) for the opening of a client connection: from the
//! connection preface to the end of the first header block.

use serde::{Deserialize, Serialize};

use super::hpack::{HpackDecoder, HpackLimits, Http2HeaderField};
use super::{Http2ClientPreface, Http2Priority};
use crate::FingerprintError;

/// The client connection preface (RFC 9113 §3.4).
pub const CLIENT_MAGIC: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame type numbers (RFC 9113 §6).
pub mod frame_type {
    /// DATA.
    pub const DATA: u8 = 0x0;
    /// HEADERS.
    pub const HEADERS: u8 = 0x1;
    /// PRIORITY.
    pub const PRIORITY: u8 = 0x2;
    /// RST_STREAM.
    pub const RST_STREAM: u8 = 0x3;
    /// SETTINGS.
    pub const SETTINGS: u8 = 0x4;
    /// PUSH_PROMISE.
    pub const PUSH_PROMISE: u8 = 0x5;
    /// PING.
    pub const PING: u8 = 0x6;
    /// GOAWAY.
    pub const GOAWAY: u8 = 0x7;
    /// WINDOW_UPDATE.
    pub const WINDOW_UPDATE: u8 = 0x8;
    /// CONTINUATION.
    pub const CONTINUATION: u8 = 0x9;
}

pub(super) const FLAG_ACK: u8 = 0x1;
pub(super) const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
pub(super) const FLAG_PRIORITY: u8 = 0x20;

/// Bounds for [`parse_client_preface`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Limits {
    /// Frames read before giving up on finding the end of the first header block.
    pub max_frames: usize,
    /// Largest frame payload accepted (`SETTINGS_MAX_FRAME_SIZE` is at most 2^24 - 1).
    pub max_frame_payload: usize,
    /// Largest first header block (HEADERS plus CONTINUATION fragments).
    pub max_header_block: usize,
    /// HPACK decoder bounds.
    pub hpack: HpackLimits,
}

impl Default for Http2Limits {
    fn default() -> Self {
        Self {
            max_frames: 128,
            max_frame_payload: 16_777_215,
            max_header_block: 64 * 1024,
            hpack: HpackLimits::default(),
        }
    }
}

/// One frame header, in wire order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2FrameSummary {
    /// Frame type.
    pub frame_type: u8,
    /// Flags.
    pub flags: u8,
    /// Stream identifier (reserved bit cleared).
    pub stream_id: u32,
    /// Declared payload length.
    pub length: u32,
}

/// Everything read from the opening of an HTTP/2 client connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ParsedHttp2Client {
    /// The fields of the Akamai fingerprint.
    pub preface: Http2ClientPreface,
    /// The input started with the client magic (otherwise it started at the first frame).
    pub magic: bool,
    /// Frame headers up to the end of the first header block, in order.
    pub frames: Vec<Http2FrameSummary>,
    /// Stream of the first HEADERS frame.
    pub headers_stream: Option<u32>,
    /// Priority block of the first HEADERS frame (PRIORITY flag).
    pub headers_priority: Option<Http2Priority>,
    /// Flags of the first HEADERS frame.
    pub headers_flags: Option<u8>,
    /// Every field of the first header block, in order.
    pub headers: Vec<Http2HeaderField>,
    /// Dynamic table size updates at the start of the first header block.
    pub table_size_updates: Vec<usize>,
    /// Connection-level WINDOW_UPDATE increments before the first HEADERS (the fingerprint
    /// uses the first).
    pub window_updates: Vec<u32>,
    /// SETTINGS frames after the first one (not ACKs), before the first HEADERS.
    pub extra_settings: Vec<Vec<(u16, u32)>>,
    /// The first header block was read to its end.
    pub complete: bool,
    /// Protocol oddities noticed (frame order, lengths, stream identifiers).
    pub anomalies: Vec<String>,
}

pub(super) fn u24(b: &[u8]) -> Option<u32> {
    match b {
        [a, c, d, ..] => Some(u32::from_be_bytes([0, *a, *c, *d])),
        _ => None,
    }
}

pub(super) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
    ]))
}

fn priority_of(stream_id: u32, p: &[u8]) -> Option<Http2Priority> {
    let dep = u32_at(p, 0)?;
    Some(Http2Priority {
        stream_id,
        exclusive: dep & 0x8000_0000 != 0,
        depends_on: dep & 0x7fff_ffff,
        weight: *p.get(4)?,
    })
}

pub(super) fn settings_of(p: &[u8], anomalies: &mut Vec<String>) -> Vec<(u16, u32)> {
    if !p.len().is_multiple_of(6) {
        push(
            anomalies,
            format!("SETTINGS length {} not a multiple of 6", p.len()),
        );
    }
    p.chunks_exact(6)
        .filter_map(|c| match c {
            [a, b, v0, v1, v2, v3] => Some((
                u16::from_be_bytes([*a, *b]),
                u32::from_be_bytes([*v0, *v1, *v2, *v3]),
            )),
            _ => None,
        })
        .collect()
}

pub(super) fn push(anomalies: &mut Vec<String>, a: String) {
    if anomalies.len() < 64 {
        anomalies.push(a);
    }
}

/// Strips padding (PADDED flag) from a HEADERS payload; returns the rest.
pub(super) fn unpad(p: &[u8], flags: u8) -> Result<&[u8], FingerprintError> {
    if flags & FLAG_PADDED == 0 {
        return Ok(p);
    }
    let pad = usize::from(
        *p.first()
            .ok_or(FingerprintError::Truncated("HTTP/2 pad length"))?,
    );
    let body = p.get(1..).unwrap_or(&[]);
    let keep = body.len().checked_sub(pad).ok_or_else(|| {
        FingerprintError::Malformed("HTTP/2 padding longer than the frame".into())
    })?;
    Ok(body.get(..keep).unwrap_or(&[]))
}

/// Reads the opening of an HTTP/2 client connection: the client magic (optional), then
/// frames until the first header block ends. Fills the Akamai fields: the first SETTINGS
/// frame, the first connection-level WINDOW_UPDATE and every PRIORITY frame before the first
/// HEADERS, and the pseudo-header order of the first header block (HPACK-decoded).
///
/// Input that ends early is not an error: the result has `complete = false` with what was
/// read. Structural errors (a frame of impossible size, an HPACK error in the first block)
/// are errors.
pub fn parse_client_preface(
    bytes: &[u8],
    limits: &Http2Limits,
) -> Result<ParsedHttp2Client, FingerprintError> {
    let mut out = ParsedHttp2Client::default();
    let mut rest = bytes;
    if let Some(after) = bytes.strip_prefix(CLIENT_MAGIC.as_slice()) {
        out.magic = true;
        rest = after;
    } else if CLIENT_MAGIC.starts_with(bytes) {
        return Err(FingerprintError::Truncated("HTTP/2 client preface"));
    } else if bytes.starts_with(b"PRI ") {
        return Err(FingerprintError::Malformed("HTTP/2 client preface".into()));
    }
    let mut decoder = HpackDecoder::new(limits.hpack);
    let mut settings_seen = false;
    let mut block: Vec<u8> = Vec::new();
    let mut in_block: Option<u32> = None;
    loop {
        if out.frames.len() >= limits.max_frames {
            push(&mut out.anomalies, "frame limit reached".into());
            return Ok(out);
        }
        let Some(header) = rest.get(..9) else {
            return Ok(out);
        };
        let len = u24(header).unwrap_or(0);
        let ftype = header.get(3).copied().unwrap_or(0);
        let flags = header.get(4).copied().unwrap_or(0);
        let stream_id = u32_at(header, 5).unwrap_or(0) & 0x7fff_ffff;
        let ulen = usize::try_from(len).unwrap_or(usize::MAX);
        if ulen > limits.max_frame_payload {
            return Err(FingerprintError::LimitExceeded("HTTP/2 frame payload"));
        }
        out.frames.push(Http2FrameSummary {
            frame_type: ftype,
            flags,
            stream_id,
            length: len,
        });
        if ulen > 16_384 {
            push(
                &mut out.anomalies,
                format!("frame of {ulen} bytes above the default maximum"),
            );
        }
        let end = ulen.saturating_add(9);
        let Some(payload) = rest.get(9..end) else {
            // The frame is cut by the end of the capture.
            return Ok(out);
        };
        rest = rest.get(end..).unwrap_or(&[]);
        if out.frames.len() == 1 && ftype != frame_type::SETTINGS {
            push(
                &mut out.anomalies,
                format!("first frame is type {ftype}, not SETTINGS"),
            );
        }
        if let Some(s) = in_block {
            // RFC 9113 §6.10: only CONTINUATION of the same stream may follow.
            if ftype != frame_type::CONTINUATION || stream_id != s {
                return Err(FingerprintError::Malformed(
                    "HTTP/2 header block interrupted by another frame".into(),
                ));
            }
            if block.len().saturating_add(payload.len()) > limits.max_header_block {
                return Err(FingerprintError::LimitExceeded("HTTP/2 header block"));
            }
            block.extend_from_slice(payload);
            if flags & FLAG_END_HEADERS != 0 {
                return finish(out, &mut decoder, &block);
            }
            continue;
        }
        match ftype {
            frame_type::SETTINGS => {
                if stream_id != 0 {
                    push(&mut out.anomalies, "SETTINGS on a non-zero stream".into());
                }
                if flags & FLAG_ACK != 0 {
                    if !payload.is_empty() {
                        push(&mut out.anomalies, "SETTINGS ACK with a payload".into());
                    }
                } else if !settings_seen {
                    settings_seen = true;
                    out.preface.settings = settings_of(payload, &mut out.anomalies);
                } else if out.extra_settings.len() < 8 {
                    let s = settings_of(payload, &mut out.anomalies);
                    out.extra_settings.push(s);
                }
            }
            frame_type::WINDOW_UPDATE => {
                if payload.len() != 4 {
                    push(
                        &mut out.anomalies,
                        format!("WINDOW_UPDATE length {}", payload.len()),
                    );
                }
                if stream_id == 0 {
                    let inc = u32_at(payload, 0).unwrap_or(0) & 0x7fff_ffff;
                    if out.window_updates.is_empty() {
                        out.preface.window_update = Some(inc);
                    }
                    if out.window_updates.len() < 16 {
                        out.window_updates.push(inc);
                    }
                }
            }
            frame_type::PRIORITY => {
                if payload.len() != 5 {
                    push(
                        &mut out.anomalies,
                        format!("PRIORITY length {}", payload.len()),
                    );
                }
                if stream_id == 0 {
                    push(&mut out.anomalies, "PRIORITY on stream 0".into());
                }
                match priority_of(stream_id, payload) {
                    Some(p) if out.preface.priorities.len() < 64 => out.preface.priorities.push(p),
                    Some(_) => push(&mut out.anomalies, "PRIORITY frame limit reached".into()),
                    None => {}
                }
            }
            frame_type::HEADERS => {
                if stream_id == 0 {
                    push(&mut out.anomalies, "HEADERS on stream 0".into());
                }
                let body = unpad(payload, flags)?;
                let fragment = if flags & FLAG_PRIORITY != 0 {
                    out.headers_priority = priority_of(stream_id, body);
                    if out.headers_priority.is_none() {
                        return Err(FingerprintError::Truncated("HTTP/2 HEADERS priority"));
                    }
                    body.get(5..).unwrap_or(&[])
                } else {
                    body
                };
                out.headers_stream = Some(stream_id);
                out.headers_flags = Some(flags);
                if fragment.len() > limits.max_header_block {
                    return Err(FingerprintError::LimitExceeded("HTTP/2 header block"));
                }
                block.extend_from_slice(fragment);
                if flags & FLAG_END_HEADERS != 0 {
                    return finish(out, &mut decoder, &block);
                }
                in_block = Some(stream_id);
            }
            frame_type::CONTINUATION => {
                push(&mut out.anomalies, "CONTINUATION without HEADERS".into());
            }
            frame_type::DATA | frame_type::PUSH_PROMISE => {
                push(
                    &mut out.anomalies,
                    format!("frame type {ftype} before the first HEADERS"),
                );
            }
            _ => {}
        }
    }
}

fn finish(
    mut out: ParsedHttp2Client,
    decoder: &mut HpackDecoder,
    block: &[u8],
) -> Result<ParsedHttp2Client, FingerprintError> {
    let fields = decoder.decode_block(block)?;
    let mut regular_seen = false;
    for f in &fields {
        if f.name.starts_with(':') {
            if regular_seen {
                push(
                    &mut out.anomalies,
                    format!("pseudo-header {} after a regular field", f.name),
                );
            }
            out.preface.pseudo_headers.push(f.name.clone());
        } else {
            regular_seen = true;
        }
    }
    out.headers = fields;
    out.table_size_updates = std::mem::take(&mut decoder.size_updates);
    out.complete = true;
    Ok(out)
}
