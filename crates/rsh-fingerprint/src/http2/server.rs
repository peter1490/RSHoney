//! The server's side of an HTTP/2 connection, for comparing a reference system with a
//! decoy: the SETTINGS it sends and their order, its connection-level WINDOW_UPDATE and
//! the order of its frames up to the end of its first response.
//!
//! The notation is this project's own (`SETTINGS|WINDOW_UPDATE|FRAMES`):
//!
//! * `SETTINGS`: `id:value` pairs of the first SETTINGS frame, in order, joined by `;`;
//! * `WINDOW_UPDATE`: the first connection-level increment, or `00`;
//! * `FRAMES`: every frame up to the end of the first response, joined by `,`: `S`
//!   SETTINGS, `SA` its acknowledgement, `W` WINDOW_UPDATE on the connection, `WS` on a
//!   stream, `H` HEADERS, `C` CONTINUATION, `D` DATA, `P` PUSH_PROMISE, `R` RST_STREAM,
//!   `G` GOAWAY, `PI` PING, `PA` its acknowledgement, `Y` PRIORITY, `X<n>` type `n`;
//!   `/e` marks END_STREAM.
//!
//! Where the acknowledgements and PINGs fall can depend on what the client sent and when:
//! compare two servers with the same client doing the same thing.

use serde::{Deserialize, Serialize};

use super::frames::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_PRIORITY, push, settings_of, u24, u32_at, unpad,
};
use super::{HpackDecoder, Http2FrameSummary, Http2HeaderField, Http2Limits, frame_type};
use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::md5_hex;

const FLAG_END_STREAM: u8 = 0x1;

/// What a server sent from the start of a connection to the end of its first response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ParsedHttp2Server {
    /// Parameters of the first SETTINGS frame, in wire order.
    pub settings: Vec<(u16, u32)>,
    /// First connection-level WINDOW_UPDATE increment.
    pub window_update: Option<u32>,
    /// Frame headers, in order.
    pub frames: Vec<Http2FrameSummary>,
    /// Fields of the first response's header block, in order (interim 1xx responses are not
    /// it).
    pub headers: Vec<Http2HeaderField>,
    /// The first response ended (END_STREAM or RST_STREAM), or the server sent GOAWAY.
    pub complete: bool,
    /// Protocol oddities noticed.
    pub anomalies: Vec<String>,
}

/// A header block being read.
struct Block {
    stream_id: u32,
    /// Its HEADERS ended the first response's stream.
    ends: bool,
    /// It may be the first response's final header block.
    first: bool,
}

/// A 1xx response, which precedes the response proper (RFC 9113 §8.1).
fn is_interim(fields: &[Http2HeaderField]) -> bool {
    fields
        .iter()
        .any(|f| f.name == ":status" && f.value.len() == 3 && f.value.starts_with('1'))
}

/// Reads the server's side of a connection, from its first frame (after TLS, or after the
/// `101` head of an h2c upgrade) to the end of its first response.
///
/// Input that ends before that is not an error: the result has `complete = false`. A header
/// block that does not decode, or an HTTP/1 answer, is one.
pub fn parse_server_stream(
    bytes: &[u8],
    limits: &Http2Limits,
) -> Result<ParsedHttp2Server, FingerprintError> {
    if bytes.starts_with(b"HTTP/") {
        return Err(FingerprintError::Malformed("an HTTP/1 answer".into()));
    }
    let mut out = ParsedHttp2Server::default();
    let mut rest = bytes;
    let mut settings_seen = false;
    // One decoder for the connection: later blocks refer to what earlier ones indexed.
    let mut hpack = HpackDecoder::new(limits.hpack);
    let mut block: Vec<u8> = Vec::new();
    let mut in_block: Option<Block> = None;
    // The stream of the first response, once an interim response has named it.
    let mut response_stream: Option<u32> = None;
    loop {
        if out.frames.len() >= limits.max_frames {
            return Err(FingerprintError::LimitExceeded("HTTP/2 frames"));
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
        let end = ulen.saturating_add(9);
        let Some(payload) = rest.get(9..end) else {
            return Ok(out);
        };
        rest = rest.get(end..).unwrap_or(&[]);
        out.frames.push(Http2FrameSummary {
            frame_type: ftype,
            flags,
            stream_id,
            length: len,
        });
        if out.frames.len() == 1 && ftype != frame_type::SETTINGS {
            push(
                &mut out.anomalies,
                format!("first frame is type {ftype}, not SETTINGS"),
            );
        }
        // Pushed responses come on even streams; the first response is the client's.
        let answer = stream_id % 2 == 1;
        match ftype {
            frame_type::SETTINGS if flags & FLAG_ACK == 0 && !settings_seen => {
                settings_seen = true;
                out.settings = settings_of(payload, &mut out.anomalies);
            }
            frame_type::WINDOW_UPDATE if stream_id == 0 && out.window_update.is_none() => {
                out.window_update = u32_at(payload, 0).map(|v| v & 0x7fff_ffff);
            }
            frame_type::HEADERS => {
                let body = unpad(payload, flags)?;
                let fragment = if flags & FLAG_PRIORITY != 0 {
                    body.get(5..).unwrap_or(&[])
                } else {
                    body
                };
                let ours = answer && response_stream.is_none_or(|s| s == stream_id);
                let first = ours && out.headers.is_empty();
                block.clear();
                block.extend_from_slice(fragment);
                in_block = Some(Block {
                    stream_id,
                    ends: ours && flags & FLAG_END_STREAM != 0,
                    first,
                });
            }
            frame_type::PUSH_PROMISE => {
                // Its fields are not reported, but they enter the dynamic table.
                let body = unpad(payload, flags)?;
                block.clear();
                block.extend_from_slice(body.get(4..).unwrap_or(&[]));
                in_block = Some(Block {
                    stream_id,
                    ends: false,
                    first: false,
                });
            }
            frame_type::CONTINUATION => {
                if in_block.as_ref().is_some_and(|b| b.stream_id == stream_id) {
                    block.extend_from_slice(payload);
                }
            }
            frame_type::DATA if answer && flags & FLAG_END_STREAM != 0 => {
                out.complete |= response_stream.is_none_or(|s| s == stream_id);
            }
            frame_type::RST_STREAM if answer => {
                out.complete |= response_stream.is_none_or(|s| s == stream_id);
            }
            frame_type::GOAWAY => out.complete = true,
            _ => {}
        }
        if block.len() > limits.max_header_block {
            return Err(FingerprintError::LimitExceeded("HTTP/2 header block"));
        }
        if flags & FLAG_END_HEADERS != 0
            && let Some(b) = in_block.take_if(|b| b.stream_id == stream_id)
        {
            let fields = hpack.decode_block(&block)?;
            if b.first {
                if is_interim(&fields) {
                    response_stream = Some(b.stream_id);
                } else {
                    out.headers = fields;
                }
            }
            out.complete |= b.ends;
        }
        if out.complete && in_block.is_none() {
            return Ok(out);
        }
    }
}

fn token(f: &Http2FrameSummary) -> String {
    let ack = f.flags & FLAG_ACK != 0;
    let name = match f.frame_type {
        frame_type::SETTINGS => {
            if ack {
                "SA"
            } else {
                "S"
            }
        }
        frame_type::PING => {
            if ack {
                "PA"
            } else {
                "PI"
            }
        }
        frame_type::WINDOW_UPDATE => {
            if f.stream_id == 0 {
                "W"
            } else {
                "WS"
            }
        }
        frame_type::DATA => "D",
        frame_type::HEADERS => "H",
        frame_type::PRIORITY => "Y",
        frame_type::RST_STREAM => "R",
        frame_type::PUSH_PROMISE => "P",
        frame_type::GOAWAY => "G",
        frame_type::CONTINUATION => "C",
        n => return format!("X{n}"),
    };
    let ends = matches!(f.frame_type, frame_type::DATA | frame_type::HEADERS)
        && f.flags & FLAG_END_STREAM != 0;
    if ends {
        format!("{name}/e")
    } else {
        name.to_owned()
    }
}

/// The `SETTINGS|WINDOW_UPDATE|FRAMES` string.
pub fn server_string(p: &ParsedHttp2Server) -> String {
    let settings = p
        .settings
        .iter()
        .map(|(id, v)| format!("{id}:{v}"))
        .collect::<Vec<_>>()
        .join(";");
    let window = p
        .window_update
        .map_or_else(|| "00".to_owned(), |w| w.to_string());
    let frames = p.frames.iter().map(token).collect::<Vec<_>>().join(",");
    format!("{settings}|{window}|{frames}")
}

/// HTTP/2 server fingerprint of the server's bytes (see [`parse_server_stream`]): value =
/// MD5 of [`server_string`]. Fails if the first response does not end in `bytes`.
///
/// Details: `header_order` (field names of the first response), `representations` (their
/// HPACK representations), `frame_lengths`, `anomalies`.
pub fn http2_server_fingerprint(
    bytes: &[u8],
    limits: &Http2Limits,
) -> Result<Fingerprint, FingerprintError> {
    let p = parse_server_stream(bytes, limits)?;
    if !p.complete {
        return Err(FingerprintError::Truncated("HTTP/2 first response"));
    }
    let s = server_string(&p);
    let names: Vec<String> = p.headers.iter().map(|h| h.name.clone()).collect();
    let reps: Vec<_> = p.headers.iter().map(|h| h.representation).collect();
    let lengths: Vec<u32> = p.frames.iter().map(|f| f.length).collect();
    Ok(
        Fingerprint::new(FingerprintKind::Http2Server, md5_hex(s.as_bytes()), Some(s))
            .with_detail("header_order", names)
            .with_detail(
                "representations",
                serde_json::to_value(reps).unwrap_or(serde_json::Value::Null),
            )
            .with_detail("frame_lengths", lengths)
            .with_detail("anomalies", p.anomalies),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(out: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
        let len = u32::try_from(payload.len()).unwrap();
        out.extend_from_slice(&len.to_be_bytes()[1..]);
        out.extend_from_slice(&[ftype, flags]);
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.extend_from_slice(payload);
    }

    fn fields(p: &ParsedHttp2Server) -> Vec<(&str, &str)> {
        p.headers
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str()))
            .collect()
    }

    /// `:status 103` and `link: a`, both entering the dynamic table.
    const EARLY_HINTS: &[u8] = b"\x48\x03103\x40\x04link\x01a";
    /// `:status 200`, then the newest entry of the dynamic table.
    const OK_AND_NEWEST: &[u8] = b"\x88\xbe";

    #[test]
    fn an_interim_response_is_not_the_first_response() {
        let mut bytes = Vec::new();
        frame(&mut bytes, frame_type::SETTINGS, 0, 0, &[]);
        frame(
            &mut bytes,
            frame_type::HEADERS,
            FLAG_END_HEADERS,
            1,
            EARLY_HINTS,
        );
        // Another stream ending does not end the response that has begun.
        let mut other = bytes.clone();
        frame(&mut other, frame_type::DATA, FLAG_END_STREAM, 3, b"x");
        let p = parse_server_stream(&other, &Http2Limits::default()).unwrap();
        assert!(!p.complete && p.headers.is_empty(), "{p:?}");

        frame(
            &mut bytes,
            frame_type::HEADERS,
            FLAG_END_HEADERS,
            1,
            OK_AND_NEWEST,
        );
        frame(&mut bytes, frame_type::DATA, FLAG_END_STREAM, 1, b"x");
        let p = parse_server_stream(&bytes, &Http2Limits::default()).unwrap();
        assert!(p.complete);
        assert_eq!(fields(&p), [(":status", "200"), ("link", "a")]);
    }

    #[test]
    fn a_promised_request_enters_the_dynamic_table() {
        let mut bytes = Vec::new();
        frame(&mut bytes, frame_type::SETTINGS, 0, 0, &[]);
        // Promised stream 2: `:method GET` and `x-push: 1`.
        let promise = b"\x00\x00\x00\x02\x82\x40\x06x-push\x011";
        frame(
            &mut bytes,
            frame_type::PUSH_PROMISE,
            FLAG_END_HEADERS,
            1,
            promise,
        );
        frame(
            &mut bytes,
            frame_type::HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            OK_AND_NEWEST,
        );
        let p = parse_server_stream(&bytes, &Http2Limits::default()).unwrap();
        assert!(p.complete);
        assert_eq!(fields(&p), [(":status", "200"), ("x-push", "1")]);
    }
}
