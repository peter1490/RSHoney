//! HTTP/2 client fingerprint in the notation of Akamai's "Passive Fingerprinting of HTTP/2
//! Clients" (Black Hat EU 2017), as popularised by public fingerprinting services:
//!
//! `SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_HEADER_ORDER`
//!
//! * `SETTINGS`: `id:value` pairs in the order sent in the client's first SETTINGS frame,
//!   joined by `;` (empty if the frame was empty);
//! * `WINDOW_UPDATE`: the connection-level increment sent before the first HEADERS, or `00`;
//! * `PRIORITY`: each PRIORITY frame sent before the first HEADERS as
//!   `stream:exclusive:depends_on:weight`, joined by `,`, or `0`. The weight is the
//!   *effective* weight 1–256, i.e. the wire octet + 1;
//! * `PSEUDO_HEADER_ORDER`: the first HEADERS block's pseudo-headers, each abbreviated to the
//!   character after `:` (`m,a,s,p`), joined by `,`.
//!
//! The value is the MD5 of that string. The fields come either from an HTTP/2 engine that
//! already decoded the frames ([`Http2ClientPreface`] built by hand), or from the raw bytes
//! of the client's side of the connection through [`parse_client_preface`]: a frame reader
//! and an HPACK decoder (static and dynamic tables, Huffman), bounded by [`Http2Limits`].

use serde::{Deserialize, Serialize};

use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::md5_hex;

mod frames;
mod hpack;
mod hpack_tables;
mod server;

pub use frames::{
    CLIENT_MAGIC, Http2FrameSummary, Http2Limits, ParsedHttp2Client, frame_type,
    parse_client_preface,
};
pub use hpack::{HpackDecoder, HpackLimits, HpackRepresentation, Http2HeaderField};
pub use server::{ParsedHttp2Server, http2_server_fingerprint, parse_server_stream, server_string};

/// One PRIORITY frame (or HEADERS priority block) as seen on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Priority {
    /// Stream the frame applies to.
    pub stream_id: u32,
    /// Exclusive flag.
    pub exclusive: bool,
    /// Stream dependency.
    pub depends_on: u32,
    /// Weight octet as on the wire (0–255; effective weight is this + 1).
    pub weight: u8,
}

/// The parsed opening of an HTTP/2 client connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Http2ClientPreface {
    /// SETTINGS parameters in wire order.
    pub settings: Vec<(u16, u32)>,
    /// Connection-level WINDOW_UPDATE increment, if one was sent before the first HEADERS.
    pub window_update: Option<u32>,
    /// PRIORITY frames sent before the first HEADERS, in order.
    pub priorities: Vec<Http2Priority>,
    /// Pseudo-header names of the first HEADERS block, in order (`:method`…).
    pub pseudo_headers: Vec<String>,
}

/// The Akamai-notation string.
pub fn akamai_string(p: &Http2ClientPreface) -> String {
    let settings = p
        .settings
        .iter()
        .map(|(id, v)| format!("{id}:{v}"))
        .collect::<Vec<_>>()
        .join(";");
    let wu = p
        .window_update
        .map_or_else(|| "00".to_owned(), |w| w.to_string());
    let prio = if p.priorities.is_empty() {
        "0".to_owned()
    } else {
        p.priorities
            .iter()
            .map(|x| {
                format!(
                    "{}:{}:{}:{}",
                    x.stream_id,
                    u8::from(x.exclusive),
                    x.depends_on,
                    u16::from(x.weight) + 1
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let pseudo = p
        .pseudo_headers
        .iter()
        .map(|h| {
            h.strip_prefix(':')
                .unwrap_or(h)
                .chars()
                .next()
                .map_or_else(String::new, |c| c.to_string())
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{settings}|{wu}|{prio}|{pseudo}")
}

/// HTTP/2 fingerprint as a uniform [`Fingerprint`]: value = MD5 of the Akamai string.
pub fn http2_fingerprint(p: &Http2ClientPreface) -> Fingerprint {
    let s = akamai_string(p);
    Fingerprint::new(FingerprintKind::Http2Akamai, md5_hex(s.as_bytes()), Some(s))
}

impl Http2ClientPreface {
    /// Reads the fingerprint fields from the raw bytes of the client's side of an HTTP/2
    /// connection (see [`parse_client_preface`]). Fails if the first header block is not
    /// complete in `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FingerprintError> {
        let p = parse_client_preface(bytes, &Http2Limits::default())?;
        if !p.complete {
            return Err(FingerprintError::Truncated("HTTP/2 first header block"));
        }
        Ok(p.preface)
    }
}

/// HTTP/2 fingerprint of the raw bytes of a client connection. Fails if the first header
/// block is not complete.
///
/// Details: `magic` (the input started with the client preface), `frames` (`type:flags:stream`
/// of each frame up to the first header block), `headers_priority`
/// (`stream:exclusive:depends_on:weight` of the HEADERS priority block, effective weight),
/// `header_order` (every field name of the first block), `representations` (HPACK
/// representation of each field), `window_updates`, `table_size_updates`, `anomalies`.
pub fn http2_fingerprint_from_bytes(
    bytes: &[u8],
    limits: &Http2Limits,
) -> Result<Fingerprint, FingerprintError> {
    let p = parse_client_preface(bytes, limits)?;
    if !p.complete {
        return Err(FingerprintError::Truncated("HTTP/2 first header block"));
    }
    let frames: Vec<String> = p
        .frames
        .iter()
        .map(|f| format!("{}:{}:{}", f.frame_type, f.flags, f.stream_id))
        .collect();
    let headers_priority = p.headers_priority.map(|x| {
        format!(
            "{}:{}:{}:{}",
            x.stream_id,
            u8::from(x.exclusive),
            x.depends_on,
            u16::from(x.weight).saturating_add(1)
        )
    });
    let names: Vec<String> = p.headers.iter().map(|h| h.name.clone()).collect();
    let reps: Vec<HpackRepresentation> = p.headers.iter().map(|h| h.representation).collect();
    Ok(http2_fingerprint(&p.preface)
        .with_detail("magic", p.magic)
        .with_detail("frames", frames)
        .with_detail("headers_priority", headers_priority)
        .with_detail("header_order", names)
        .with_detail(
            "representations",
            serde_json::to_value(reps).unwrap_or(serde_json::Value::Null),
        )
        .with_detail("window_updates", p.window_updates)
        .with_detail("table_size_updates", p.table_size_updates)
        .with_detail("anomalies", p.anomalies))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notation_hand_derived() {
        // Hand-derived from the notation's definition (no published vector reproduced).
        let p = Http2ClientPreface {
            settings: vec![(1, 65536), (4, 131_072), (5, 16384)],
            window_update: Some(12_517_377),
            priorities: vec![
                Http2Priority {
                    stream_id: 3,
                    exclusive: false,
                    depends_on: 0,
                    weight: 200,
                },
                Http2Priority {
                    stream_id: 9,
                    exclusive: true,
                    depends_on: 7,
                    weight: 0,
                },
            ],
            pseudo_headers: vec![
                ":method".into(),
                ":path".into(),
                ":authority".into(),
                ":scheme".into(),
            ],
        };
        assert_eq!(
            akamai_string(&p),
            "1:65536;4:131072;5:16384|12517377|3:0:0:201,9:1:7:1|m,p,a,s"
        );
        let empty = Http2ClientPreface::default();
        assert_eq!(akamai_string(&empty), "|00|0|");
    }
}
