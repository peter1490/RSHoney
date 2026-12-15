//! Translating answers to the wire engines, and reading HTTP/1 responses (twin answers).
//!
//! HTTP/1: the profile's plan is written as its exact bytes (`ResponsePlan::wire_bytes`),
//! with its delay and connection fate. Delays are rounded *up* to whole milliseconds (the
//! wire engine's unit).
//!
//! HTTP/2: the message's status, headers (names lower-cased, connection-specific fields
//! dropped, as RFC 9113 requires) and body are sent through the HTTP/2 persona's framing.

use std::time::Duration;

use bytes::Bytes;
use rsh_http::{After, Payload, ResponsePlan as H1Plan, Segment};
use rsh_http2::{ErrorCode, Response as H2Response, ResponseField, ResponsePlan as H2Plan};
use rsh_profile::{ConnectionDisposition, PlannedHeader, PlannedMessage, ResponsePlan};
use rsh_twin::ResponseBoundary;

/// Largest head parsed from a twin response.
const MAX_HEAD: usize = 64 * 1024;
/// Most header fields read from a twin response.
const MAX_FIELDS: usize = 256;

/// Milliseconds, rounded up.
pub fn ceil_ms(d: Duration) -> u64 {
    let ms = d.as_millis();
    let extra = u128::from(!d.subsec_nanos().is_multiple_of(1_000_000));
    u64::try_from(ms.saturating_add(extra)).unwrap_or(u64::MAX)
}

fn after(c: ConnectionDisposition) -> After {
    match c {
        ConnectionDisposition::KeepAlive => After::KeepAlive,
        ConnectionDisposition::Close => After::Close,
        ConnectionDisposition::Reset => After::Reset,
        ConnectionDisposition::Hang(d) => After::Hang {
            duration_ms: ceil_ms(d),
        },
    }
}

/// The HTTP/1 plan for a profile answer.
pub fn to_h1(plan: &ResponsePlan) -> H1Plan {
    let response = match &plan.message {
        None => Payload::None,
        Some(m) => Payload::Raw {
            segments: vec![Segment::new(Bytes::from(m.wire_bytes()))],
        },
    };
    H1Plan {
        delay_ms: ceil_ms(plan.delay),
        interim: Vec::new(),
        response,
        after: after(plan.connection),
    }
}

/// The HTTP/1 plan for raw bytes (a twin's answer), keeping the connection open.
pub fn raw_h1(bytes: Bytes, close: bool) -> H1Plan {
    H1Plan {
        delay_ms: 0,
        interim: Vec::new(),
        response: if bytes.is_empty() {
            Payload::None
        } else {
            Payload::Raw {
                segments: vec![Segment::new(bytes)],
            }
        },
        after: if close {
            After::Close
        } else {
            After::KeepAlive
        },
    }
}

/// Closes without answering.
pub fn close_h1() -> H1Plan {
    H1Plan {
        delay_ms: 0,
        interim: Vec::new(),
        response: Payload::None,
        after: After::Close,
    }
}

const HOP_BY_HOP: [&str; 6] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
];

fn h2_fields<'a>(headers: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Vec<ResponseField> {
    headers
        .filter(|(n, _)| {
            let lower = n.to_ascii_lowercase();
            !HOP_BY_HOP.iter().any(|h| h.as_bytes() == lower.as_slice())
        })
        .map(|(n, v)| {
            ResponseField::new(
                Bytes::from(n.to_ascii_lowercase()),
                Bytes::copy_from_slice(v),
            )
        })
        .collect()
}

/// The HTTP/2 plan for a profile answer.
pub fn to_h2(plan: &ResponsePlan) -> H2Plan {
    let delay_ms = ceil_ms(plan.delay);
    match plan.connection {
        ConnectionDisposition::Reset => {
            return H2Plan::Reset {
                code: ErrorCode::INTERNAL_ERROR,
                delay_ms,
            };
        }
        ConnectionDisposition::Hang(_) => return H2Plan::NoResponse,
        _ => {}
    }
    let parsed = match &plan.message {
        None => {
            return H2Plan::Close { delay_ms };
        }
        // A status line without a code cannot be expressed in HTTP/2: the stream is reset.
        Some(PlannedMessage::Http(m)) => m.status_code.map(|status| ParsedResponse {
            status,
            headers: m
                .headers
                .iter()
                .filter_map(|h| match h {
                    PlannedHeader::Pair { name, value, .. } => Some((name.clone(), value.clone())),
                    PlannedHeader::Raw(raw) => split_raw_header(raw),
                })
                .collect(),
            body: m.body.clone(),
        }),
        Some(PlannedMessage::Raw(b)) => parse_response(b),
    };
    match parsed {
        Some(p) => {
            let mut r = H2Response::new(p.status);
            r.headers = h2_fields(p.headers.iter().map(|(n, v)| (n.as_ref(), v.as_ref())));
            r.body = p.body;
            r.delay_ms = delay_ms;
            H2Plan::Respond(r)
        }
        None => H2Plan::Reset {
            code: ErrorCode::INTERNAL_ERROR,
            delay_ms,
        },
    }
}

/// The HTTP/2 plan for an HTTP/1 response from a twin.
pub fn twin_to_h2(bytes: &[u8]) -> H2Plan {
    match parse_response(bytes) {
        Some(p) => {
            let mut r = H2Response::new(p.status);
            r.headers = h2_fields(p.headers.iter().map(|(n, v)| (n.as_ref(), v.as_ref())));
            r.body = p.body;
            H2Plan::Respond(r)
        }
        None => H2Plan::Reset {
            code: ErrorCode::INTERNAL_ERROR,
            delay_ms: 0,
        },
    }
}

fn split_raw_header(raw: &Bytes) -> Option<(Bytes, Bytes)> {
    let line = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw);
    let colon = line.iter().position(|&b| b == b':')?;
    let name = line.get(..colon)?;
    let value = line.get(colon.saturating_add(1)..)?.trim_ascii();
    Some((Bytes::copy_from_slice(name), Bytes::copy_from_slice(value)))
}

/// An HTTP/1 response read back from bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedResponse {
    /// Status code.
    pub status: u16,
    /// Header fields in order.
    pub headers: Vec<(Bytes, Bytes)>,
    /// Decoded body (de-chunked).
    pub body: Bytes,
}

fn head_end(b: &[u8]) -> Option<(usize, usize)> {
    let limit = b.len().min(MAX_HEAD);
    let window = b.get(..limit)?;
    if let Some(i) = window.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((i, i.saturating_add(4)));
    }
    window
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|i| (i, i.saturating_add(2)))
}

struct Head {
    status: u16,
    headers: Vec<(Bytes, Bytes)>,
    body_start: usize,
}

fn parse_head(b: &[u8]) -> Option<Head> {
    let (end, body_start) = head_end(b)?;
    let head = b.get(..end)?;
    let mut lines = head.split(|&c| c == b'\n');
    let status_line = lines.next()?;
    let mut parts = status_line.split(|&c| c == b' ');
    let version = parts.next()?;
    if !version.starts_with(b"HTTP/") {
        return None;
    }
    let code = parts.next()?;
    let status: u16 = std::str::from_utf8(code).ok()?.trim().parse().ok()?;
    let mut headers = Vec::new();
    for line in lines.take(MAX_FIELDS) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(c) = line.iter().position(|&x| x == b':') {
            let name = line.get(..c)?;
            let value = line.get(c.saturating_add(1)..)?.trim_ascii();
            headers.push((Bytes::copy_from_slice(name), Bytes::copy_from_slice(value)));
        }
    }
    Some(Head {
        status,
        headers,
        body_start,
    })
}

fn header<'a>(h: &'a [(Bytes, Bytes)], name: &str) -> Option<&'a Bytes> {
    h.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, v)| v)
}

fn content_length(h: &[(Bytes, Bytes)]) -> Option<usize> {
    std::str::from_utf8(header(h, "content-length")?)
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn is_chunked(h: &[(Bytes, Bytes)]) -> bool {
    header(h, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().windows(7).any(|w| w == b"chunked"))
}

/// Decodes a chunked body; `Some((body, consumed))` once the last chunk and trailers are in.
fn dechunk(b: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = b.get(pos..)?;
        let eol = rest.windows(2).position(|w| w == b"\r\n")?;
        let line = rest.get(..eol)?;
        let size_txt = line.split(|&c| c == b';').next()?;
        let size = usize::from_str_radix(std::str::from_utf8(size_txt).ok()?.trim(), 16).ok()?;
        pos = pos.checked_add(eol)?.checked_add(2)?;
        if size == 0 {
            // Trailers until an empty line.
            loop {
                let rest = b.get(pos..)?;
                let eol = rest.windows(2).position(|w| w == b"\r\n")?;
                pos = pos.checked_add(eol)?.checked_add(2)?;
                if eol == 0 {
                    return Some((out, pos));
                }
            }
        }
        let data = b.get(pos..pos.checked_add(size)?)?;
        out.extend_from_slice(data);
        pos = pos.checked_add(size)?.checked_add(2)?;
        if pos > b.len() {
            return None;
        }
    }
}

/// Parses a complete HTTP/1 response (final response; interim 1xx responses are skipped).
pub fn parse_response(b: &[u8]) -> Option<ParsedResponse> {
    let mut start = 0usize;
    for _ in 0..8 {
        let rest = b.get(start..)?;
        let head = parse_head(rest)?;
        let body_bytes = rest.get(head.body_start..)?;
        if (100..200).contains(&head.status) {
            start = start.checked_add(head.body_start)?;
            continue;
        }
        let body = if is_chunked(&head.headers) {
            Bytes::from(dechunk(body_bytes).map(|(d, _)| d).unwrap_or_default())
        } else if let Some(n) = content_length(&head.headers) {
            Bytes::copy_from_slice(body_bytes.get(..n.min(body_bytes.len()))?)
        } else {
            Bytes::copy_from_slice(body_bytes)
        };
        return Some(ParsedResponse {
            status: head.status,
            headers: head.headers,
            body,
        });
    }
    None
}

/// Status code of the first final response in `b`, if readable.
pub fn status_of(b: &[u8]) -> Option<u16> {
    parse_response(b).map(|p| p.status)
}

/// Tells the twin relay when an HTTP/1 response is complete.
#[derive(Debug, Clone, Copy)]
pub struct Http1Boundary {
    /// The request was HEAD: no body follows the head.
    pub head_request: bool,
}

impl ResponseBoundary for Http1Boundary {
    fn is_complete(&self, response: &[u8]) -> bool {
        let mut start = 0usize;
        for _ in 0..8 {
            let Some(rest) = response.get(start..) else {
                return false;
            };
            let Some(head) = parse_head(rest) else {
                return false;
            };
            if (100..200).contains(&head.status) {
                start = start.saturating_add(head.body_start);
                continue;
            }
            if self.head_request || head.status == 204 || head.status == 304 {
                return true;
            }
            let body = rest.get(head.body_start..).unwrap_or_default();
            if is_chunked(&head.headers) {
                return dechunk(body).is_some();
            }
            return match content_length(&head.headers) {
                Some(n) => body.len() >= n,
                // Close-delimited: complete when the twin closes or goes quiet.
                None => false,
            };
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceil_ms_rounds_up() {
        assert_eq!(ceil_ms(Duration::from_micros(800)), 1);
        assert_eq!(ceil_ms(Duration::from_millis(5)), 5);
        assert_eq!(ceil_ms(Duration::ZERO), 0);
    }

    #[test]
    fn boundary_handles_length_chunked_and_interim() {
        let b = Http1Boundary {
            head_request: false,
        };
        assert!(!b.is_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"));
        assert!(b.is_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert!(b.is_complete(chunked));
        assert!(!b.is_complete(&chunked[..chunked.len() - 2]));
        assert!(b.is_complete(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"));
        assert!(!b.is_complete(b"HTTP/1.1 200 OK\r\n\r\nclose-delimited"));
        let p = parse_response(chunked).expect("parse");
        assert_eq!(p.status, 200);
        assert_eq!(p.body.as_ref(), b"abc");
    }

    #[test]
    fn h2_translation_drops_connection_fields() {
        let plan = twin_to_h2(
            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nX-A: b\r\nContent-Length: 2\r\n\r\nno",
        );
        match plan {
            H2Plan::Respond(r) => {
                assert_eq!(r.status, 404);
                assert!(r.headers.iter().all(|f| f.name.as_ref() != b"connection"));
                assert!(r.headers.iter().any(|f| f.name.as_ref() == b"x-a"));
                assert_eq!(r.body.as_ref(), b"no");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
