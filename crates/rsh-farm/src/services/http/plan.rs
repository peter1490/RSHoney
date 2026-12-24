//! Translating answers to the wire engines, and reading HTTP/1 responses (twin answers).
//!
//! HTTP/1: the profile's plan is written as its exact bytes (`ResponsePlan::wire_bytes`),
//! with its delay and connection fate. When the route's latency class splits the answer's
//! timing (`annotations.timing`, rsh-profile's `TimingPlan`), the bytes are cut into write
//! segments: the head (with the first chunk of a chunked body) after the first-byte delay,
//! each further chunk after its gap, and the last part (the terminating chunk and trailers,
//! or the body of any other framing) after the last-byte pause. Without a timing plan the
//! answer is one write, as before. Delays are rounded *up* to whole milliseconds (the wire
//! engine's unit); parts whose pause rounds to zero are merged into the write before them.
//! Interim (1xx) responses of the answer (`ResponsePlan::interim`, rsh-profile FORMAT.md
//! §7.8) become the engine's interim writes, each after its own pause (the first counted
//! from the end of the request), and the answer follows the last one after what remains of
//! the answer's delay (`ResponsePlan::delay_after_interim`). Those the runtime gives on the
//! head (`HeadCheck::interim`, `before: body`) are written before the body is read
//! ([`interim_h1`]).
//!
//! HTTP/2: the message's status, headers (names lower-cased, connection-specific fields
//! dropped, as RFC 9113 requires) and body are sent through the HTTP/2 persona's framing
//! (`data.max_frame_size`). HTTP/2 has no chunks: a timing plan's first-byte delay goes
//! before HEADERS and the rest of its time (chunk gaps and last-byte pause) is spread
//! evenly over the DATA frames of the body (the engine has one delay for every DATA frame).
//! Interim responses go over HTTP/2 through a request's writer, which the engine gives for
//! a request with a body: [`interim_h2`] is what to write, each after its pause, and the
//! answer then follows after what remains of its delay. The engine takes only a plan for a
//! request without a body and its plans have no 1xx HEADERS: those interim responses are not
//! sent (the event says how many), and the answer keeps its whole delay.
//!
//! Twin answers (and raw profile answers) are read with rsh-http's response parser
//! ([`rsh_http::parse_response`]): its framing rules (HEAD, 1xx, 204/304, CONNECT tunnels,
//! chunked with trailers, close-delimited), its limits and its anomaly checks.

use std::time::Duration;

use bytes::Bytes;
use rsh_http::{
    After, Interim, ParsedResponse, Payload, ResponseContext, ResponseFraming, ResponseHead,
    ResponseLimits, ResponseParse, ResponsePlan as H1Plan, Segment,
};
use rsh_http2::{ErrorCode, Response as H2Response, ResponseField, ResponsePlan as H2Plan};
use rsh_profile::{
    ConnectionDisposition, Framing, HttpMessage, InterimResponse, PlannedHeader, PlannedMessage,
    ResponsePlan, TimingPlan,
};
use rsh_twin::ResponseBoundary;

/// Most write segments one paced answer is cut into; further chunks join the last one.
const MAX_SEGMENTS: usize = 4096;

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

/// Length of a chunk-size line as rsh-profile writes it (`{n:0width$x}`).
fn size_line_len(n: usize, width: usize) -> usize {
    let mut digits = 1usize;
    let mut v = n >> 4;
    while v > 0 {
        digits = digits.saturating_add(1);
        v >>= 4;
    }
    digits.max(width)
}

/// Where a structured message's wire bytes are cut, and the pause before each part:
/// `(end offset, pause before the part)`, the first part (head) without pause. `None` when
/// the message has nothing to pace (a body-less answer).
fn paced_parts(m: &HttpMessage, timing: &TimingPlan) -> Option<Vec<(usize, Duration)>> {
    let mut head = m.clone();
    head.body = Bytes::new();
    head.framing = Framing::NoBody;
    let head_len = head.wire_bytes().len();
    let mut parts = Vec::new();
    match &m.framing {
        Framing::NoBody => return None,
        Framing::ContentLength | Framing::CloseDelimited => {
            if m.body.is_empty() {
                return None;
            }
            parts.push((head_len, Duration::ZERO));
            parts.push((head_len.checked_add(m.body.len())?, timing.last_byte));
        }
        Framing::Chunked(c) => {
            // Mirrors `HttpMessage::wire_bytes`: empty chunks are skipped and the bytes the
            // sizes do not cover go in a last chunk.
            let len = m.body.len();
            let mut pos = 0usize;
            let mut end = head_len;
            let mut chunk = 0usize;
            let sizes = c.sizes.iter().copied().chain(std::iter::once(usize::MAX));
            for size in sizes {
                let stop = pos.saturating_add(size).min(len);
                let n = stop.saturating_sub(pos);
                if n == 0 {
                    continue;
                }
                let wire = size_line_len(n, c.width)
                    .checked_add(2)?
                    .checked_add(n)?
                    .checked_add(2)?;
                end = end.checked_add(wire)?;
                if chunk == 0 || parts.len() >= MAX_SEGMENTS {
                    // The first chunk goes with the head; past the cap, chunks join the last
                    // part already cut.
                    match parts.last_mut() {
                        Some(last) => last.0 = end,
                        None => parts.push((end, Duration::ZERO)),
                    }
                } else {
                    let gap = timing
                        .chunk_gaps
                        .get(chunk.saturating_sub(1))
                        .copied()
                        .unwrap_or_default();
                    parts.push((end, gap));
                }
                chunk = chunk.saturating_add(1);
                pos = stop;
            }
            if parts.is_empty() {
                parts.push((head_len, Duration::ZERO));
            }
            // The terminating chunk, trailers and the final CRLF: the rest of the bytes.
            parts.push((usize::MAX, timing.last_byte));
        }
    }
    Some(parts)
}

/// The write segments of `wire` cut at `parts` (see [`paced_parts`]); `None` when the cut
/// does not cover the bytes exactly.
fn segments(wire: &Bytes, parts: &[(usize, Duration)]) -> Option<Vec<Segment>> {
    // (start, end, pause in ms) of each write.
    let mut cuts: Vec<(usize, usize, u64)> = Vec::with_capacity(parts.len());
    let mut start = 0usize;
    for (i, (end, pause)) in parts.iter().enumerate() {
        let end = if *end == usize::MAX && i.saturating_add(1) == parts.len() {
            wire.len()
        } else {
            *end
        };
        if end < start || end > wire.len() {
            return None;
        }
        if end == start {
            continue;
        }
        let delay = ceil_ms(*pause);
        match cuts.last_mut() {
            // Without a pause, a part goes in the same write as the one before.
            Some(last) if delay == 0 => last.1 = end,
            Some(_) => cuts.push((start, end, delay)),
            None => cuts.push((start, end, 0)),
        }
        start = end;
    }
    if start != wire.len() {
        return None;
    }
    Some(
        cuts.into_iter()
            .map(|(s, e, d)| Segment::delayed(d, wire.slice(s..e)))
            .collect(),
    )
}

/// The HTTP/1 engine's interim writes for interim responses of the profile: each its exact
/// bytes after its pause.
pub fn interim_h1(interim: &[InterimResponse]) -> Vec<Interim> {
    interim
        .iter()
        .map(|i| Interim {
            delay_ms: ceil_ms(i.delay),
            payload: Payload::Raw {
                segments: vec![Segment::new(Bytes::from(i.message.wire_bytes()))],
            },
        })
        .collect()
}

/// The HTTP/1 plan for a profile answer.
pub fn to_h1(plan: &ResponsePlan) -> H1Plan {
    let mut response = match &plan.message {
        None => Payload::None,
        Some(m) => {
            let wire = Bytes::from(m.wire_bytes());
            let paced = match (m, &plan.annotations.timing) {
                (PlannedMessage::Http(h), Some(t)) => {
                    paced_parts(h, t).and_then(|p| segments(&wire, &p))
                }
                _ => None,
            };
            Payload::Raw {
                segments: paced.unwrap_or_else(|| vec![Segment::new(wire)]),
            }
        }
    };
    let interim = interim_h1(&plan.interim);
    let delay_ms = if interim.is_empty() {
        ceil_ms(plan.delay)
    } else {
        // The first interim response's pause counts from the end of the request; the answer
        // follows the last one after what remains of its delay.
        let rest = ceil_ms(plan.delay_after_interim());
        if rest > 0 {
            match &mut response {
                Payload::Raw { segments } => {
                    if let Some(first) = segments.first_mut() {
                        first.delay_ms = first.delay_ms.saturating_add(rest);
                    }
                }
                // A silent answer still waits before its connection fate.
                Payload::None => {
                    response = Payload::Raw {
                        segments: vec![Segment::delayed(rest, Bytes::new())],
                    };
                }
                Payload::Message(_) => {}
            }
        }
        0
    };
    H1Plan {
        delay_ms,
        interim,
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

/// The (name, value) pairs of a parsed head, in order (lines without a colon left out).
pub fn head_fields(head: &ResponseHead) -> Vec<(Bytes, Bytes)> {
    head.headers
        .iter()
        .filter(|h| h.has_colon)
        .map(|h| (h.name.bytes().clone(), h.value.bytes().clone()))
        .collect()
}

/// The pause before each DATA frame that spreads `timing`'s body time over a body of
/// `body_len` bytes sent in frames of at most `max_frame` bytes.
fn data_delay(timing: &TimingPlan, body_len: usize, max_frame: u32) -> u64 {
    if body_len == 0 {
        return 0;
    }
    let total = timing
        .chunk_gaps
        .iter()
        .fold(timing.last_byte, |acc, g| acc.saturating_add(*g));
    let frame = usize::try_from(max_frame.max(1)).unwrap_or(usize::MAX);
    let frames = body_len.div_ceil(frame).max(1);
    let frames = u32::try_from(frames).unwrap_or(u32::MAX);
    ceil_ms(total / frames)
}

/// A status code, header fields and body, as [`to_h2`] reads them from a planned answer.
type H2Parts = (u16, Vec<(Bytes, Bytes)>, Bytes);

/// What a request's writer of the HTTP/2 engine sends for interim responses of the profile:
/// for each, the pause before it, its status and its fields. A status outside 1xx, and `101`,
/// which HTTP/2 does not have, are left out.
pub fn interim_h2(interim: &[InterimResponse]) -> Vec<(Duration, u16, Vec<ResponseField>)> {
    interim
        .iter()
        .filter_map(|i| {
            let status = i
                .message
                .status_code
                .filter(|s| (100..200).contains(s) && *s != 101)?;
            let headers: Vec<(Bytes, Bytes)> = i
                .message
                .headers
                .iter()
                .filter_map(|h| match h {
                    PlannedHeader::Pair { name, value, .. } => Some((name.clone(), value.clone())),
                    PlannedHeader::Raw(raw) => split_raw_header(raw),
                })
                .collect();
            let fields = h2_fields(headers.iter().map(|(n, v)| (n.as_ref(), v.as_ref())));
            Some((i.delay, status, fields))
        })
        .collect()
}

/// The HTTP/2 plan for a profile answer; `max_frame` is the persona's
/// `data.max_frame_size` (to spread a timing plan over the DATA frames), `head_request`
/// whether it answers a `HEAD` (which never gets a body).
pub fn to_h2(plan: &ResponsePlan, max_frame: u32, head_request: bool) -> H2Plan {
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
    let parsed: Option<H2Parts> = match &plan.message {
        None => {
            return H2Plan::Close { delay_ms };
        }
        // A status line without a code cannot be expressed in HTTP/2: the stream is reset.
        Some(PlannedMessage::Http(m)) => m.status_code.map(|status| {
            (
                status,
                m.headers
                    .iter()
                    .filter_map(|h| match h {
                        PlannedHeader::Pair { name, value, .. } => {
                            Some((name.clone(), value.clone()))
                        }
                        PlannedHeader::Raw(raw) => split_raw_header(raw),
                    })
                    .collect(),
                if head_request || m.framing == Framing::NoBody {
                    Bytes::new()
                } else {
                    m.body.clone()
                },
            )
        }),
        Some(PlannedMessage::Raw(b)) => read_response(b, head_request).and_then(|p| {
            p.head
                .status_code
                .map(|s| (s, head_fields(&p.head), p.body.data.into_bytes()))
        }),
    };
    match parsed {
        Some((status, headers, body)) => {
            let mut r = H2Response::new(status);
            r.headers = h2_fields(headers.iter().map(|(n, v)| (n.as_ref(), v.as_ref())));
            if let Some(t) = &plan.annotations.timing {
                r.data_delay_ms = data_delay(t, body.len(), max_frame);
            }
            r.body = body;
            r.delay_ms = delay_ms;
            H2Plan::Respond(r)
        }
        None => H2Plan::Reset {
            code: ErrorCode::INTERNAL_ERROR,
            delay_ms,
        },
    }
}

/// The HTTP/2 plan for an HTTP/1 response from a twin: reset when the twin's answer could
/// not be read whole.
pub fn twin_to_h2(answer: &TwinAnswer) -> H2Plan {
    match answer
        .parsed
        .as_ref()
        .and_then(|p| p.head.status_code.map(|s| (s, p)))
    {
        Some((status, p)) => {
            let mut r = H2Response::new(status);
            let fields = head_fields(&p.head);
            r.headers = h2_fields(fields.iter().map(|(n, v)| (n.as_ref(), v.as_ref())));
            r.body = p.body.data.bytes().clone();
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

fn parse(b: &[u8], head_request: bool, at_eof: bool) -> ResponseParse {
    rsh_http::parse_response(
        b,
        &ResponseContext {
            head_request,
            connect_request: false,
            at_eof,
        },
        &ResponseLimits::default(),
    )
}

/// Reads a complete HTTP/1 response (the final one; interim 1xx responses are kept in
/// `interim`) from bytes that end where the stream ended.
pub fn read_response(b: &[u8], head_request: bool) -> Option<ParsedResponse> {
    match parse(b, head_request, true) {
        ResponseParse::Complete { response, .. } => Some(*response),
        _ => None,
    }
}

/// The head of the final response in `b`, also when its body is cut short.
pub fn read_head(b: &[u8]) -> Option<ResponseHead> {
    match parse(b, true, true) {
        ResponseParse::Complete { response, .. } => Some(response.head),
        _ => None,
    }
}

fn connection_close(head: &ResponseHead) -> bool {
    head.headers.iter().filter(|h| h.is("connection")).any(|h| {
        h.value
            .split(|&c| c == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"))
    })
}

/// A twin's HTTP/1 answer to one relayed request.
#[derive(Clone, Debug)]
pub struct TwinAnswer {
    /// What the client is sent: the twin's bytes up to the end of its response.
    pub bytes: Bytes,
    /// The client connection closes after it (close-delimited body, `Connection: close`, a
    /// tunnel, or an answer that could not be read whole).
    pub close: bool,
    /// The twin connection can carry the next request (a cleanly framed answer and nothing
    /// after it).
    pub reusable: bool,
    /// The response, when it was read whole.
    pub parsed: Option<Box<ParsedResponse>>,
    /// The final response's head, also when its body was cut short.
    pub head: Option<ResponseHead>,
}

impl TwinAnswer {
    /// Reads `bytes`, the twin's side of one exchange; `at_eof`: the twin closed or went
    /// quiet (a close-delimited body ends there), rather than the boundary completing.
    pub fn read(bytes: Bytes, head_request: bool, at_eof: bool) -> Self {
        let parsed = match parse(&bytes, head_request, at_eof) {
            ResponseParse::Incomplete if !at_eof => parse(&bytes, head_request, true),
            other => other,
        };
        match parsed {
            ResponseParse::Complete { response, consumed } => {
                let framed = !matches!(
                    response.framing,
                    ResponseFraming::CloseDelimited | ResponseFraming::Tunnel
                );
                let close = !framed || connection_close(&response.head);
                let whole = consumed >= bytes.len();
                let out = bytes.slice(..consumed.min(bytes.len()));
                Self {
                    bytes: out,
                    close,
                    // Bytes after the response leave the twin connection out of step.
                    reusable: !close && whole && !at_eof,
                    head: Some(response.head.clone()),
                    parsed: Some(response),
                }
            }
            ResponseParse::Incomplete | ResponseParse::Invalid { .. } => Self {
                head: read_head(&bytes),
                bytes,
                close: true,
                reusable: false,
                parsed: None,
            },
        }
    }

    /// Status code of the final response.
    pub fn status(&self) -> Option<u16> {
        self.head.as_ref().and_then(|h| h.status_code)
    }

    /// Decoded body length, when the response was read whole.
    pub fn body_len(&self) -> Option<usize> {
        self.parsed.as_ref().map(|p| p.body.data.len())
    }
}

/// Whether a twin's answer is delimited by the connection closing.
pub fn close_delimited(bytes: &[u8], head_request: bool) -> bool {
    TwinAnswer::read(Bytes::copy_from_slice(bytes), head_request, true).close
}

/// Tells the twin relay when an HTTP/1 response is complete (rsh-http's response framing;
/// a close-delimited body completes only when the twin closes or goes quiet).
#[derive(Debug, Clone, Copy)]
pub struct Http1Boundary {
    /// The request was HEAD: no body follows the head.
    pub head_request: bool,
}

impl ResponseBoundary for Http1Boundary {
    fn is_complete(&self, response: &[u8]) -> bool {
        matches!(
            parse(response, self.head_request, false),
            ResponseParse::Complete { .. }
        )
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
        let p = read_response(chunked, false).expect("parse");
        assert_eq!(p.head.status_code, Some(200));
        assert_eq!(p.body.data.as_slice(), b"abc");
    }

    #[test]
    fn h2_translation_drops_connection_fields() {
        let answer = TwinAnswer::read(
            Bytes::from_static(
                b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nX-A: b\r\nContent-Length: 2\r\n\r\nno",
            ),
            false,
            true,
        );
        match twin_to_h2(&answer) {
            H2Plan::Respond(r) => {
                assert_eq!(r.status, 404);
                assert!(r.headers.iter().all(|f| f.name.as_ref() != b"connection"));
                assert!(r.headers.iter().any(|f| f.name.as_ref() == b"x-a"));
                assert_eq!(r.body.as_ref(), b"no");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn close_delimited_answers() {
        assert!(close_delimited(b"HTTP/1.1 200 OK\r\n\r\nbody", false));
        assert!(!close_delimited(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody",
            false
        ));
        assert!(close_delimited(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbody",
            false
        ));
        assert!(!close_delimited(b"HTTP/1.1 204 No Content\r\n\r\n", false));
        assert!(!close_delimited(b"HTTP/1.1 200 OK\r\n\r\n", true));
    }
}
