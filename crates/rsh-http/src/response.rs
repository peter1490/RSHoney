//! A tolerant, lossless HTTP/1.x response parser, for relaying a twin's answers: where a
//! response ends (interim responses, `Content-Length`, chunked, close-delimited, tunnels)
//! and its parts as exact slices.
//!
//! The parser never panics and is bounded by [`ResponseLimits`]. It reports what it could not
//! read instead of guessing: a response it cannot delimit is [`ResponseParse::Invalid`] with
//! the reason, and a close-delimited body is complete only once the caller says the stream
//! ended.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::anomaly::{Anomaly, AnomalySink};
use crate::body::{BodyFraming, BodyProgress, BodyReader, parse_decimal};
use crate::head::{HeaderField, parse_fields, trim_ows};
use crate::policy::Limits;
use crate::raw::RawBytes;

/// Bounds of the response parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseLimits {
    /// Largest head (status line to the empty line), per response.
    pub max_head: usize,
    /// Largest decoded body.
    pub max_body: u64,
    /// Largest body on the wire (chunk framing included).
    pub max_body_wire: u64,
    /// Most interim (1xx) responses before the final one.
    pub max_interim: usize,
}

impl Default for ResponseLimits {
    fn default() -> Self {
        Self {
            max_head: 64 * 1024,
            max_body: 16 * 1024 * 1024,
            max_body_wire: 32 * 1024 * 1024,
            max_interim: 8,
        }
    }
}

/// What the parser needs to know about the request the response answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseContext {
    /// The request was `HEAD`: no body follows any head.
    pub head_request: bool,
    /// The request was `CONNECT`: a 2xx answer turns the connection into a tunnel.
    pub connect_request: bool,
    /// The stream has ended (the twin closed): a close-delimited body is complete.
    pub at_eof: bool,
}

/// How a response body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseFraming {
    /// No body (HEAD request, 1xx, 204, 304).
    None,
    ContentLength {
        len: u64,
    },
    Chunked,
    /// Until the connection closes.
    CloseDelimited,
    /// After a 2xx to CONNECT or a 101: the bytes that follow are no longer HTTP.
    Tunnel,
}

/// The head of one response, as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseHead {
    /// Every byte of the head, status line to the empty line.
    pub raw: RawBytes,
    /// The status line with its terminator.
    pub status_line: RawBytes,
    /// First token of the status line (`HTTP/1.1`).
    pub version: RawBytes,
    /// The status code token.
    pub status: RawBytes,
    /// `status` as a number when it is three digits.
    pub status_code: Option<u16>,
    /// The reason phrase (everything after the status code and one space).
    pub reason: RawBytes,
    /// Header fields in received order, original casing.
    pub headers: Vec<HeaderField>,
}

impl ResponseHead {
    /// The first field named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&HeaderField> {
        self.headers.iter().find(|h| h.is(name))
    }
}

/// A response body as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseBody {
    /// Exact wire bytes (chunk framing and trailers included).
    pub raw: RawBytes,
    /// Decoded payload.
    pub data: RawBytes,
    /// Trailer fields of a chunked body.
    pub trailers: Vec<HeaderField>,
}

/// A complete response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedResponse {
    /// Interim (1xx other than 101) responses before the final one, in order.
    pub interim: Vec<ResponseHead>,
    pub head: ResponseHead,
    pub framing: ResponseFraming,
    pub body: ResponseBody,
    /// Every byte of the exchange's responses, interim ones included.
    pub raw: RawBytes,
    /// Unusual framing found while reading (chunk errors, conflicting lengths...).
    pub anomalies: Vec<Anomaly>,
}

/// Result of [`parse_response`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseParse {
    /// A response and the number of input bytes it used. With
    /// [`ResponseFraming::Tunnel`], the bytes after `consumed` belong to the tunnel.
    Complete {
        response: Box<ParsedResponse>,
        consumed: usize,
    },
    /// More bytes are needed (or, for a close-delimited body, the end of the stream).
    Incomplete,
    /// The bytes cannot be read as a response within the limits.
    Invalid { reason: String },
}

/// Parses the response at the start of `input`.
pub fn parse_response(
    input: &[u8],
    ctx: &ResponseContext,
    limits: &ResponseLimits,
) -> ResponseParse {
    let all = Bytes::copy_from_slice(input);
    let mut pos = 0usize;
    let mut interim = Vec::new();
    loop {
        let rest = all.slice(pos.min(all.len())..);
        let Some(end) = head_end(&rest) else {
            if rest.len() > limits.max_head {
                return invalid("head too large");
            }
            if ctx.at_eof && !rest.is_empty() {
                return invalid("stream ended inside a response head");
            }
            return ResponseParse::Incomplete;
        };
        if end > limits.max_head {
            return invalid("head too large");
        }
        let Some(head) = parse_head(rest.slice(..end)) else {
            return invalid("not an HTTP/1 status line");
        };
        let body_start = pos.saturating_add(end);
        let code = head.status_code.unwrap_or(0);
        if (100..200).contains(&code) && code != 101 {
            if interim.len() >= limits.max_interim {
                return invalid("too many interim responses");
            }
            interim.push(head);
            pos = body_start;
            continue;
        }
        let mut sink = AnomalySink::new(64);
        let framing = match framing_of(&head, code, ctx, &mut sink) {
            Ok(f) => f,
            Err(reason) => return invalid(reason),
        };
        let after = all.slice(body_start.min(all.len())..);
        let (body, used) = match framing {
            ResponseFraming::None | ResponseFraming::Tunnel => (empty_body(), 0),
            ResponseFraming::CloseDelimited => {
                if !ctx.at_eof {
                    return ResponseParse::Incomplete;
                }
                if after.len() as u64 > limits.max_body {
                    return invalid("body too large");
                }
                (
                    ResponseBody {
                        raw: RawBytes(after.clone()),
                        data: RawBytes(after.clone()),
                        trailers: Vec::new(),
                    },
                    after.len(),
                )
            }
            ResponseFraming::ContentLength { len } => {
                let rl = reader_limits(limits);
                let mut reader = BodyReader::new(BodyFraming::ContentLength { len }, &rl);
                match reader.advance(&after, &mut sink) {
                    BodyProgress::Done => {
                        let n = reader.consumed().min(after.len());
                        let b = reader.finish(after.slice(..n), true, &mut sink);
                        (to_body(b.raw, b.data, b.trailers), n)
                    }
                    BodyProgress::NeedMore => {
                        if ctx.at_eof {
                            return invalid("stream ended inside the body");
                        }
                        return ResponseParse::Incomplete;
                    }
                    BodyProgress::Failed => return invalid("body too large"),
                }
            }
            ResponseFraming::Chunked => {
                let rl = reader_limits(limits);
                let mut reader = BodyReader::new(BodyFraming::Chunked, &rl);
                match reader.advance(&after, &mut sink) {
                    BodyProgress::Done => {
                        let n = reader.consumed().min(after.len());
                        let b = reader.finish(after.slice(..n), true, &mut sink);
                        (to_body(b.raw, b.data, b.trailers), n)
                    }
                    BodyProgress::NeedMore => {
                        if ctx.at_eof {
                            return invalid("stream ended inside the chunked body");
                        }
                        return ResponseParse::Incomplete;
                    }
                    BodyProgress::Failed => {
                        return invalid("chunked framing error or body too large");
                    }
                }
            }
        };
        let consumed = body_start.saturating_add(used).min(all.len());
        return ResponseParse::Complete {
            response: Box::new(ParsedResponse {
                interim,
                head,
                framing,
                body,
                raw: RawBytes(all.slice(..consumed)),
                anomalies: sink.finish(),
            }),
            consumed,
        };
    }
}

/// Where the response at the start of `input` ends, once it is complete.
pub fn response_end(input: &[u8], ctx: &ResponseContext, limits: &ResponseLimits) -> Option<usize> {
    match parse_response(input, ctx, limits) {
        ResponseParse::Complete { consumed, .. } => Some(consumed),
        _ => None,
    }
}

fn invalid(reason: &str) -> ResponseParse {
    ResponseParse::Invalid {
        reason: reason.to_owned(),
    }
}

fn empty_body() -> ResponseBody {
    ResponseBody {
        raw: RawBytes::new(),
        data: RawBytes::new(),
        trailers: Vec::new(),
    }
}

fn to_body(raw: RawBytes, data: RawBytes, trailers: Vec<HeaderField>) -> ResponseBody {
    ResponseBody {
        raw,
        data,
        trailers,
    }
}

fn reader_limits(l: &ResponseLimits) -> Limits {
    Limits {
        max_body: l.max_body,
        max_body_wire: l.max_body_wire,
        ..Limits::default()
    }
}

/// Index after the empty line that ends the head (CRLF or LF line endings).
fn head_end(b: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    let mut first = true;
    while let Some(rel) = b
        .get(start..)
        .and_then(|s| s.iter().position(|&c| c == b'\n'))
    {
        let nl = start.saturating_add(rel);
        let line = b.get(start..nl).unwrap_or_default();
        let end = nl.saturating_add(1);
        if !first && (line.is_empty() || line == b"\r") {
            return Some(end);
        }
        first = false;
        start = end;
    }
    None
}

fn parse_head(raw: Bytes) -> Option<ResponseHead> {
    let line_end = raw
        .iter()
        .position(|&c| c == b'\n')
        .map_or(raw.len(), |p| p.saturating_add(1));
    let status_line = raw.slice(..line_end.min(raw.len()));
    let content = status_line
        .strip_suffix(b"\n")
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .unwrap_or(&status_line);
    if content.len() < 5 || !content.get(..5)?.eq_ignore_ascii_case(b"HTTP/") {
        return None;
    }
    let v_end = content
        .iter()
        .position(|&c| c == b' ')
        .unwrap_or(content.len());
    let after_v = content.get(v_end..).unwrap_or_default();
    let s_off = after_v.iter().take_while(|&&c| c == b' ').count();
    let s_start = v_end.saturating_add(s_off);
    let status_rest = content.get(s_start..).unwrap_or_default();
    let s_len = status_rest
        .iter()
        .position(|&c| c == b' ')
        .unwrap_or(status_rest.len());
    let s_end = s_start.saturating_add(s_len);
    let reason_start = if content.get(s_end) == Some(&b' ') {
        s_end.saturating_add(1)
    } else {
        s_end
    };
    let status = content.get(s_start..s_end).unwrap_or_default();
    let status_code = (status.len() == 3)
        .then(|| parse_decimal(status))
        .flatten()
        .and_then(|v| u16::try_from(v).ok());
    let mut sink = AnomalySink::new(0);
    let headers = parse_fields(raw.slice(line_end.min(raw.len())..), line_end, &mut sink);
    let c_len = content.len();
    Some(ResponseHead {
        version: RawBytes(raw.slice(..v_end.min(c_len))),
        status: RawBytes(raw.slice(s_start.min(c_len)..s_end.min(c_len))),
        status_code,
        reason: RawBytes(raw.slice(reason_start.min(c_len)..c_len)),
        status_line: RawBytes(status_line),
        raw: RawBytes(raw),
        headers,
    })
}

/// RFC 9112 §6.3 framing of a final response.
fn framing_of(
    head: &ResponseHead,
    code: u16,
    ctx: &ResponseContext,
    sink: &mut AnomalySink,
) -> Result<ResponseFraming, &'static str> {
    if code == 101 || (ctx.connect_request && (200..300).contains(&code)) {
        return Ok(ResponseFraming::Tunnel);
    }
    if ctx.head_request || code == 204 || code == 304 {
        return Ok(ResponseFraming::None);
    }
    let te: Vec<&HeaderField> = head
        .headers
        .iter()
        .filter(|h| h.is("transfer-encoding"))
        .collect();
    if !te.is_empty() {
        let last_chunked = te
            .last()
            .and_then(|f| {
                f.value
                    .split(|&b| b == b',')
                    .map(trim_ows)
                    .rfind(|c| !c.is_empty())
            })
            .is_some_and(|c| c.eq_ignore_ascii_case(b"chunked"));
        if head.header("content-length").is_some() {
            sink.push(Anomaly::ContentLengthWithTransferEncoding);
        }
        return Ok(if last_chunked {
            ResponseFraming::Chunked
        } else {
            ResponseFraming::CloseDelimited
        });
    }
    let mut len: Option<u64> = None;
    for (i, h) in head.headers.iter().enumerate() {
        if !h.is("content-length") {
            continue;
        }
        for m in h.value.split(|&b| b == b',').map(trim_ows) {
            match parse_decimal(m) {
                Some(v) if len.is_none_or(|l| l == v) => len = Some(v),
                Some(_) => return Err("conflicting content-length"),
                None => {
                    sink.push(Anomaly::InvalidContentLength {
                        header: i,
                        value: h.value.clone(),
                    });
                    return Err("invalid content-length");
                }
            }
        }
    }
    Ok(match len {
        Some(len) => ResponseFraming::ContentLength { len },
        None => ResponseFraming::CloseDelimited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete(input: &[u8], ctx: ResponseContext) -> (ParsedResponse, usize) {
        match parse_response(input, &ctx, &ResponseLimits::default()) {
            ResponseParse::Complete { response, consumed } => (*response, consumed),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn length_chunked_interim_and_close() {
        let (r, n) = complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcNEXT",
            ResponseContext::default(),
        );
        assert_eq!(n, 41);
        assert_eq!(r.head.status_code, Some(200));
        assert_eq!(r.head.reason, "OK");
        assert_eq!(r.body.data, "abc");

        let input = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX: y\r\n\r\n";
        let (r, n) = complete(input, ResponseContext::default());
        assert_eq!(n, input.len());
        assert_eq!(r.interim.len(), 1);
        assert_eq!(r.framing, ResponseFraming::Chunked);
        assert_eq!(r.body.data, "abc");
        assert_eq!(r.body.trailers.len(), 1);

        let close = b"HTTP/1.0 200 OK\r\n\r\nbody";
        assert_eq!(
            parse_response(
                close,
                &ResponseContext::default(),
                &ResponseLimits::default()
            ),
            ResponseParse::Incomplete
        );
        let eof = ResponseContext {
            at_eof: true,
            ..ResponseContext::default()
        };
        let (r, _) = complete(close, eof);
        assert_eq!(r.body.data, "body");

        let head = ResponseContext {
            head_request: true,
            ..ResponseContext::default()
        };
        let (r, n) = complete(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", head);
        assert_eq!(r.framing, ResponseFraming::None);
        assert_eq!(n, 38);
    }

    #[test]
    fn invalid_inputs_are_reported() {
        let l = ResponseLimits::default();
        let c = ResponseContext::default();
        assert!(matches!(
            parse_response(b"SSH-2.0-x\r\n\r\n", &c, &l),
            ResponseParse::Invalid { .. }
        ));
        assert!(matches!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 1, 2\r\n\r\n", &c, &l),
            ResponseParse::Invalid { .. }
        ));
        assert_eq!(
            parse_response(b"HTTP/1.1 2", &c, &l),
            ResponseParse::Incomplete
        );
    }
}
