//! Request body: framing decision (RFC 9112 §6.3, with the conflicts reported) and an
//! incremental, lossless body reader.

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::anomaly::{Anomaly, AnomalySink};
use crate::head::{HeaderField, HttpVersion, RequestHead, is_ws, parse_fields, trim_ows};
use crate::policy::{FramingPrecedence, Limits};
use crate::raw::RawBytes;

/// How the request body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BodyFraming {
    /// No body.
    None,
    /// `Content-Length: len`.
    ContentLength { len: u64 },
    /// `Transfer-Encoding: ..., chunked`.
    Chunked,
    /// Framing cannot be determined (invalid or conflicting length, final coding not
    /// `chunked`). The engine reads no body; after the response it applies
    /// `leftover.after_framing_error`.
    Invalid,
}

impl BodyFraming {
    /// Whether a body is to be read.
    pub fn has_body(&self) -> bool {
        match self {
            Self::None | Self::Invalid => false,
            Self::ContentLength { len } => *len > 0,
            Self::Chunked => true,
        }
    }
}

/// A request body as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestBody {
    pub framing: BodyFraming,
    /// Exact wire bytes of the body (chunk framing and trailers included).
    pub raw: RawBytes,
    /// Decoded payload (equal to `raw` for `Content-Length`).
    pub data: RawBytes,
    /// Trailer fields of a chunked body.
    pub trailers: Vec<HeaderField>,
    /// Whether the body was received completely according to its framing.
    pub complete: bool,
}

impl RequestBody {
    /// An empty body with the given framing.
    pub fn empty(framing: BodyFraming) -> Self {
        Self {
            framing,
            raw: RawBytes::new(),
            data: RawBytes::new(),
            trailers: Vec::new(),
            complete: true,
        }
    }
}

/// Framing decision and `Expect: 100-continue` detection for a parsed head.
pub(crate) fn decide_framing(
    head: &RequestHead,
    precedence: FramingPrecedence,
    sink: &mut AnomalySink,
) -> (BodyFraming, bool) {
    let expect_continue = expectation(head, sink);
    if head.http09 {
        return (BodyFraming::None, expect_continue);
    }

    // Content-Length: every field, every list member.
    let mut cl_members: Vec<&[u8]> = Vec::new();
    let mut cl_invalid = false;
    let mut cl_seen = false;
    for (i, h) in head.headers.iter().enumerate() {
        if !h.is("content-length") {
            continue;
        }
        cl_seen = true;
        let members: Vec<&[u8]> = h.value.split(|&b| b == b',').map(trim_ows).collect();
        let bad = members.is_empty() || members.iter().any(|m| parse_decimal(m).is_none());
        if bad {
            cl_invalid = true;
            sink.push(Anomaly::InvalidContentLength {
                header: i,
                value: h.value.clone(),
            });
        } else {
            cl_members.extend(members);
        }
    }
    let mut cl_value: Option<u64> = None;
    if !cl_invalid && !cl_members.is_empty() {
        let first = cl_members.first().and_then(|m| parse_decimal(m));
        let all_same = cl_members
            .iter()
            .all(|m| parse_decimal(m).is_some() && parse_decimal(m) == first);
        if cl_members.len() > 1 {
            if all_same {
                sink.push(Anomaly::DuplicateContentLength {
                    count: cl_members.len(),
                });
            } else {
                let mut values: Vec<RawBytes> = Vec::new();
                for m in &cl_members {
                    let r = RawBytes::from(m.to_vec());
                    if !values.contains(&r) {
                        values.push(r);
                    }
                }
                sink.push(Anomaly::ConflictingContentLength { values });
            }
        }
        if all_same {
            cl_value = first;
        }
    }
    let cl_framing = if !cl_seen {
        None
    } else {
        Some(match cl_value {
            Some(len) => BodyFraming::ContentLength { len },
            None => BodyFraming::Invalid,
        })
    };

    // Transfer-Encoding.
    let te_fields: Vec<&HeaderField> = head.headers_named("transfer-encoding").collect();
    let te_framing = if te_fields.is_empty() {
        None
    } else {
        let mut codings: Vec<&[u8]> = Vec::new();
        let mut joined: Vec<u8> = Vec::new();
        for f in &te_fields {
            if !joined.is_empty() {
                joined.extend_from_slice(b", ");
            }
            joined.extend_from_slice(&f.value);
            let raw_value_ws = f
                .raw
                .iter()
                .position(|&b| b == b':')
                .and_then(|c| f.raw.get(c.saturating_add(1)..))
                .map(|after| after.strip_suffix(b"\n").unwrap_or(after))
                .map(|after| after.strip_suffix(b"\r").unwrap_or(after));
            let mut canonical = !f.folded
                && raw_value_ws.is_some_and(|v| {
                    v.first() == Some(&b' ')
                        && v.get(1).is_some_and(|b| !is_ws(*b))
                        && v.last().is_some_and(|b| !is_ws(*b))
                });
            for m in f.value.split(|&b| b == b',') {
                let t = trim_ows(m);
                if t.is_empty() {
                    continue;
                }
                if t.iter()
                    .any(|b| b.is_ascii_uppercase() || *b == b';' || is_ws(*b))
                {
                    canonical = false;
                }
                codings.push(t);
            }
            if !canonical {
                sink.push(Anomaly::NonCanonicalTransferEncoding {
                    value: f.value.clone(),
                });
            }
        }
        let mut chunked_count = 0usize;
        for c in &codings {
            let lower = c.to_ascii_lowercase();
            match lower.as_slice() {
                b"chunked" => chunked_count = chunked_count.saturating_add(1),
                b"gzip" | b"x-gzip" | b"deflate" | b"compress" | b"x-compress" | b"identity" => {}
                _ => sink.push(Anomaly::UnknownTransferCoding {
                    coding: RawBytes::from(c.to_vec()),
                }),
            }
        }
        if chunked_count > 1 {
            sink.push(Anomaly::ChunkedRepeated);
        }
        if head.parsed_version == Some(HttpVersion::HTTP_10) {
            sink.push(Anomaly::TransferEncodingInHttp10);
        }
        let last_chunked = codings
            .last()
            .is_some_and(|c| c.eq_ignore_ascii_case(b"chunked"));
        if last_chunked {
            Some(BodyFraming::Chunked)
        } else {
            sink.push(Anomaly::TransferEncodingNotChunked {
                value: RawBytes::from(joined),
            });
            Some(BodyFraming::Invalid)
        }
    };

    let framing = match (cl_framing, te_framing) {
        (None, None) => BodyFraming::None,
        (Some(cl), None) => cl,
        (None, Some(te)) => te,
        (Some(cl), Some(te)) => {
            sink.push(Anomaly::ContentLengthWithTransferEncoding);
            match precedence {
                FramingPrecedence::TransferEncoding => te,
                FramingPrecedence::ContentLength => cl,
                FramingPrecedence::Invalid => BodyFraming::Invalid,
            }
        }
    };
    (framing, expect_continue)
}

fn expectation(head: &RequestHead, sink: &mut AnomalySink) -> bool {
    let mut cont = false;
    for f in head.headers_named("expect") {
        if f.value.eq_ignore_ascii_case(b"100-continue") {
            cont = true;
        } else {
            sink.push(Anomaly::UnknownExpectation {
                value: f.value.clone(),
            });
        }
    }
    cont
}

/// `1*DIGIT` that fits in a `u64`.
pub(crate) fn parse_decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v
            .checked_mul(10)?
            .checked_add(u64::from(b.saturating_sub(b'0')))?;
    }
    Some(v)
}

// ---------------------------------------------------------------------------------------------
// Incremental reader
// ---------------------------------------------------------------------------------------------

/// Progress of a body reader over the buffered bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyProgress {
    NeedMore,
    /// The body ended; its raw bytes are the first [`BodyReader::consumed`] buffered bytes.
    Done,
    /// The body cannot be read further (limit or framing error, already reported).
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Length { remaining: u64 },
    ChunkSize,
    ChunkData { remaining: u64 },
    ChunkDataEnd,
    Trailers { start: usize },
    Done,
    Failed,
}

/// Reads a body from a buffer that grows between calls, without consuming it: the engine
/// splits off [`Self::consumed`] bytes when the reader stops.
#[derive(Debug)]
pub(crate) struct BodyReader {
    framing: BodyFraming,
    state: State,
    pos: usize,
    data: BytesMut,
    data_len: u64,
    trailer_range: Option<(usize, usize)>,
    limits: Limits,
}

impl BodyReader {
    pub(crate) fn new(framing: BodyFraming, limits: &Limits) -> Self {
        let state = match framing {
            BodyFraming::ContentLength { len } => State::Length { remaining: len },
            BodyFraming::Chunked => State::ChunkSize,
            BodyFraming::None | BodyFraming::Invalid => State::Done,
        };
        Self {
            framing,
            state,
            pos: 0,
            data: BytesMut::new(),
            data_len: 0,
            trailer_range: None,
            limits: limits.clone(),
        }
    }

    /// Bytes of the buffer that belong to the body so far.
    pub(crate) fn consumed(&self) -> usize {
        self.pos
    }

    /// Advances over `buf` (the bytes after the head received so far).
    pub(crate) fn advance(&mut self, buf: &[u8], sink: &mut AnomalySink) -> BodyProgress {
        loop {
            if self.pos as u64 > self.limits.max_body_wire {
                sink.push(Anomaly::BodyTooLarge {
                    limit: self.limits.max_body_wire,
                    declared: self.declared(),
                });
                self.state = State::Failed;
            }
            let rest = buf.get(self.pos..).unwrap_or_default();
            match self.state {
                State::Done => return BodyProgress::Done,
                State::Failed => return BodyProgress::Failed,
                State::Length { remaining } | State::ChunkData { remaining } => {
                    if remaining == 0 {
                        self.state = match self.state {
                            State::Length { .. } => State::Done,
                            _ => State::ChunkDataEnd,
                        };
                        continue;
                    }
                    if rest.is_empty() {
                        return BodyProgress::NeedMore;
                    }
                    let room = self.limits.max_body.saturating_sub(self.data_len);
                    // One byte past the limit breaks it; the rest is not looked at.
                    let wire = self.limits.max_body_wire.saturating_add(1);
                    let wire = wire.saturating_sub(self.pos as u64);
                    let want = remaining.min(rest.len() as u64).min(wire);
                    let take = want.min(room);
                    let take_usize = usize::try_from(take).unwrap_or(usize::MAX).min(rest.len());
                    if matches!(self.state, State::ChunkData { .. }) {
                        // Content-Length data is the raw bytes themselves: no copy needed.
                        self.data
                            .extend_from_slice(rest.get(..take_usize).unwrap_or_default());
                    }
                    self.data_len = self.data_len.saturating_add(take);
                    self.pos = self.pos.saturating_add(take_usize);
                    let left = remaining.saturating_sub(take);
                    self.state = match self.state {
                        State::Length { .. } => State::Length { remaining: left },
                        _ => State::ChunkData { remaining: left },
                    };
                    if take < want {
                        sink.push(Anomaly::BodyTooLarge {
                            limit: self.limits.max_body,
                            declared: self.declared(),
                        });
                        self.state = State::Failed;
                    }
                }
                State::ChunkSize => {
                    let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
                        if rest.len() > self.limits.max_chunk_line {
                            sink.push(Anomaly::ChunkLineTooLong {
                                offset: self.pos,
                                limit: self.limits.max_chunk_line,
                            });
                            self.state = State::Failed;
                            continue;
                        }
                        return BodyProgress::NeedMore;
                    };
                    let line_len = nl.saturating_add(1);
                    let line_start = self.pos;
                    if line_len > self.limits.max_chunk_line {
                        sink.push(Anomaly::ChunkLineTooLong {
                            offset: line_start,
                            limit: self.limits.max_chunk_line,
                        });
                        self.state = State::Failed;
                        continue;
                    }
                    let line = rest.get(..nl).unwrap_or_default();
                    let content = match line.strip_suffix(b"\r") {
                        Some(c) => c,
                        None => {
                            sink.push(Anomaly::ChunkBareLf {
                                offset: line_start.saturating_add(nl),
                            });
                            line
                        }
                    };
                    self.pos = self.pos.saturating_add(line_len);
                    match parse_chunk_size(content, line_start, sink) {
                        Some(0) => {
                            self.state = State::Trailers { start: self.pos };
                        }
                        Some(n) => self.state = State::ChunkData { remaining: n },
                        None => self.state = State::Failed,
                    }
                }
                State::ChunkDataEnd => match rest {
                    [b'\r', b'\n', ..] => {
                        self.pos = self.pos.saturating_add(2);
                        self.state = State::ChunkSize;
                    }
                    [b'\n', ..] => {
                        sink.push(Anomaly::ChunkBareLf { offset: self.pos });
                        self.pos = self.pos.saturating_add(1);
                        self.state = State::ChunkSize;
                    }
                    [] | [b'\r'] => return BodyProgress::NeedMore,
                    _ => {
                        sink.push(Anomaly::ChunkMissingCrlf { offset: self.pos });
                        self.state = State::Failed;
                    }
                },
                State::Trailers { start } => {
                    let section = buf.get(start..).unwrap_or_default();
                    match find_section_end(section) {
                        Some(len) => {
                            let end = start.saturating_add(len);
                            if len > self.limits.max_trailers {
                                sink.push(Anomaly::TrailersTooLarge {
                                    limit: self.limits.max_trailers,
                                });
                                self.state = State::Failed;
                                continue;
                            }
                            self.trailer_range = Some((start, end));
                            self.pos = end;
                            self.state = State::Done;
                        }
                        None => {
                            if section.len() > self.limits.max_trailers {
                                sink.push(Anomaly::TrailersTooLarge {
                                    limit: self.limits.max_trailers,
                                });
                                self.state = State::Failed;
                                continue;
                            }
                            return BodyProgress::NeedMore;
                        }
                    }
                }
            }
        }
    }

    fn declared(&self) -> Option<u64> {
        match self.framing {
            BodyFraming::ContentLength { len } => Some(len),
            _ => None,
        }
    }

    /// Builds the body from the raw bytes the engine split off (`raw` may extend beyond
    /// [`Self::consumed`] when the reader stopped at EOF or a timeout).
    pub(crate) fn finish(self, raw: Bytes, complete: bool, sink: &mut AnomalySink) -> RequestBody {
        let trailers = match self.trailer_range {
            Some((s, e)) if e <= raw.len() && s <= e => parse_fields(raw.slice(s..e), s, sink),
            _ => Vec::new(),
        };
        let data = match self.framing {
            BodyFraming::ContentLength { .. } => {
                let n = usize::try_from(self.data_len)
                    .unwrap_or(usize::MAX)
                    .min(raw.len());
                RawBytes(raw.slice(..n))
            }
            _ => RawBytes(self.data.freeze()),
        };
        RequestBody {
            framing: self.framing,
            raw: RawBytes(raw),
            data,
            trailers,
            complete,
        }
    }
}

/// Length of a field section ending with an empty line, terminator included.
fn find_section_end(section: &[u8]) -> Option<usize> {
    let mut line_start = 0usize;
    while let Some(rel) = section
        .get(line_start..)
        .and_then(|s| s.iter().position(|&b| b == b'\n'))
    {
        let nl = line_start.saturating_add(rel);
        let line = section.get(line_start..nl).unwrap_or_default();
        let end = nl.saturating_add(1);
        if line.is_empty() || line == b"\r" {
            return Some(end);
        }
        line_start = end;
    }
    None
}

/// Parses `chunk-size [ BWS ; ext ]`. Reports anomalies at offsets relative to the body.
fn parse_chunk_size(content: &[u8], base: usize, sink: &mut AnomalySink) -> Option<u64> {
    let at = |i: usize| base.saturating_add(i);
    let lead = content.iter().take_while(|&&b| is_ws(b)).count();
    if lead > 0 {
        sink.push(Anomaly::ChunkSizeWhitespace { offset: at(0) });
    }
    let digits_part = content.get(lead..).unwrap_or_default();
    let ndigits = digits_part
        .iter()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    if ndigits == 0 {
        sink.push(Anomaly::BadChunkSize { offset: at(lead) });
        return None;
    }
    let digits = digits_part.get(..ndigits).unwrap_or_default();
    let mut size: u64 = 0;
    for &d in digits {
        let v = match d {
            b'0'..=b'9' => d.saturating_sub(b'0'),
            b'a'..=b'f' => d.saturating_sub(b'a').saturating_add(10),
            _ => d.saturating_sub(b'A').saturating_add(10),
        };
        match size
            .checked_mul(16)
            .and_then(|s| s.checked_add(u64::from(v)))
        {
            Some(s) => size = s,
            None => {
                sink.push(Anomaly::ChunkSizeOverflow { offset: at(lead) });
                return None;
            }
        }
    }
    let after_start = lead.saturating_add(ndigits);
    let after = content.get(after_start..).unwrap_or_default();
    let ws = after.iter().take_while(|&&b| is_ws(b)).count();
    if ws > 0 {
        sink.push(Anomaly::ChunkSizeWhitespace {
            offset: at(after_start),
        });
    }
    match after.get(ws) {
        None => Some(size),
        Some(b';') => {
            sink.push(Anomaly::ChunkExtension {
                offset: at(after_start.saturating_add(ws)),
            });
            Some(size)
        }
        Some(_) => {
            sink.push(Anomaly::BadChunkSize {
                offset: at(after_start.saturating_add(ws)),
            });
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::AnomalySink;
    use crate::head::parse_head;

    fn head(raw: &'static [u8]) -> RequestHead {
        let mut s = AnomalySink::new(64);
        parse_head(Bytes::from_static(raw), false, &mut s)
    }

    fn framing(raw: &'static [u8]) -> (BodyFraming, bool, Vec<Anomaly>) {
        let mut s = AnomalySink::new(64);
        let (f, e) = decide_framing(&head(raw), FramingPrecedence::TransferEncoding, &mut s);
        (f, e, s.finish())
    }

    fn read_all(
        framing: BodyFraming,
        input: &[u8],
        limits: &Limits,
    ) -> (BodyProgress, RequestBody, Vec<Anomaly>, usize) {
        let mut s = AnomalySink::new(64);
        let mut r = BodyReader::new(framing, limits);
        // Feed byte by byte to exercise the incremental path.
        let mut p = BodyProgress::NeedMore;
        for n in 0..=input.len() {
            p = r.advance(&input[..n], &mut s);
            if p != BodyProgress::NeedMore {
                break;
            }
        }
        let used = r.consumed();
        let body = r.finish(
            Bytes::copy_from_slice(&input[..used]),
            p == BodyProgress::Done,
            &mut s,
        );
        (p, body, s.finish(), used)
    }

    #[test]
    fn a_body_over_a_limit_reads_the_same_however_it_arrives() {
        let length = BodyFraming::ContentLength { len: 30 };
        let input = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let chunked = b"4\r\nabcd\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n";
        for wire in 0..40 {
            for data in [0, 1, 7, 8, 9, 20, 100] {
                let limits = Limits {
                    max_body: data,
                    max_body_wire: wire,
                    ..Limits::default()
                };
                for (framing, input) in [(length, &input[..]), (BodyFraming::Chunked, &chunked[..])]
                {
                    let mut sink = AnomalySink::new(64);
                    let mut r = BodyReader::new(framing, &limits);
                    let p = r.advance(input, &mut sink);
                    let used = r.consumed();
                    let raw = Bytes::copy_from_slice(&input[..used]);
                    let body = r.finish(raw, p == BodyProgress::Done, &mut sink);
                    assert_eq!(
                        (p, body, sink.finish(), used),
                        read_all(framing, input, &limits),
                        "{framing:?}, wire {wire}, data {data}"
                    );
                }
            }
        }
    }

    #[test]
    fn framing_rules() {
        assert_eq!(framing(b"GET / HTTP/1.1\r\n\r\n").0, BodyFraming::None);
        assert_eq!(
            framing(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n").0,
            BodyFraming::ContentLength { len: 5 }
        );
        let (f, _, a) =
            framing(b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n");
        assert_eq!(f, BodyFraming::ContentLength { len: 5 });
        assert_eq!(a, vec![Anomaly::DuplicateContentLength { count: 2 }]);
        let (f, _, a) = framing(b"POST / HTTP/1.1\r\nContent-Length: 5, 6\r\n\r\n");
        assert_eq!(f, BodyFraming::Invalid);
        assert_eq!(
            a,
            vec![Anomaly::ConflictingContentLength {
                values: vec!["5".into(), "6".into()]
            }]
        );
        let (f, _, a) = framing(b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n");
        assert_eq!(f, BodyFraming::Invalid);
        assert_eq!(
            a,
            vec![Anomaly::InvalidContentLength {
                header: 0,
                value: "-1".into()
            }]
        );
        let (f, _, a) =
            framing(b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n");
        assert_eq!(f, BodyFraming::Invalid);
        assert_eq!(a.len(), 1);
    }

    #[test]
    fn transfer_encoding_rules() {
        let (f, _, a) = framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(f, BodyFraming::Chunked);
        assert!(a.is_empty(), "{a:?}");
        let (f, _, a) =
            framing(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(f, BodyFraming::Chunked);
        assert_eq!(a, vec![Anomaly::ContentLengthWithTransferEncoding]);
        let (f, _, a) = framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n");
        assert_eq!(f, BodyFraming::Invalid);
        assert_eq!(
            a,
            vec![Anomaly::TransferEncodingNotChunked {
                value: "chunked, gzip".into()
            }]
        );
        let (f, _, a) = framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n");
        assert_eq!(f, BodyFraming::Chunked);
        assert_eq!(
            a,
            vec![Anomaly::NonCanonicalTransferEncoding {
                value: "Chunked".into()
            }]
        );
        let (_, _, a) = framing(b"POST / HTTP/1.1\r\nTransfer-Encoding:chunked\r\n\r\n");
        assert_eq!(
            a,
            vec![Anomaly::NonCanonicalTransferEncoding {
                value: "chunked".into()
            }]
        );
        let (f, _, a) = framing(b"POST / HTTP/1.0\r\nTransfer-Encoding: xchunked\r\n\r\n");
        assert_eq!(f, BodyFraming::Invalid);
        assert!(a.contains(&Anomaly::UnknownTransferCoding {
            coding: "xchunked".into()
        }));
        assert!(a.contains(&Anomaly::TransferEncodingInHttp10));
        let (_, _, a) = framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n");
        assert!(a.contains(&Anomaly::ChunkedRepeated));
    }

    #[test]
    fn precedence_policy() {
        let h = head(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n");
        let mut s = AnomalySink::new(8);
        assert_eq!(
            decide_framing(&h, FramingPrecedence::ContentLength, &mut s).0,
            BodyFraming::ContentLength { len: 3 }
        );
        assert_eq!(
            decide_framing(&h, FramingPrecedence::Invalid, &mut s).0,
            BodyFraming::Invalid
        );
    }

    #[test]
    fn expect_detection() {
        let (_, e, a) = framing(b"POST / HTTP/1.1\r\nExpect: 100-Continue\r\n\r\n");
        assert!(e);
        assert!(a.is_empty());
        let (_, e, a) = framing(b"POST / HTTP/1.1\r\nExpect: 200-ok\r\n\r\n");
        assert!(!e);
        assert_eq!(
            a,
            vec![Anomaly::UnknownExpectation {
                value: "200-ok".into()
            }]
        );
    }

    #[test]
    fn content_length_body() {
        let l = Limits::default();
        let (p, b, a, used) = read_all(BodyFraming::ContentLength { len: 5 }, b"helloEXTRA", &l);
        assert_eq!(p, BodyProgress::Done);
        assert_eq!(used, 5);
        assert_eq!(b.data, "hello");
        assert_eq!(b.raw, "hello");
        assert!(a.is_empty());
    }

    #[test]
    fn content_length_over_limit() {
        let l = Limits {
            max_body: 4,
            ..Limits::default()
        };
        let (p, b, a, used) = read_all(BodyFraming::ContentLength { len: 10 }, b"0123456789", &l);
        assert_eq!(p, BodyProgress::Failed);
        assert_eq!(used, 4);
        assert_eq!(b.data, "0123");
        assert_eq!(
            a,
            vec![Anomaly::BodyTooLarge {
                limit: 4,
                declared: Some(10)
            }]
        );
    }

    #[test]
    fn chunked_body_with_ext_and_trailers() {
        let l = Limits::default();
        let input = b"5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        let (p, b, a, used) = read_all(BodyFraming::Chunked, input, &l);
        assert_eq!(p, BodyProgress::Done);
        assert_eq!(used, input.len() - 4);
        assert_eq!(b.data, "hello world");
        assert_eq!(b.raw, &input[..used]);
        assert_eq!(b.trailers.len(), 1);
        assert_eq!(b.trailers[0].name, "X-T");
        assert_eq!(a, vec![Anomaly::ChunkExtension { offset: 1 }]);
    }

    #[test]
    fn chunked_errors() {
        let l = Limits::default();
        let (p, _, a, used) = read_all(BodyFraming::Chunked, b"zz\r\nhello", &l);
        assert_eq!(p, BodyProgress::Failed);
        assert_eq!(used, 4);
        assert_eq!(a, vec![Anomaly::BadChunkSize { offset: 0 }]);
        let (p, _, a, _) = read_all(BodyFraming::Chunked, b"3\r\nabcX\r\n", &l);
        assert_eq!(p, BodyProgress::Failed);
        assert_eq!(a, vec![Anomaly::ChunkMissingCrlf { offset: 6 }]);
        let (p, _, a, _) = read_all(BodyFraming::Chunked, b"11111111111111111\r\n", &l);
        assert_eq!(p, BodyProgress::Failed);
        assert_eq!(a, vec![Anomaly::ChunkSizeOverflow { offset: 0 }]);
        let (p, b, a, _) = read_all(BodyFraming::Chunked, b"3 \nabc\n0\n\n", &l);
        assert_eq!(p, BodyProgress::Done);
        assert_eq!(b.data, "abc");
        assert!(a.contains(&Anomaly::ChunkSizeWhitespace { offset: 1 }));
        assert!(a.contains(&Anomaly::ChunkBareLf { offset: 2 }));
        let short = Limits {
            max_chunk_line: 4,
            ..Limits::default()
        };
        let (p, _, a, _) = read_all(BodyFraming::Chunked, b"000001\r\n", &short);
        assert_eq!(p, BodyProgress::Failed);
        assert_eq!(
            a,
            vec![Anomaly::ChunkLineTooLong {
                offset: 0,
                limit: 4
            }]
        );
    }

    #[test]
    fn chunked_wire_limit() {
        let l = Limits {
            max_body_wire: 10,
            ..Limits::default()
        };
        let (p, _, a, _) = read_all(
            BodyFraming::Chunked,
            b"1;aaaaaaaa\r\nx\r\n1\r\ny\r\n0\r\n\r\n",
            &l,
        );
        assert_eq!(p, BodyProgress::Failed);
        assert!(
            a.iter()
                .any(|x| matches!(x, Anomaly::BodyTooLarge { limit: 10, .. }))
        );
    }
}
