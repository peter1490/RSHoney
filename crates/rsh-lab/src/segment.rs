//! Protocol-aware segmentation of a response: HTTP/1.x (status line, each header line, body
//! lines or chunks), the binary wire protocols of [`crate::wire`] (TLS records and handshake
//! fields, SSH identification and packets, HTTP/2 frames and HPACK representations), or
//! generic (lines for text, fixed windows or one unit for binary).

use std::ops::Range;

use serde::{Deserialize, Serialize};

/// Body or generic responses longer than this are not split into lines.
pub const MAX_LINES: usize = 20_000;
/// Most HTTP messages read from one response (as many as requests read from one run,
/// [`crate::compiler::request::MAX_EXCHANGES`]); bytes after the last one form one trailing
/// unit.
pub const MAX_HTTP_MESSAGES: usize = 256;

/// Segmentation family of a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Generic,
    Empty,
    /// TLS records ([`crate::wire`]).
    Tls,
    /// SSH identification line and binary packets ([`crate::wire`]).
    Ssh,
    /// HTTP/2 frames ([`crate::wire`]).
    H2,
}

impl Protocol {
    /// Whether messages of this protocol have a header unit and named fields.
    pub fn structured(self) -> bool {
        matches!(
            self,
            Protocol::Http | Protocol::Tls | Protocol::Ssh | Protocol::H2
        )
    }

    /// Name for reports.
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Http => "HTTP",
            Protocol::Generic => "generic",
            Protocol::Empty => "empty",
            Protocol::Tls => "TLS",
            Protocol::Ssh => "SSH",
            Protocol::H2 => "HTTP/2",
        }
    }
}

/// Facts about a unit used by classification (length-derived values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum UnitMeta {
    None,
    /// A `Content-Length` header; `body_len` is the number of body bytes actually present.
    ContentLength {
        body_len: usize,
    },
    /// A chunk-size line; `data_len` is the size of the chunk data that follows.
    ChunkSize {
        data_len: usize,
    },
}

/// One unit of a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    pub range: Range<usize>,
    pub meta: UnitMeta,
}

/// How an HTTP message body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Framing {
    ContentLength,
    Chunked,
    CloseDelimited,
    NoBody,
    /// The message ended before its framing said it should.
    Incomplete,
    /// Not HTTP: the generic segmenter was used.
    None,
}

/// One HTTP message (or the single pseudo-message of a generic response).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub status: Option<Unit>,
    /// Header lines with their raw names (exact casing), in order.
    pub headers: Vec<(Vec<u8>, Unit)>,
    /// The empty line ending the head.
    pub eoh: Option<Unit>,
    /// Body units (lines, chunk framing, windows or one binary unit).
    pub body: Vec<Unit>,
    pub framing: Framing,
}

/// A segmented response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segmented {
    pub protocol: Protocol,
    pub messages: Vec<Message>,
}

/// Options for segmentation.
#[derive(Clone, Debug, Default)]
pub struct SegmentOptions {
    /// For binary generic data: split into windows of this size instead of one unit.
    pub window: Option<usize>,
    /// Read-chunk boundaries (datagrams) for generic segmentation over UDP.
    pub datagrams: Option<Vec<Range<usize>>>,
    /// Use the generic segmenter even for HTTP-looking data.
    pub force_generic: bool,
    /// Offsets (in the segmented data) where a response to a `HEAD` request starts: its head
    /// declares a body that is never sent, so what follows the head is the next message
    /// ([`head_answers`]).
    pub bodiless: Vec<usize>,
}

/// `true` when the bytes look like text (few control characters).
pub fn looks_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let ctrl = data
        .iter()
        .filter(|&&b| b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t' || b == 0x7f)
        .count();
    ctrl.saturating_mul(50) <= data.len()
}

fn line_end(data: &[u8], from: usize) -> usize {
    match data
        .get(from..)
        .and_then(|d| d.iter().position(|&b| b == b'\n'))
    {
        Some(p) => from + p + 1,
        None => data.len(),
    }
}

/// Splits `range` of `data` into lines (terminators kept). Falls back to one unit when there
/// are too many lines.
fn lines(data: &[u8], range: Range<usize>) -> Vec<Unit> {
    let mut out = Vec::new();
    let mut p = range.start;
    while p < range.end {
        let e = line_end(data, p).min(range.end);
        out.push(Unit {
            range: p..e,
            meta: UnitMeta::None,
        });
        if out.len() > MAX_LINES {
            return vec![Unit {
                range,
                meta: UnitMeta::None,
            }];
        }
        p = e;
    }
    out
}

fn windows(range: Range<usize>, size: usize) -> Vec<Unit> {
    let size = size.max(1);
    let mut out = Vec::new();
    let mut p = range.start;
    while p < range.end {
        let e = p.saturating_add(size).min(range.end);
        out.push(Unit {
            range: p..e,
            meta: UnitMeta::None,
        });
        p = e;
    }
    out
}

fn generic_units(data: &[u8], range: Range<usize>, opts: &SegmentOptions) -> Vec<Unit> {
    if range.is_empty() {
        return Vec::new();
    }
    let slice = data.get(range.clone()).unwrap_or(&[]);
    if looks_text(slice) {
        lines(data, range)
    } else if let Some(w) = opts.window {
        windows(range, w)
    } else {
        vec![Unit {
            range,
            meta: UnitMeta::None,
        }]
    }
}

fn trim_ows(v: &[u8]) -> &[u8] {
    let start = v
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(v.len());
    let end = v
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |p| p + 1);
    v.get(start..end.max(start)).unwrap_or(&[])
}

/// Parses a header line into (name, value) when it has a colon.
pub fn header_name_value(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let name = line.get(..colon)?;
    let value = trim_ows(line.get(colon + 1..)?);
    Some((name, value))
}

fn parse_decimal(v: &[u8]) -> Option<usize> {
    if v.is_empty() || v.len() > 18 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

fn parse_hex(v: &[u8]) -> Option<usize> {
    let end = v
        .iter()
        .position(|b| !b.is_ascii_hexdigit())
        .unwrap_or(v.len());
    let digits = v.get(..end)?;
    if digits.is_empty() || digits.len() > 15 {
        return None;
    }
    usize::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

fn status_code(line: &[u8]) -> Option<u16> {
    let sp = line.iter().position(|&b| b == b' ')?;
    let code = line.get(sp + 1..sp + 4)?;
    std::str::from_utf8(code).ok()?.parse().ok()
}

/// Parses one HTTP message starting at `p`; returns it and the offset after it. A `bodiless`
/// message (the answer to `HEAD`) ends with its head whatever its framing headers say.
fn http_message(data: &[u8], p: usize, bodiless: bool) -> (Message, usize) {
    let mut m = Message {
        status: None,
        headers: Vec::new(),
        eoh: None,
        body: Vec::new(),
        framing: Framing::Incomplete,
    };
    let e = line_end(data, p);
    let status_line = data.get(p..e).unwrap_or(&[]);
    let code = status_code(status_line);
    m.status = Some(Unit {
        range: p..e,
        meta: UnitMeta::None,
    });
    let mut q = e;
    let mut content_length: Option<(usize, usize)> = None; // (value, header index)
    let mut chunked = false;
    while q < data.len() {
        let le = line_end(data, q);
        let line = data.get(q..le).unwrap_or(&[]);
        if line == b"\r\n" || line == b"\n" {
            m.eoh = Some(Unit {
                range: q..le,
                meta: UnitMeta::None,
            });
            q = le;
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t'))
            && let Some((_, last)) = m.headers.last_mut()
        {
            last.range.end = le;
            q = le;
            continue;
        }
        let name = match header_name_value(line) {
            Some((n, v)) => {
                if n.eq_ignore_ascii_case(b"content-length") {
                    if let Some(len) = parse_decimal(v) {
                        content_length = Some((len, m.headers.len()));
                    }
                } else if n.eq_ignore_ascii_case(b"transfer-encoding")
                    && String::from_utf8_lossy(v)
                        .to_ascii_lowercase()
                        .contains("chunked")
                {
                    chunked = true;
                }
                n.to_vec()
            }
            None => trim_ows(line).to_vec(),
        };
        m.headers.push((
            name,
            Unit {
                range: q..le,
                meta: UnitMeta::None,
            },
        ));
        q = le;
    }
    if m.eoh.is_none() {
        return (m, data.len());
    }
    let no_body = matches!(code, Some(100..=199 | 204 | 304));
    if no_body {
        m.framing = Framing::NoBody;
        return (m, q);
    }
    if bodiless {
        // A head that announces a body that never comes, as a lone answer to HEAD reads.
        m.framing = if chunked || content_length.is_some() {
            if let Some((_, idx)) = content_length
                && let Some((_, u)) = m.headers.get_mut(idx)
            {
                u.meta = UnitMeta::ContentLength { body_len: 0 };
            }
            Framing::Incomplete
        } else {
            Framing::NoBody
        };
        return (m, q);
    }
    if chunked {
        let (units, end, complete) = chunked_units(data, q);
        m.body = units;
        m.framing = if complete {
            Framing::Chunked
        } else {
            Framing::Incomplete
        };
        return (m, end);
    }
    if let Some((len, idx)) = content_length {
        let end = q.saturating_add(len).min(data.len());
        if let Some((_, u)) = m.headers.get_mut(idx) {
            u.meta = UnitMeta::ContentLength { body_len: end - q };
        }
        m.body = body_units(data, q..end);
        m.framing = if end - q == len {
            Framing::ContentLength
        } else {
            Framing::Incomplete
        };
        return (m, end);
    }
    m.body = body_units(data, q..data.len());
    m.framing = Framing::CloseDelimited;
    (m, data.len())
}

fn body_units(data: &[u8], range: Range<usize>) -> Vec<Unit> {
    generic_units(data, range, &SegmentOptions::default())
}

/// Body units of a payload: lines for text, one unit for binary.
pub(crate) fn generic_body_units(data: &[u8], range: Range<usize>) -> Vec<Unit> {
    body_units(data, range)
}

/// Chunked body: size lines (with their meta), data lines, data terminators, trailers.
fn chunked_units(data: &[u8], start: usize) -> (Vec<Unit>, usize, bool) {
    let mut out = Vec::new();
    let mut p = start;
    loop {
        if p >= data.len() || out.len() > MAX_LINES {
            return (out, data.len().max(p).min(data.len()), false);
        }
        let le = line_end(data, p);
        let line = data.get(p..le).unwrap_or(&[]);
        let Some(size) = parse_hex(line) else {
            out.extend(body_units(data, p..data.len()));
            return (out, data.len(), false);
        };
        out.push(Unit {
            range: p..le,
            meta: UnitMeta::ChunkSize { data_len: size },
        });
        p = le;
        if size == 0 {
            // Trailers until the empty line.
            while p < data.len() {
                let te = line_end(data, p);
                let t = data.get(p..te).unwrap_or(&[]);
                out.push(Unit {
                    range: p..te,
                    meta: UnitMeta::None,
                });
                p = te;
                if t == b"\r\n" || t == b"\n" {
                    return (out, p, true);
                }
            }
            return (out, p, false);
        }
        let de = p.saturating_add(size).min(data.len());
        out.extend(body_units(data, p..de));
        p = de;
        if de - (le) < size {
            return (out, p, false);
        }
        // CRLF after the chunk data.
        let ce = line_end(data, p);
        if ce > p {
            out.push(Unit {
                range: p..ce,
                meta: UnitMeta::None,
            });
        }
        p = ce;
    }
}

/// Start offsets, in `rx`, of the responses that answer `HEAD` requests. Responses are
/// matched to `methods` (the requests of the connection, in order) as a client reads them: an
/// interim 1xx response answers no request, every other response answers the next one.
pub fn head_answers(rx: &[u8], methods: &[&[u8]]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut p = 0usize;
    let mut next_req = 0usize;
    let mut n = 0usize;
    while p < rx.len() && n < MAX_HTTP_MESSAGES {
        if !rx.get(p..).is_some_and(|d| d.starts_with(b"HTTP/")) {
            break;
        }
        let head = methods.get(next_req).is_some_and(|m| *m == b"HEAD");
        let (m, next) = http_message(rx, p, head);
        let interim = m
            .status
            .as_ref()
            .and_then(|u| status_code(rx.get(u.range.clone()).unwrap_or(&[])))
            .is_some_and(|c| (100..200).contains(&c));
        if !interim {
            if head {
                out.push(p);
            }
            next_req = next_req.saturating_add(1);
        }
        n += 1;
        if next <= p {
            break;
        }
        p = next;
    }
    out
}

/// Segments one response.
pub fn segment(data: &[u8], opts: &SegmentOptions) -> Segmented {
    if data.is_empty() {
        return Segmented {
            protocol: Protocol::Empty,
            messages: Vec::new(),
        };
    }
    if data.starts_with(b"HTTP/") && !opts.force_generic {
        let mut messages = Vec::new();
        let mut p = 0usize;
        while p < data.len() && messages.len() < MAX_HTTP_MESSAGES {
            if !data.get(p..).is_some_and(|d| d.starts_with(b"HTTP/")) {
                // Trailing bytes that are not a message.
                messages.push(Message {
                    status: None,
                    headers: Vec::new(),
                    eoh: None,
                    body: generic_units(data, p..data.len(), opts),
                    framing: Framing::None,
                });
                break;
            }
            let (m, next) = http_message(data, p, opts.bodiless.contains(&p));
            messages.push(m);
            if next <= p {
                break;
            }
            p = next;
        }
        if p < data.len() && messages.len() >= MAX_HTTP_MESSAGES {
            // Over the message cap: the rest is kept, unparsed.
            messages.push(Message {
                status: None,
                headers: Vec::new(),
                eoh: None,
                body: generic_units(data, p..data.len(), opts),
                framing: Framing::None,
            });
        }
        return Segmented {
            protocol: Protocol::Http,
            messages,
        };
    }
    if !opts.force_generic
        && opts.datagrams.is_none()
        && let Some(protocol) = crate::wire::detect(data)
    {
        return Segmented {
            protocol,
            messages: crate::wire::segment(data, protocol),
        };
    }
    let body = match &opts.datagrams {
        Some(ds) if ds.len() > 1 => ds
            .iter()
            .flat_map(|r| {
                let r = r.start.min(data.len())..r.end.min(data.len());
                generic_units(data, r, opts)
            })
            .collect(),
        _ => generic_units(data, 0..data.len(), opts),
    };
    Segmented {
        protocol: Protocol::Generic,
        messages: vec![Message {
            status: None,
            headers: Vec::new(),
            eoh: None,
            body,
            framing: Framing::None,
        }],
    }
}

impl Segmented {
    /// Every unit range in order (for coverage checks).
    pub fn all_ranges(&self) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        for m in &self.messages {
            if let Some(s) = &m.status {
                out.push(s.range.clone());
            }
            for (_, h) in &m.headers {
                out.push(h.range.clone());
            }
            if let Some(e) = &m.eoh {
                out.push(e.range.clone());
            }
            for b in &m.body {
                out.push(b.range.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text<'a>(data: &'a [u8], u: &Unit) -> &'a [u8] {
        &data[u.range.clone()]
    }

    #[test]
    fn http_content_length() {
        let d = b"HTTP/1.1 200 OK\r\nDate: x\r\nContent-Length: 6\r\nX: a\r\n b\r\n\r\nab\ncd\n";
        let s = segment(d, &SegmentOptions::default());
        assert_eq!(s.protocol, Protocol::Http);
        let m = &s.messages[0];
        assert_eq!(text(d, m.status.as_ref().unwrap()), b"HTTP/1.1 200 OK\r\n");
        assert_eq!(m.headers.len(), 3);
        assert_eq!(m.headers[1].0, b"Content-Length");
        assert_eq!(m.headers[1].1.meta, UnitMeta::ContentLength { body_len: 6 });
        assert_eq!(text(d, &m.headers[2].1), b"X: a\r\n b\r\n");
        assert_eq!(m.body.len(), 2);
        assert_eq!(m.framing, Framing::ContentLength);
        // Units tile the input.
        let mut p = 0;
        for r in s.all_ranges() {
            assert_eq!(r.start, p);
            p = r.end;
        }
        assert_eq!(p, d.len());
    }

    #[test]
    fn http_chunked_and_pipelined() {
        let d = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let s = segment(d, &SegmentOptions::default());
        assert_eq!(s.messages.len(), 2);
        let m = &s.messages[0];
        assert_eq!(m.framing, Framing::Chunked);
        assert_eq!(m.body[0].meta, UnitMeta::ChunkSize { data_len: 5 });
        assert_eq!(text(d, &m.body[1]), b"hello");
        assert_eq!(s.messages[1].framing, Framing::NoBody);
    }

    #[test]
    fn long_pipelines_are_segmented_whole() {
        let one = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let data = one.repeat(120);
        let s = segment(&data, &SegmentOptions::default());
        assert_eq!(s.messages.len(), 120);
        assert!(
            s.messages
                .iter()
                .all(|m| m.framing == Framing::ContentLength)
        );
        // Over the cap, the rest is one trailing unit: no byte is dropped.
        let data = one.repeat(MAX_HTTP_MESSAGES + 3);
        let s = segment(&data, &SegmentOptions::default());
        assert_eq!(s.messages.len(), MAX_HTTP_MESSAGES + 1);
        let covered: usize = s.all_ranges().iter().map(|r| r.len()).sum();
        assert_eq!(covered, data.len());
    }

    #[test]
    fn head_answers_end_at_their_head() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n";
        let get = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
        let data = [&head[..], interim, get].concat();
        // HEAD then GET: the interim answers no request.
        let offsets = head_answers(&data, &[b"HEAD", b"GET"]);
        assert_eq!(offsets, vec![0]);
        let opts = SegmentOptions {
            bodiless: offsets,
            ..SegmentOptions::default()
        };
        let s = segment(&data, &opts);
        assert_eq!(s.messages.len(), 3);
        assert_eq!(s.messages[0].framing, Framing::Incomplete);
        assert!(s.messages[0].body.is_empty());
        assert_eq!(s.messages[1].framing, Framing::NoBody);
        assert_eq!(s.messages[2].framing, Framing::ContentLength);
        assert_eq!(text(&data, &s.messages[2].body[0]), b"ok");
        // Without the request methods the HEAD answer swallows what follows.
        let blind = segment(&data, &SegmentOptions::default());
        assert_eq!(blind.messages.len(), 2);
        // GET then HEAD: the second final response is the bodiless one.
        let data = [&get[..], head].concat();
        assert_eq!(head_answers(&data, &[b"GET", b"HEAD"]), vec![get.len()]);
        assert!(head_answers(&data, &[b"GET"]).is_empty());
    }

    #[test]
    fn http_incomplete_and_close_delimited() {
        let d = b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\nrest of body";
        let s = segment(d, &SegmentOptions::default());
        assert_eq!(s.messages[0].framing, Framing::CloseDelimited);
        let d = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort";
        let s = segment(d, &SegmentOptions::default());
        assert_eq!(s.messages[0].framing, Framing::Incomplete);
        let d = b"HTTP/1.1 200 OK\r\nServer: x";
        let s = segment(d, &SegmentOptions::default());
        assert_eq!(s.messages[0].framing, Framing::Incomplete);
    }

    #[test]
    fn generic_text_binary_windows_datagrams() {
        let s = segment(b"220 hello\r\n250 ok\r\n", &SegmentOptions::default());
        assert_eq!(s.protocol, Protocol::Generic);
        assert_eq!(s.messages[0].body.len(), 2);
        let bin = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let s = segment(&bin, &SegmentOptions::default());
        assert_eq!(s.messages[0].body.len(), 1);
        let s = segment(
            &bin,
            &SegmentOptions {
                window: Some(4),
                ..SegmentOptions::default()
            },
        );
        assert_eq!(s.messages[0].body.len(), 3);
        let s = segment(
            &bin,
            &SegmentOptions {
                datagrams: Some(vec![0..3, 3..10]),
                ..SegmentOptions::default()
            },
        );
        assert_eq!(s.messages[0].body.len(), 2);
        assert_eq!(
            segment(b"", &SegmentOptions::default()).protocol,
            Protocol::Empty
        );
    }
}
