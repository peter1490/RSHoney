//! [`ResponsePlan`]: what to send, when, and what happens to the connection afterwards.
//!
//! The engine adds nothing to a plan: no `Date`, no `Content-Length`, no `Connection`. The
//! bytes on the wire are exactly the bytes the plan describes, in the write segments it
//! describes, after the delays it describes.

use serde::{Deserialize, Serialize};

use crate::raw::RawBytes;

/// One write: optional delay, then `bytes` written and flushed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    /// Pause before this write, in milliseconds.
    #[serde(default)]
    pub delay_ms: u64,
    pub bytes: RawBytes,
}

impl Segment {
    /// A segment written without delay.
    pub fn new(bytes: impl Into<RawBytes>) -> Self {
        Self {
            delay_ms: 0,
            bytes: bytes.into(),
        }
    }

    /// A segment written after `delay_ms`.
    pub fn delayed(delay_ms: u64, bytes: impl Into<RawBytes>) -> Self {
        Self {
            delay_ms,
            bytes: bytes.into(),
        }
    }
}

/// One header line of a structured message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeaderSpec {
    /// Written as `name` `: ` `value` line-ending.
    Field { name: RawBytes, value: RawBytes },
    /// Written verbatim, terminator included (no line ending is added).
    Raw { raw: RawBytes },
}

impl HeaderSpec {
    /// A `name: value` field.
    pub fn field(name: impl Into<RawBytes>, value: impl Into<RawBytes>) -> Self {
        Self::Field {
            name: name.into(),
            value: value.into(),
        }
    }

    /// A verbatim line.
    pub fn raw(raw: impl Into<RawBytes>) -> Self {
        Self::Raw { raw: raw.into() }
    }

    fn write(&self, le: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Field { name, value } => {
                out.extend_from_slice(name);
                out.extend_from_slice(b": ");
                out.extend_from_slice(value);
                out.extend_from_slice(le);
            }
            Self::Raw { raw } => out.extend_from_slice(raw),
        }
    }
}

/// Case of hexadecimal chunk sizes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HexCase {
    #[default]
    Lower,
    Upper,
}

/// One chunk of a chunked body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkSpec {
    /// Pause before this chunk is written.
    #[serde(default)]
    pub delay_ms: u64,
    /// Size text to send instead of the computed one (lets a plan lie about the size or
    /// pad it).
    #[serde(default)]
    pub size: Option<RawBytes>,
    /// Written verbatim after the size (for example `;name=value`).
    #[serde(default)]
    pub ext: RawBytes,
    pub data: RawBytes,
}

/// The last chunk and trailer section of a chunked body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastChunkSpec {
    #[serde(default)]
    pub delay_ms: u64,
    /// Size text; `0` when absent.
    #[serde(default)]
    pub size: Option<RawBytes>,
    #[serde(default)]
    pub ext: RawBytes,
    #[serde(default)]
    pub trailers: Vec<HeaderSpec>,
    /// Do not send the last chunk at all (a truncated chunked body).
    #[serde(default)]
    pub omit: bool,
}

/// A chunked body with explicit chunk boundaries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedSpec {
    pub chunks: Vec<ChunkSpec>,
    #[serde(default)]
    pub last: LastChunkSpec,
    /// Case of computed sizes.
    #[serde(default)]
    pub hex_case: HexCase,
    /// Minimum width of computed sizes, zero-padded.
    #[serde(default)]
    pub size_width: usize,
}

/// A message body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BodySpec {
    /// No body bytes.
    #[default]
    Empty,
    /// One body write.
    Bytes {
        data: RawBytes,
        #[serde(default)]
        delay_ms: u64,
    },
    /// Body bytes in explicit writes.
    Segments { segments: Vec<Segment> },
    /// A chunked body.
    Chunked(ChunkedSpec),
}

/// How a structured message is cut into writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    /// Parts without a delay are merged into the preceding write.
    #[default]
    Coalesce,
    /// The head and every body part are separate writes.
    PerPart,
}

fn crlf() -> RawBytes {
    RawBytes::from_static(b"\r\n")
}

/// A structured response (or interim response) that serialises exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    /// Status line without its line ending, for example `HTTP/1.1 200 OK`.
    pub status_line: RawBytes,
    /// Header lines in order, with exact name casing.
    #[serde(default)]
    pub headers: Vec<HeaderSpec>,
    /// Line ending used after the status line, `Field` headers, the head and chunk lines.
    #[serde(default = "crlf")]
    pub line_ending: RawBytes,
    #[serde(default)]
    pub body: BodySpec,
    /// Pause between the head and the first body part.
    #[serde(default)]
    pub body_delay_ms: u64,
    #[serde(default)]
    pub write_mode: WriteMode,
}

impl Message {
    /// A message with a status line, no headers and no body.
    pub fn new(status_line: impl Into<RawBytes>) -> Self {
        Self {
            status_line: status_line.into(),
            headers: Vec::new(),
            line_ending: crlf(),
            body: BodySpec::Empty,
            body_delay_ms: 0,
            write_mode: WriteMode::Coalesce,
        }
    }

    /// Appends a `name: value` header.
    pub fn header(mut self, name: impl Into<RawBytes>, value: impl Into<RawBytes>) -> Self {
        self.headers.push(HeaderSpec::field(name, value));
        self
    }

    /// Appends a verbatim header line (terminator included).
    pub fn raw_header(mut self, raw: impl Into<RawBytes>) -> Self {
        self.headers.push(HeaderSpec::raw(raw));
        self
    }

    /// Sets a single-write body. No header is added.
    pub fn body(mut self, data: impl Into<RawBytes>) -> Self {
        self.body = BodySpec::Bytes {
            data: data.into(),
            delay_ms: 0,
        };
        self
    }

    /// Sets the body.
    pub fn with_body(mut self, body: BodySpec) -> Self {
        self.body = body;
        self
    }

    /// The head: status line, headers and the empty line.
    pub fn head_bytes(&self) -> Vec<u8> {
        let le: &[u8] = &self.line_ending;
        let mut out = Vec::new();
        out.extend_from_slice(&self.status_line);
        out.extend_from_slice(le);
        for h in &self.headers {
            h.write(le, &mut out);
        }
        out.extend_from_slice(le);
        out
    }

    /// The message as write segments.
    pub fn segments(&self) -> Vec<Segment> {
        let le: &[u8] = &self.line_ending;
        let mut parts = vec![Segment {
            delay_ms: 0,
            bytes: RawBytes::from(self.head_bytes()),
        }];
        let mut first_body = true;
        let mut push_body = |parts: &mut Vec<Segment>, delay: u64, bytes: Vec<u8>| {
            let delay = if first_body {
                delay.saturating_add(self.body_delay_ms)
            } else {
                delay
            };
            first_body = false;
            parts.push(Segment {
                delay_ms: delay,
                bytes: RawBytes::from(bytes),
            });
        };
        match &self.body {
            BodySpec::Empty => {}
            BodySpec::Bytes { data, delay_ms } => {
                if !data.is_empty() || *delay_ms > 0 {
                    push_body(&mut parts, *delay_ms, data.to_vec());
                }
            }
            BodySpec::Segments { segments } => {
                for s in segments {
                    push_body(&mut parts, s.delay_ms, s.bytes.to_vec());
                }
            }
            BodySpec::Chunked(c) => {
                for ch in &c.chunks {
                    let mut b = Vec::new();
                    match &ch.size {
                        Some(s) => b.extend_from_slice(s),
                        None => b.extend_from_slice(
                            hex_size(ch.data.len(), c.hex_case, c.size_width).as_bytes(),
                        ),
                    }
                    b.extend_from_slice(&ch.ext);
                    b.extend_from_slice(le);
                    b.extend_from_slice(&ch.data);
                    b.extend_from_slice(le);
                    push_body(&mut parts, ch.delay_ms, b);
                }
                if !c.last.omit {
                    let mut b = Vec::new();
                    match &c.last.size {
                        Some(s) => b.extend_from_slice(s),
                        None => {
                            b.extend_from_slice(hex_size(0, c.hex_case, c.size_width).as_bytes())
                        }
                    }
                    b.extend_from_slice(&c.last.ext);
                    b.extend_from_slice(le);
                    for t in &c.last.trailers {
                        t.write(le, &mut b);
                    }
                    b.extend_from_slice(le);
                    push_body(&mut parts, c.last.delay_ms, b);
                }
            }
        }
        match self.write_mode {
            WriteMode::PerPart => parts,
            WriteMode::Coalesce => coalesce(parts),
        }
    }
}

fn hex_size(n: usize, case: HexCase, width: usize) -> String {
    let width = width.min(64);
    match case {
        HexCase::Lower => format!("{n:0width$x}"),
        HexCase::Upper => format!("{n:0width$X}"),
    }
}

/// Merges segments without delay into the preceding segment.
fn coalesce(parts: Vec<Segment>) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::with_capacity(parts.len());
    for p in parts {
        match out.last_mut() {
            Some(prev) if p.delay_ms == 0 => {
                let mut b = Vec::with_capacity(prev.bytes.len().saturating_add(p.bytes.len()));
                b.extend_from_slice(&prev.bytes);
                b.extend_from_slice(&p.bytes);
                prev.bytes = RawBytes::from(b);
            }
            _ => out.push(p),
        }
    }
    out
}

/// What is sent.
// Built once per response; boxing `Message` would only complicate plan construction.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Payload {
    /// Nothing at all.
    #[default]
    None,
    /// Exact bytes in explicit writes.
    Raw { segments: Vec<Segment> },
    /// A structured message.
    Message(Message),
}

impl Payload {
    /// The payload as write segments.
    pub fn segments(&self) -> Vec<Segment> {
        match self {
            Self::None => Vec::new(),
            Self::Raw { segments } => segments.clone(),
            Self::Message(m) => m.segments(),
        }
    }

    /// Every byte of the payload, delays ignored.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for s in self.segments() {
            out.extend_from_slice(&s.bytes);
        }
        out
    }
}

/// An interim (1xx) response, or any bytes sent before the final response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interim {
    #[serde(default)]
    pub delay_ms: u64,
    pub payload: Payload,
}

/// What happens to the connection after the response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum After {
    /// Wait for the next request.
    #[default]
    KeepAlive,
    /// Send FIN and release the connection.
    Close,
    /// Abortive close (RST). Needs [`crate::serve_connection_with_abort`]; otherwise the
    /// stream is dropped, which a TCP stack turns into FIN (or RST if unread data remains).
    Reset,
    /// Send FIN, then keep reading and discarding until the client closes or `linger_ms`
    /// passes (lingering close).
    HalfClose {
        #[serde(default)]
        linger_ms: u64,
    },
    /// Neither read nor write for `duration_ms`, then close (FIN).
    Hang { duration_ms: u64 },
    /// Hand the raw stream to [`crate::HttpHandler::take_over`] (101 upgrade, CONNECT).
    TakeOver,
}

/// Everything the engine does for one exchange.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsePlan {
    /// Pause before the first byte (after the request was read).
    #[serde(default)]
    pub delay_ms: u64,
    /// Sent before the final response, in order.
    #[serde(default)]
    pub interim: Vec<Interim>,
    #[serde(default)]
    pub response: Payload,
    #[serde(default)]
    pub after: After,
}

impl ResponsePlan {
    /// Send `bytes` in one write, then keep the connection alive.
    pub fn raw(bytes: impl Into<RawBytes>) -> Self {
        Self {
            response: Payload::Raw {
                segments: vec![Segment::new(bytes)],
            },
            ..Self::default()
        }
    }

    /// Send a structured message, then keep the connection alive.
    pub fn message(m: Message) -> Self {
        Self {
            response: Payload::Message(m),
            ..Self::default()
        }
    }

    /// Send nothing, then do `after`.
    pub fn silent(after: After) -> Self {
        Self {
            after,
            ..Self::default()
        }
    }

    /// Sets what happens after the response.
    pub fn then(mut self, after: After) -> Self {
        self.after = after;
        self
    }

    /// Sets the delay before the first byte.
    pub fn delayed(mut self, delay_ms: u64) -> Self {
        self.delay_ms = delay_ms;
        self
    }

    /// Adds an interim response.
    pub fn with_interim(mut self, delay_ms: u64, payload: Payload) -> Self {
        self.interim.push(Interim { delay_ms, payload });
        self
    }

    /// All write segments, interim responses first, `delay_ms` on the first one.
    pub fn segments(&self) -> Vec<Segment> {
        let mut out = Vec::new();
        let mut pending = self.delay_ms;
        let mut add = |delay: u64, segs: Vec<Segment>, out: &mut Vec<Segment>| {
            let mut first = true;
            for mut s in segs {
                if first {
                    s.delay_ms = s.delay_ms.saturating_add(delay).saturating_add(pending);
                    pending = 0;
                    first = false;
                }
                out.push(s);
            }
            if first {
                // Nothing written: carry the delay to the next write.
                pending = pending.saturating_add(delay);
            }
        };
        for i in &self.interim {
            add(i.delay_ms, i.payload.segments(), &mut out);
        }
        add(0, self.response.segments(), &mut out);
        out
    }

    /// Delay still pending after the last write (when the plan writes nothing).
    pub fn trailing_delay_ms(&self) -> u64 {
        if self.segments().is_empty() {
            self.interim
                .iter()
                .fold(self.delay_ms, |a, i| a.saturating_add(i.delay_ms))
        } else {
            0
        }
    }

    /// Every byte the plan writes, delays ignored.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for s in self.segments() {
            out.extend_from_slice(&s.bytes);
        }
        out
    }
}
