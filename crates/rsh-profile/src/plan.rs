//! The runtime's output: a self-contained, byte-exact response plan with annotations.

use std::time::Duration;

use bytes::Bytes;
use rsh_base::{AuthDecision, CapturedCredential};
use serde::{Deserialize, Serialize};

use crate::spec::{HandoffKindSpec, OutcomeKindSpec, StageSpec};

/// Where an answer came from (docs/03 §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseSource {
    /// Exact or parametric route compiled from captures.
    Exact,
    /// Validated class rule.
    Class,
    /// Nearest answer for a miss; the session should be marked.
    Degraded,
}

/// Matching tier that selected the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTier {
    Exact,
    Parametric,
    Class,
    /// Layer or profile fallback route used for a miss.
    Fallback,
}

/// Line ending of a head.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    #[default]
    Crlf,
    Lf,
}

impl LineEnding {
    /// The bytes.
    pub fn bytes(self) -> &'static [u8] {
        match self {
            LineEnding::Crlf => b"\r\n",
            LineEnding::Lf => b"\n",
        }
    }
}

/// One rendered header line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedHeader {
    /// `name` + `separator` + `value`.
    Pair {
        #[serde(with = "crate::lit::bytes_serde")]
        name: Bytes,
        #[serde(with = "crate::lit::bytes_serde")]
        separator: Bytes,
        #[serde(with = "crate::lit::bytes_serde")]
        value: Bytes,
    },
    /// The whole line.
    Raw(#[serde(with = "crate::lit::bytes_serde")] Bytes),
}

impl PlannedHeader {
    /// Name, when the line is a pair.
    pub fn name(&self) -> Option<&[u8]> {
        match self {
            PlannedHeader::Pair { name, .. } => Some(name),
            PlannedHeader::Raw(_) => None,
        }
    }

    /// Value, when the line is a pair.
    pub fn value(&self) -> Option<&[u8]> {
        match self {
            PlannedHeader::Pair { value, .. } => Some(value),
            PlannedHeader::Raw(_) => None,
        }
    }

    fn write(&self, out: &mut Vec<u8>, eol: LineEnding) {
        match self {
            PlannedHeader::Pair {
                name,
                separator,
                value,
            } => {
                out.extend_from_slice(name);
                out.extend_from_slice(separator);
                out.extend_from_slice(value);
            }
            PlannedHeader::Raw(line) => out.extend_from_slice(line),
        }
        out.extend_from_slice(eol.bytes());
    }
}

/// Chunk layout of a chunked body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkPlan {
    /// Exact chunk sizes; they sum to the body length.
    pub sizes: Vec<usize>,
    pub upper: bool,
    pub width: usize,
    pub trailers: Vec<PlannedHeader>,
}

/// How the body is delimited on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Framing {
    /// Body bytes as is (the head carries `Content-Length`).
    ContentLength,
    /// Body bytes as is, then the connection closes.
    CloseDelimited,
    /// No body bytes.
    NoBody,
    /// Chunked transfer coding.
    Chunked(ChunkPlan),
}

/// What happens to the connection after the message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionDisposition {
    #[default]
    KeepAlive,
    /// Close (FIN) after sending.
    Close,
    /// Reset (RST) after sending.
    Reset,
    /// Stop reading and hold the connection open, at most this long.
    Hang(Duration),
}

/// A structured HTTP message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpMessage {
    /// Raw status line, without line ending.
    #[serde(with = "crate::lit::bytes_serde")]
    pub status_line: Bytes,
    /// Status code parsed from the status line, when it has one.
    pub status_code: Option<u16>,
    pub headers: Vec<PlannedHeader>,
    pub line_ending: LineEnding,
    /// The full body (also when `framing` is `NoBody`, for HEAD-style answers).
    #[serde(with = "crate::lit::bytes_serde")]
    pub body: Bytes,
    pub framing: Framing,
}

/// The bytes to send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedMessage {
    Http(HttpMessage),
    /// Wire bytes, sent as is.
    Raw(#[serde(with = "crate::lit::bytes_serde")] Bytes),
}

impl PlannedMessage {
    /// The exact bytes to write.
    pub fn wire_bytes(&self) -> Vec<u8> {
        match self {
            PlannedMessage::Raw(b) => b.to_vec(),
            PlannedMessage::Http(m) => m.wire_bytes(),
        }
    }
}

fn chunk_size_line(n: usize, upper: bool, width: usize) -> String {
    if upper {
        format!("{n:0width$X}")
    } else {
        format!("{n:0width$x}")
    }
}

impl HttpMessage {
    /// The exact bytes to write.
    pub fn wire_bytes(&self) -> Vec<u8> {
        let eol = self.line_ending;
        let mut out = Vec::with_capacity(self.status_line.len() + 64 + self.body.len());
        out.extend_from_slice(&self.status_line);
        out.extend_from_slice(eol.bytes());
        for h in &self.headers {
            h.write(&mut out, eol);
        }
        out.extend_from_slice(eol.bytes());
        match &self.framing {
            Framing::ContentLength | Framing::CloseDelimited => out.extend_from_slice(&self.body),
            Framing::NoBody => {}
            Framing::Chunked(c) => {
                // Sizes come from templates or handlers: zero sizes are skipped (a zero chunk
                // would end the body), and bytes the sizes do not cover go in a last chunk.
                let len = self.body.len();
                let mut pos = 0usize;
                let sizes = c.sizes.iter().copied().chain(std::iter::once(usize::MAX));
                for size in sizes {
                    let end = pos.saturating_add(size).min(len);
                    let Some(chunk) = self.body.get(pos..end).filter(|b| !b.is_empty()) else {
                        continue;
                    };
                    out.extend_from_slice(
                        chunk_size_line(chunk.len(), c.upper, c.width).as_bytes(),
                    );
                    out.extend_from_slice(b"\r\n");
                    out.extend_from_slice(chunk);
                    out.extend_from_slice(b"\r\n");
                    pos = end;
                }
                out.extend_from_slice(chunk_size_line(0, c.upper, c.width).as_bytes());
                out.extend_from_slice(b"\r\n");
                for t in &c.trailers {
                    t.write(&mut out, LineEnding::Crlf);
                }
                out.extend_from_slice(b"\r\n");
            }
        }
        out
    }

    /// First value of a header (ASCII case-insensitive name).
    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.headers.iter().find_map(|h| match h {
            PlannedHeader::Pair { name: n, value, .. } if n.eq_ignore_ascii_case(name) => {
                Some(value.as_ref())
            }
            _ => None,
        })
    }
}

/// Vuln-pack attribution of an answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnAnnotation {
    pub pack: String,
    pub stage: Option<StageSpec>,
    pub cves: Vec<String>,
    pub outcome: OutcomeKindSpec,
}

/// Where the session continues after an outcome stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffDescriptor {
    pub pack: String,
    pub kind: HandoffKindSpec,
    pub target: Option<String>,
    pub params: serde_json::Value,
}

/// A honeytoken placed in a response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoneytokenEmission {
    pub token: String,
    pub kind: String,
    /// Pack that declares it, if any.
    pub pack: Option<String>,
}

/// A flow transition caused by the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateChange {
    pub flow: String,
    pub event: String,
    pub from: String,
    pub to: String,
    /// The event matched no transition and changed nothing.
    pub ignored: bool,
}

/// A credential extracted from the request, and the policy's verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialAttempt {
    /// Extraction point identifier.
    pub extractor: String,
    pub credential: CapturedCredential,
    pub decision: AuthDecision,
}

/// What the runtime knows about an answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotations {
    pub profile: String,
    pub route_id: String,
    pub source: ResponseSource,
    pub tier: MatchTier,
    pub layer: String,
    /// Path parameters of a parametric route (lossy UTF-8).
    pub params: Vec<(String, String)>,
    pub vuln: Option<VulnAnnotation>,
    /// Attribution signature.
    pub signature: Option<String>,
    pub handoff: Option<HandoffDescriptor>,
    pub honeytokens: Vec<HoneytokenEmission>,
    pub state_changes: Vec<StateChange>,
    pub credentials: Vec<CredentialAttempt>,
    pub handler: Option<String>,
    /// Capture reference of the route.
    pub evidence: Option<String>,
}

/// A complete answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsePlan {
    /// `None`: send nothing.
    pub message: Option<PlannedMessage>,
    pub connection: ConnectionDisposition,
    /// Target processing time sampled from the route's latency class. The caller pads its
    /// own processing time up to this value.
    pub delay: Duration,
    pub annotations: Annotations,
}

impl ResponsePlan {
    /// The exact bytes to write (empty when silent).
    pub fn wire_bytes(&self) -> Vec<u8> {
        self.message
            .as_ref()
            .map(PlannedMessage::wire_bytes)
            .unwrap_or_default()
    }

    /// The structured HTTP message, if any.
    pub fn http(&self) -> Option<&HttpMessage> {
        match &self.message {
            Some(PlannedMessage::Http(m)) => Some(m),
            _ => None,
        }
    }
}

/// An answer given before the request body is read ([`crate::Runtime::respond_before_body`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyAnswer {
    pub plan: ResponsePlan,
    /// What becomes of the unread body.
    pub body: crate::spec::BodyFate,
}

/// Why a request was a miss.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum MissReason {
    /// No layer claims the request.
    NoLayer,
    /// No route matches in the answering layer.
    NoRoute,
    /// Only an unvalidated class rule matches.
    UnvalidatedClass { rule: String },
    /// The matching route needs a handler host and none is configured.
    HandlerUnavailable { route: String, handler: String },
    /// The handler failed.
    HandlerFailed {
        route: String,
        handler: String,
        error: String,
    },
    /// The matching route could not be rendered.
    RenderFailed { route: String, error: String },
    /// The state store failed.
    StateUnavailable { error: String },
}

/// A request with no exact answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Miss {
    pub reason: MissReason,
    /// Layer that should have answered.
    pub layer: Option<String>,
    /// Nearest degraded answer, if the profile has one.
    pub degraded: Option<Box<ResponsePlan>>,
    /// Routes whose key matched but whose conditions did not.
    pub near: Vec<String>,
    pub credentials: Vec<CredentialAttempt>,
}

/// Result of [`crate::Runtime::respond`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Answer(ResponsePlan),
    Miss(Miss),
}

impl Outcome {
    /// The plan to send: the answer, or the degraded plan of a miss.
    pub fn plan(&self) -> Option<&ResponsePlan> {
        match self {
            Outcome::Answer(p) => Some(p),
            Outcome::Miss(m) => m.degraded.as_deref(),
        }
    }

    /// True for a miss.
    pub fn is_miss(&self) -> bool {
        matches!(self, Outcome::Miss(_))
    }
}

/// Parses the status code from a status line (`HTTP/1.1 404 Not Found` → 404).
pub(crate) fn parse_status_code(line: &[u8]) -> Option<u16> {
    let mut parts = line.split(|&b| b == b' ').filter(|p| !p.is_empty());
    let _version = parts.next()?;
    let code = parts.next()?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_wire() {
        let m = HttpMessage {
            status_line: Bytes::from_static(b"HTTP/1.1 200 OK"),
            status_code: Some(200),
            headers: vec![PlannedHeader::Pair {
                name: Bytes::from_static(b"Transfer-Encoding"),
                separator: Bytes::from_static(b": "),
                value: Bytes::from_static(b"chunked"),
            }],
            line_ending: LineEnding::Crlf,
            body: Bytes::from_static(b"hello world"),
            framing: Framing::Chunked(ChunkPlan {
                sizes: vec![5, 6],
                upper: true,
                width: 2,
                trailers: vec![],
            }),
        };
        assert_eq!(
            m.wire_bytes(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n05\r\nhello\r\n06\r\n world\r\n00\r\n\r\n"
        );
        assert_eq!(m.header(b"transfer-encoding"), Some(&b"chunked"[..]));

        // Zero sizes are skipped; uncovered bytes go in a last chunk.
        let mut m = m;
        m.headers.clear();
        m.framing = Framing::Chunked(ChunkPlan {
            sizes: vec![0, 3, 0],
            upper: false,
            width: 0,
            trailers: vec![],
        });
        assert_eq!(
            m.wire_bytes(),
            b"HTTP/1.1 200 OK\r\n\r\n3\r\nhel\r\n8\r\nlo world\r\n0\r\n\r\n"
        );
    }

    #[test]
    fn status_codes() {
        assert_eq!(parse_status_code(b"HTTP/1.1 404 Not Found"), Some(404));
        assert_eq!(parse_status_code(b"HTTP/1.1 4040"), None);
        assert_eq!(parse_status_code(b""), None);
    }
}
