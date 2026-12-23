//! Protocol anomalies: everything a strict server would reject or a scanner would probe.
//!
//! The parser never rejects input. It reports, in detection order, what was unusual. Offsets
//! are byte offsets into the raw bytes the anomaly belongs to: the request head
//! ([`crate::RequestHead::raw`]) for head anomalies, the raw body
//! ([`crate::RequestBody::raw`]) for chunk-framing anomalies, the raw prefix for
//! [`crate::Unparseable`] inputs. `header` fields index [`crate::RequestHead::headers`].

use serde::{Deserialize, Serialize};

use crate::grammar::{HeaderLinePart, RequestLinePart};
use crate::raw::RawBytes;

/// Which part of an exchange the engine was waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Waiting for the first byte of a request.
    Idle,
    /// Reading the request line and header fields.
    Head,
    /// Reading the message body.
    Body,
}

/// A recognised non-HTTP protocol at the start of a request.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum NonHttpKind {
    /// A TLS record (`0x14..=0x17`, `0x03`, minor). `handshake` is set for content type 22.
    Tls {
        content_type: u8,
        record_version: u16,
        handshake: bool,
        /// Declared record length.
        record_len: u16,
    },
    /// An SSLv2-format ClientHello.
    SslV2,
    /// An SSH identification string (`SSH-`).
    Ssh,
    /// A TPKT header, as RDP and other ISO transports send.
    Tpkt,
    /// A NetBIOS session message carrying SMB1, SMB2 or SMB3.
    Smb,
    /// Something else that cannot start an HTTP request.
    Binary { first_byte: u8 },
}

/// One unusual property of received bytes. See the module documentation for offsets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Anomaly {
    // --- Line structure -------------------------------------------------------------------
    /// Empty lines before the request line.
    LeadingEmptyLines { count: usize },
    /// A line terminated by LF without CR. `offset` is the LF.
    BareLf { offset: usize },
    /// A CR not followed by LF inside a line.
    BareCr { offset: usize },

    // --- Request line ---------------------------------------------------------------------
    /// The request line starts with whitespace or is empty.
    EmptyMethod,
    /// A byte outside `tchar` in the method (NUL and controls included).
    InvalidMethodByte { offset: usize, byte: u8 },
    /// The request line has a method only.
    MissingTarget,
    /// A separator other than exactly one SP, or whitespace at the line ends.
    RequestLineWhitespace { offset: usize },
    /// More than three whitespace-separated tokens: the target view spans the middle ones.
    WhitespaceInTarget { offset: usize },
    /// A control, space or non-ASCII byte in the target (NUL included).
    InvalidTargetByte { offset: usize, byte: u8 },
    /// `scheme://...` target.
    AbsoluteFormTarget,
    /// `host:port` target.
    AuthorityFormTarget { method_is_connect: bool },
    /// `*` target.
    AsteriskFormTarget { method_is_options: bool },
    /// A target in none of the four forms (empty included).
    UnrecognisedTargetForm,
    /// `CONNECT` with a target that is not in authority form.
    ConnectWithoutAuthority,
    /// No version token.
    MissingVersion,
    /// A two-token request line that ended the head (HTTP/0.9 simple request).
    Http09SimpleRequest,
    /// A version token that is not `HTTP/` DIGIT `.` DIGIT (case-sensitive).
    BadVersion { raw: RawBytes },
    /// A well-formed version other than 1.0 and 1.1.
    UnusualVersion { major: u8, minor: u8 },
    /// `PRI * HTTP/2.0`: the HTTP/2 connection preface.
    Http2Preface,
    /// A version token that is not `HTTP/` DIGIT `.` DIGIT but parses under the policy's
    /// lenient `parse.version` syntax (`HTTP/1.01`, `http/1.1`).
    NonCanonicalVersion { raw: RawBytes },
    /// The policy's request-line grammar rejected the byte at `offset` (in the bytes
    /// received for the exchange) before the line ended.
    RequestLineRejected {
        offset: usize,
        byte: u8,
        part: RequestLinePart,
    },

    // --- Header fields --------------------------------------------------------------------
    /// The policy's header-line grammar rejected the byte at `offset` (in the bytes received
    /// for the exchange) before the head ended; `line` counts header lines from 0.
    HeaderLineRejected {
        line: usize,
        offset: usize,
        byte: u8,
        part: HeaderLinePart,
    },
    /// A continuation line (obs-fold) appended to header `header`.
    ObsFold { header: usize, offset: usize },
    /// A continuation line with no header before it; kept as its own header entry.
    ContinuationWithoutHeader { header: usize, offset: usize },
    /// A header line without a colon.
    MissingColon { header: usize },
    /// A header line starting with a colon.
    EmptyHeaderName { header: usize },
    /// Whitespace between the field name and the colon.
    WhitespaceBeforeColon { header: usize },
    /// A byte outside `tchar` in a field name.
    InvalidHeaderNameByte {
        header: usize,
        offset: usize,
        byte: u8,
    },
    /// A control byte other than HTAB in a field value (NUL included).
    InvalidHeaderValueByte {
        header: usize,
        offset: usize,
        byte: u8,
    },
    /// No `Host` in an HTTP/1.1 (or later) request.
    MissingHost,
    /// More than one `Host` field.
    DuplicateHost { count: usize },
    /// A `Content-Length` value that is not a decimal number that fits in 64 bits.
    InvalidContentLength { header: usize, value: RawBytes },
    /// The same `Content-Length` value given more than once (fields or list members).
    DuplicateContentLength { count: usize },
    /// Different `Content-Length` values.
    ConflictingContentLength { values: Vec<RawBytes> },
    /// Both `Content-Length` and `Transfer-Encoding`.
    ContentLengthWithTransferEncoding,
    /// `Transfer-Encoding` whose final coding is not `chunked`.
    TransferEncodingNotChunked { value: RawBytes },
    /// `chunked` listed more than once.
    ChunkedRepeated,
    /// A transfer coding the engine does not know (`chunked`, `gzip`, `x-gzip`, `deflate`,
    /// `compress`, `x-compress`, `identity`).
    UnknownTransferCoding { coding: RawBytes },
    /// A `Transfer-Encoding` value that is not exactly a lower-case coding list
    /// (`Chunked`, ` chunked`, `chunked;x`...).
    NonCanonicalTransferEncoding { value: RawBytes },
    /// `Transfer-Encoding` in an HTTP/1.0 request.
    TransferEncodingInHttp10,
    /// An `Expect` value other than `100-continue`.
    UnknownExpectation { value: RawBytes },

    // --- Limits ---------------------------------------------------------------------------
    /// The request line exceeded `limits.max_request_line`.
    RequestLineTooLong { limit: usize },
    /// A header line exceeded `limits.max_header_line`. `line` counts physical header lines
    /// from zero (continuation lines included).
    HeaderLineTooLong { line: usize, limit: usize },
    /// More header lines than `limits.max_headers`.
    TooManyHeaders { limit: usize },
    /// More empty lines before the request line than `limits.max_leading_empty_lines`.
    TooManyLeadingEmptyLines { limit: usize },
    /// The head exceeded `limits.max_head`.
    HeadTooLarge { limit: usize },
    /// The body exceeded `limits.max_body`; reading stopped there.
    BodyTooLarge { limit: u64, declared: Option<u64> },
    /// The trailer section exceeded `limits.max_trailers`.
    TrailersTooLarge { limit: usize },

    // --- Chunked framing (offsets into the raw body) ----------------------------------------
    /// A chunk-size line without hex digits or with an invalid byte.
    BadChunkSize { offset: usize },
    /// A chunk size that does not fit in 64 bits.
    ChunkSizeOverflow { offset: usize },
    /// A chunk-size line longer than `limits.max_chunk_line`.
    ChunkLineTooLong { offset: usize, limit: usize },
    /// Whitespace in a chunk-size line (around the size or before an extension).
    ChunkSizeWhitespace { offset: usize },
    /// A chunk extension (`;name=value`).
    ChunkExtension { offset: usize },
    /// Chunk data not followed by CRLF.
    ChunkMissingCrlf { offset: usize },
    /// A chunk-framing line ended by a bare LF.
    ChunkBareLf { offset: usize },

    // --- Incomplete input -----------------------------------------------------------------
    /// A timeout fired before the phase completed.
    IncompleteAtTimeout { phase: Phase },
    /// The client closed its sending side before the phase completed.
    IncompleteAtEof { phase: Phase },
    /// The client had closed its sending side (half close) when the complete request was
    /// answered (looked for only when `half_close.detect_ms` is set).
    ClientHalfClosed,

    // --- Not HTTP, and data around requests ---------------------------------------------------
    /// Bytes from another protocol where a request should start.
    NonHttp(NonHttpKind),
    /// Bytes that start a new request were already received after this one.
    PipelinedData { len: usize },
    /// Bytes that cannot start a request were received after this one.
    TrailingGarbage { len: usize },

    /// The anomaly list reached `limits.max_anomalies`; `dropped` more were not recorded.
    AnomaliesTruncated { dropped: usize },
}

/// A bounded, ordered anomaly list.
#[derive(Clone, Debug, Default)]
pub(crate) struct AnomalySink {
    list: Vec<Anomaly>,
    max: usize,
    dropped: usize,
}

impl AnomalySink {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            list: Vec::new(),
            max,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, a: Anomaly) {
        if self.list.len() < self.max {
            self.list.push(a);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The anomalies recorded so far.
    pub(crate) fn snapshot(&self) -> Vec<Anomaly> {
        self.list.clone()
    }

    pub(crate) fn finish(mut self) -> Vec<Anomaly> {
        if self.dropped > 0 {
            self.list.push(Anomaly::AnomaliesTruncated {
                dropped: self.dropped,
            });
        }
        self.list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sink_truncates() {
        let mut s = AnomalySink::new(2);
        for _ in 0..5 {
            s.push(Anomaly::MissingHost);
        }
        let v = s.finish();
        assert_eq!(v.len(), 3);
        assert_eq!(v[2], Anomaly::AnomaliesTruncated { dropped: 3 });
    }

    #[test]
    fn serde_shape() {
        let a = Anomaly::InvalidMethodByte {
            offset: 0,
            byte: 0x16,
        };
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"invalid_method_byte","offset":0,"byte":22}"#
        );
        let n = Anomaly::NonHttp(NonHttpKind::Ssh);
        let json = serde_json::to_string(&n).unwrap();
        assert_eq!(json, r#"{"kind":"non_http","protocol":"ssh"}"#);
        assert_eq!(serde_json::from_str::<Anomaly>(&json).unwrap(), n);
    }
}
