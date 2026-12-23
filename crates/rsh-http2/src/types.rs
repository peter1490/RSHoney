//! Handler interface, requests, response plans, telemetry events and the connection summary.

use bytes::Bytes;
use rsh_base::{BoxFuture, CapturedCredential, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::frame::{ErrorCode, PrioritySpec, SettingEntry};
use crate::hpack::{DecodedField, FieldRepresentation};
use crate::persona::{PushPromiseSpec, Violation};

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

/// Stream metadata delivered with a request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMeta {
    /// Priority block of the opening HEADERS frame.
    pub priority: Option<PrioritySpec>,
    /// Flags byte of the opening HEADERS frame.
    pub headers_flags: u8,
    /// HEADERS plus CONTINUATION frames of the request header block.
    pub header_frames: u32,
    /// Encoded size of the request header block.
    pub header_block_len: u32,
    /// Decoded header list size (RFC 9113 §6.5.2 accounting).
    pub header_list_size: u64,
    /// Fields past `limits.max_header_list_size` were dropped.
    pub headers_truncated: bool,
    /// The opening HEADERS frame was padded.
    pub padded: bool,
    /// END_STREAM was on the opening HEADERS frame.
    pub end_stream_on_headers: bool,
    /// DATA frames received.
    pub data_frames: u32,
    /// Body bytes received (including those not kept).
    pub body_bytes_received: u64,
    /// Body bytes past `limits.max_request_body_bytes` were dropped.
    pub body_truncated: bool,
    /// Stream 1 created by an `Upgrade: h2c` request (fields come from HTTP/1).
    pub upgraded: bool,
    /// The request was handed over before its body ([`H2Handler::stream_request`]); the
    /// body arrives through a [`crate::RequestBodyStream`].
    #[serde(default)]
    pub body_streamed: bool,
    /// A request the server promised (PUSH_PROMISE, persona `push`): the client stream it
    /// was promised on. The request's fields were built by the engine, not received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_from: Option<u32>,
}

/// One request, as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2Request {
    pub stream_id: u32,
    /// Pseudo-header and regular fields in wire order, raw names and values.
    pub fields: Vec<DecodedField>,
    pub body: Bytes,
    /// Trailer fields in wire order.
    pub trailers: Vec<DecodedField>,
    pub meta: StreamMeta,
    /// Request-level violations the persona chose to deliver rather than reject.
    pub anomalies: Vec<Violation>,
}

impl H2Request {
    /// First field with this exact name.
    pub fn field(&self, name: &str) -> Option<&Bytes> {
        self.fields
            .iter()
            .find(|f| f.name == name.as_bytes())
            .map(|f| &f.value)
    }

    /// Pseudo-header fields (names starting with `:`), in wire order.
    pub fn pseudo(&self) -> impl Iterator<Item = &DecodedField> {
        self.fields.iter().filter(|f| f.name.first() == Some(&b':'))
    }

    /// Regular fields, in wire order.
    pub fn headers(&self) -> impl Iterator<Item = &DecodedField> {
        self.fields.iter().filter(|f| f.name.first() != Some(&b':'))
    }

    /// `:method`.
    pub fn method(&self) -> Option<&Bytes> {
        self.field(":method")
    }

    /// `:path`.
    pub fn path(&self) -> Option<&Bytes> {
        self.field(":path")
    }

    /// `:authority`.
    pub fn authority(&self) -> Option<&Bytes> {
        self.field(":authority")
    }
}

// ---------------------------------------------------------------------------------------------
// Response plans
// ---------------------------------------------------------------------------------------------

/// A response header or trailer field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseField {
    pub name: Bytes,
    pub value: Bytes,
    /// Encode with the never-indexed representation.
    #[serde(default)]
    pub sensitive: bool,
}

impl ResponseField {
    /// A non-sensitive field.
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            sensitive: false,
        }
    }
}

/// How the body is cut into DATA frames.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "sizes", rename_all = "snake_case")]
pub enum BodyFraming {
    /// Chunks of `data.max_frame_size`.
    #[default]
    PolicyDefault,
    /// These DATA payload sizes in order (0 gives an empty frame); bytes left over use the
    /// policy default; sizes beyond the body are cut to it. Frames are still split when the
    /// peer's frame size or flow-control window requires it.
    Sizes(Vec<u32>),
}

/// How the stream (or connection) ends after the response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StreamEnd {
    /// END_STREAM on the last frame.
    #[default]
    EndStream,
    /// No END_STREAM; RST_STREAM with this code instead.
    Reset { code: ErrorCode },
    /// No END_STREAM; GOAWAY with this code, then the connection drains and closes.
    Goaway {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
    /// No END_STREAM; close the transport.
    Close,
    /// No END_STREAM; leave the stream open until the connection ends.
    KeepOpen,
}

/// A response to send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub status: u16,
    /// Regular fields in the order to send them.
    #[serde(default)]
    pub headers: Vec<ResponseField>,
    #[serde(default)]
    pub body: Bytes,
    #[serde(default)]
    pub framing: BodyFraming,
    #[serde(default)]
    pub trailers: Vec<ResponseField>,
    /// Delay before the HEADERS frame.
    #[serde(default)]
    pub delay_ms: u64,
    /// Delay before each DATA frame of the planned framing.
    #[serde(default)]
    pub data_delay_ms: u64,
    /// Delay before the trailers.
    #[serde(default)]
    pub trailers_delay_ms: u64,
    #[serde(default)]
    pub end: StreamEnd,
    /// Requests to promise with this response, after those of the persona's push rules.
    /// Sent only when the persona has a `push` section and the client allows push; an
    /// invalid one (not `GET`/`HEAD`, not an origin-form path) is left out.
    #[serde(default)]
    pub promises: Vec<PushPromiseSpec>,
}

impl Response {
    /// A response with this status and nothing else.
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Bytes::new(),
            framing: BodyFraming::PolicyDefault,
            trailers: Vec::new(),
            delay_ms: 0,
            data_delay_ms: 0,
            trailers_delay_ms: 0,
            end: StreamEnd::EndStream,
            promises: Vec::new(),
        }
    }

    /// Adds a request to promise ([`Response::promises`]).
    pub fn promise(mut self, promise: PushPromiseSpec) -> Self {
        self.promises.push(promise);
        self
    }

    /// Appends a header field.
    pub fn header(mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        self.headers.push(ResponseField::new(name, value));
        self
    }

    /// Sets the body.
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }
}

/// What the handler wants done with a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ResponsePlan {
    Respond(Response),
    /// RST_STREAM with this code, without a response.
    Reset {
        code: ErrorCode,
        #[serde(default)]
        delay_ms: u64,
    },
    /// GOAWAY without a response; other streams finish, then the connection closes.
    Goaway {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
        #[serde(default)]
        delay_ms: u64,
    },
    /// Close the transport.
    Close {
        #[serde(default)]
        delay_ms: u64,
    },
    /// Never answer; the stream stays open until the connection ends.
    NoResponse,
}

// ---------------------------------------------------------------------------------------------
// Handler and telemetry
// ---------------------------------------------------------------------------------------------

/// Application side of the engine: answers requests and receives telemetry.
pub trait H2Handler: Send + Sync + 'static {
    /// Produces the plan for one complete request. Called concurrently for concurrent
    /// streams; a stream reset by the client cancels its future.
    fn handle<'a>(&'a self, conn: &'a ConnInfo, request: H2Request) -> BoxFuture<'a, ResponsePlan>;

    /// Receives telemetry. Must not block.
    fn on_event(&self, _conn: &ConnInfo, _event: &H2Event) {}

    /// Asked once the header block of a request with a body is complete: `true` hands the
    /// request over at once to [`H2Handler::handle_stream`], its body following as it
    /// arrives (CONNECT tunnels, uploads). Default: `false` (the body is buffered and
    /// [`H2Handler::handle`] gets the complete request).
    fn stream_request(&self, _conn: &ConnInfo, _request: &H2Request) -> bool {
        false
    }

    /// Produces the plan for a request handed over before its body. Body bytes are
    /// credited back to the client (WINDOW_UPDATE, per `flow_control`) only as
    /// [`crate::RequestBodyStream::next`] returns them, so a handler that stops reading
    /// stalls the client instead of filling memory. The response can be written
    /// progressively with the [`crate::ResponseWriter`]; once used, return
    /// [`ResponsePlan::NoResponse`] (or `Reset`, `Goaway`, `Close` to end after what was
    /// written). The default collects the body (up to `limits.max_request_body_bytes`,
    /// the rest counted and dropped) and calls [`H2Handler::handle`].
    fn handle_stream<'a>(
        &'a self,
        conn: &'a ConnInfo,
        stream: crate::stream::StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            let crate::stream::StreamingRequest {
                mut request, body, ..
            } = stream;
            let limit = body.collect_limit();
            let collected = body.collect(limit).await;
            request.body = collected.data;
            request.trailers = collected.trailers;
            request.meta.body_truncated |= collected.truncated;
            self.handle(conn, request).await
        })
    }
}

/// How the connection reached (or failed to reach) HTTP/2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryMode {
    /// Nothing decisive was received.
    #[default]
    None,
    /// Client preface over TLS.
    Tls,
    /// Client preface over cleartext ("prior knowledge").
    PriorKnowledge,
    /// `Upgrade: h2c`.
    H2cUpgrade,
    /// An HTTP/1 request answered per `http1_on_h2_endpoint`.
    Http1Rejected,
    /// Bytes that were neither a preface nor HTTP/1.
    BadPreface,
}

/// One PRIORITY frame (fingerprint material).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityFrameInfo {
    pub stream_id: u32,
    pub spec: PrioritySpec,
}

/// Client fingerprint material, as in passive HTTP/2 fingerprinting: what a client library
/// sends before and in its first request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFingerprint {
    /// First SETTINGS frame, parameters in wire order.
    pub settings: Vec<SettingEntry>,
    /// The settings came from the `HTTP2-Settings` header of an h2c upgrade.
    pub settings_via_upgrade: bool,
    /// Connection-level WINDOW_UPDATE increment received before the first request.
    pub window_update: Option<u32>,
    /// PRIORITY frames received before the first request.
    pub priorities: Vec<PriorityFrameInfo>,
    /// Frame type codes received before the first request, in order.
    pub frames_before_request: Vec<u8>,
    /// Flags of the first request's HEADERS frame.
    pub first_headers_flags: Option<u8>,
    /// Priority block of the first request's HEADERS frame.
    pub first_headers_priority: Option<PrioritySpec>,
    /// Pseudo-header names of the first request, in wire order.
    pub pseudo_order: Vec<String>,
    /// Regular field names of the first request, in wire order.
    pub header_order: Vec<String>,
    /// HPACK representation of each field of the first request.
    pub representations: Vec<FieldRepresentation>,
    /// Huffman use per field of the first request (`true` when the value was coded).
    pub huffman_values: Vec<bool>,
    /// Raw first request header block.
    pub first_header_block: Bytes,
}

impl ClientFingerprint {
    /// Text rendering in the style of the Akamai passive HTTP/2 fingerprint:
    /// `settings|window_update|priorities|pseudo_order`, with `id:value` pairs joined by
    /// `;`, `0`/`00` for absent parts, priorities as `stream:exclusive:dependency:weight`
    /// (weight as effective weight, wire byte + 1) and pseudo-headers by their first letter.
    pub fn akamai_text(&self) -> String {
        let s: Vec<String> = self
            .settings
            .iter()
            .map(|e| format!("{}:{}", e.id.0, e.value))
            .collect();
        let wu = self
            .window_update
            .map_or_else(|| "00".to_owned(), |w| w.to_string());
        let p: Vec<String> = self
            .priorities
            .iter()
            .map(|p| {
                format!(
                    "{}:{}:{}:{}",
                    p.stream_id,
                    u8::from(p.spec.exclusive),
                    p.spec.dependency,
                    u16::from(p.spec.weight) + 1
                )
            })
            .collect();
        let ps: Vec<String> = self
            .pseudo_order
            .iter()
            .map(|n| n.chars().nth(1).map(String::from).unwrap_or_default())
            .collect();
        format!(
            "{}|{}|{}|{}",
            s.join(";"),
            wu,
            if p.is_empty() {
                "0".to_owned()
            } else {
                p.join(",")
            },
            ps.join(",")
        )
    }
}

/// The reaction actually applied to a violation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AppliedReaction {
    Goaway {
        code: ErrorCode,
        debug: String,
    },
    RstStream {
        stream_id: u32,
        code: ErrorCode,
    },
    Close,
    Ignore,
    Deliver,
    /// The engine answered the request with the persona's response.
    Respond {
        stream_id: u32,
        status: u16,
    },
}

/// Telemetry emitted through [`H2Handler::on_event`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum H2Event {
    /// The connection's entry mode was decided.
    Entry { mode: EntryMode },
    /// An HTTP/1 request head (rejected or upgraded).
    Http1Request {
        raw_head: Bytes,
        method: Bytes,
        target: Bytes,
        version: Bytes,
        upgrade_h2c: bool,
    },
    /// Fingerprint material, once the first request header block is complete (or at close
    /// if there was none).
    ClientFingerprint(ClientFingerprint),
    /// A non-ACK SETTINGS frame from the client (the `index`-th).
    ClientSettings {
        index: u32,
        params: Vec<SettingEntry>,
    },
    /// The client reset a stream.
    StreamReset { stream_id: u32, code: ErrorCode },
    /// The client sent GOAWAY.
    ClientGoaway {
        last_stream_id: u32,
        code: ErrorCode,
        debug: Bytes,
    },
    /// A protocol violation, limit or timeout, and the reaction applied.
    Anomaly {
        violation: Violation,
        stream_id: Option<u32>,
        detail: String,
        reaction: AppliedReaction,
    },
    /// The engine answered a request itself (a `respond` reaction): the handler never saw
    /// it, so its fields are recorded here.
    RequestRefused {
        stream_id: u32,
        violation: Violation,
        status: u16,
        fields: Vec<crate::hpack::DecodedField>,
    },
    /// A frame of an unknown type.
    UnknownFrame {
        kind: u8,
        flags: u8,
        stream_id: u32,
        length: u32,
    },
    /// Credentials found in a request (HTTP Basic).
    Credential {
        stream_id: u32,
        credential: CapturedCredential,
    },
    /// Emitted once per violation kind when the connection ends: `Anomaly` events past
    /// `limits.max_anomaly_events_per_kind` that were counted instead of emitted.
    AnomaliesSuppressed { violation: Violation, count: u32 },
    /// A PUSH_PROMISE was sent (persona `push`).
    PushPromised {
        stream_id: u32,
        promised_stream_id: u32,
        method: String,
        path: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Summary and errors
// ---------------------------------------------------------------------------------------------

/// A GOAWAY frame, sent or received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoawayInfo {
    pub last_stream_id: u32,
    pub code: ErrorCode,
    pub debug: Bytes,
}

/// Why the connection ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum CloseReason {
    /// The client closed its side and nothing was left to send.
    #[default]
    PeerClosed,
    /// A transport error.
    IoError { message: String },
    /// A write blocked longer than `timeouts.write_ms`.
    WriteTimeout,
    /// The reaction to a violation ended the connection.
    Violation { violation: Violation },
    /// The handler asked for GOAWAY or close.
    Handler,
    /// The client sent GOAWAY.
    ClientGoaway,
    /// An HTTP/1 request was answered and the connection closed.
    Http1Rejected,
}

/// What happened on one connection. Returned by [`crate::serve_connection`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2Summary {
    pub mode: EntryMode,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub frames_received: u64,
    pub frames_sent: u64,
    pub streams_opened: u32,
    pub requests: u32,
    pub client_resets: u32,
    pub server_resets: u32,
    pub goaway_sent: Option<GoawayInfo>,
    /// The last GOAWAY received; `client_goaways` counts them all.
    pub goaway_received: Option<GoawayInfo>,
    /// First violations, up to `limits.max_telemetry_items`.
    pub violations: Vec<Violation>,
    pub violations_total: u32,
    pub fingerprint: Option<ClientFingerprint>,
    /// Largest amount of attacker-driven data buffered at once (read buffer, header block,
    /// request bodies, pending output).
    pub peak_buffered_bytes: u64,
    pub close: CloseReason,
    /// PUSH_PROMISE frames sent.
    #[serde(default)]
    pub pushes_promised: u32,
    /// GOAWAY frames received, those past `limits.max_telemetry_items` included.
    #[serde(default)]
    pub client_goaways: u32,
}

/// Errors that prevent serving at all. Once serving has started, every outcome (including
/// transport errors) is reported in [`H2Summary::close`].
#[derive(Debug, thiserror::Error)]
pub enum H2Error {
    #[error("invalid persona: {0}")]
    InvalidPersona(String),
}
