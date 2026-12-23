//! [`H2Persona`]: everything about an HTTP/2 server that a client can observe.
//!
//! The engine holds no product behaviour of its own. Settings, frame ordering, HPACK choices,
//! DATA sizing, flow control, error reactions, limits and timeouts all come from here. A
//! persona is meant to be compiled from captures of a real product (rule R1); there is no
//! `Default` implementation on purpose.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::frame::{ErrorCode, SettingEntry, SettingId};
use crate::hpack::HpackEncoderPolicy;

/// Hard cap on the advertised `SETTINGS_HEADER_TABLE_SIZE` the engine accepts in a persona,
/// so a client cannot make the decoder hold more than this per connection.
pub const MAX_DECODER_TABLE_SIZE: u32 = 1 << 20;

/// Complete HTTP/2 behaviour of one product at one build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2Persona {
    /// Free text: product, build and capture the persona was compiled from.
    pub label: String,
    pub preface: PrefacePolicy,
    pub settings_ack: SettingsAckPolicy,
    pub hpack: HpackEncoderPolicy,
    pub response_headers: ResponseHeaderPolicy,
    pub data: DataPolicy,
    pub flow_control: FlowControlPolicy,
    pub ping: PingPolicy,
    pub goaway: GoawayPolicy,
    pub errors: ErrorPolicy,
    pub limits: Limits,
    pub timeouts: Timeouts,
    pub cleartext: CleartextPolicy,
    /// What an HTTP/1 request gets on this endpoint when it is not upgraded.
    pub http1_on_h2_endpoint: Http1Reaction,
    /// CONNECT and extended CONNECT (RFC 8441) rules. Absent: as before this section
    /// existed (`:protocol` accepted like any known pseudo-header).
    #[serde(default)]
    pub connect: ConnectPolicy,
    /// Server push (RFC 9113 §8.4). Absent: no PUSH_PROMISE is ever sent.
    #[serde(default)]
    pub push: Option<PushPolicy>,
}

/// Server push: which responses carry promises, what the promised requests look like and
/// where the PUSH_PROMISE frames go.
///
/// Nothing is pushed while the client's `SETTINGS_ENABLE_PUSH` is 0, after a GOAWAY in either
/// direction, on a stream the server has already ended, or beyond the client's
/// `SETTINGS_MAX_CONCURRENT_STREAMS` (pushed streams not yet closed, reserved ones included).
/// The promised request goes to the handler like any request, with
/// [`crate::StreamMeta::pushed_from`] set; its answer is written on the promised stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushPolicy {
    /// Where the PUSH_PROMISE frames go on the associated stream.
    pub placement: PushPlacement,
    /// Pseudo-header order of each promised request: a permutation of `:method`, `:scheme`,
    /// `:authority`, `:path`. `:scheme` and `:authority` are those of the associated request.
    pub pseudo_order: Vec<String>,
    /// Request fields copied, in this order, from the associated request when it has them
    /// (lowercase names, for example `user-agent`, `accept-encoding`).
    #[serde(default)]
    pub copy_headers: Vec<String>,
    /// Most promises per associated response.
    pub max_per_response: u32,
    /// Most promises per connection.
    pub max_per_connection: u32,
    /// RFC 9218 urgency of pushed responses (`data.priority: rfc9218`). Absent: 3. Under
    /// `rfc7540` a pushed stream depends on its associated stream with weight 16 (RFC 7540
    /// §5.3.5).
    #[serde(default = "default_urgency")]
    pub urgency: u8,
    /// RFC 9218 incremental flag of pushed responses. Absent: `false`.
    #[serde(default)]
    pub incremental: bool,
    /// Rules, first match wins.
    pub rules: Vec<PushRule>,
}

fn default_urgency() -> u8 {
    3
}

fn default_get() -> String {
    "GET".into()
}

/// Position of the PUSH_PROMISE frames on the associated stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushPlacement {
    /// Before the response HEADERS (after the response delay).
    BeforeHeaders,
    /// After the response HEADERS, before its DATA. A response whose HEADERS end the stream
    /// gets its promises before the HEADERS instead.
    AfterHeaders,
}

/// Which requests carry promises.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRule {
    /// `:path` of the request, exact, or a prefix when it ends with `*` (the query is part
    /// of the path).
    pub path: String,
    /// `:method` of the request. Absent: `GET`.
    #[serde(default = "default_get")]
    pub method: String,
    /// Response statuses that carry the promises. Absent or empty: 200 only.
    #[serde(default)]
    pub statuses: Vec<u16>,
    /// The promised requests, in promise order.
    pub promises: Vec<PushPromiseSpec>,
}

/// One promised request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushPromiseSpec {
    /// `:path` of the promised request.
    pub path: String,
    /// `:method`: `GET` or `HEAD` (RFC 9113 §8.4: safe and cacheable). Absent: `GET`.
    #[serde(default = "default_get")]
    pub method: String,
    /// Fields added after the copied ones, in this order.
    #[serde(default)]
    pub headers: Vec<PushField>,
}

impl PushPromiseSpec {
    /// A `GET` of `path` with no field beyond the copied ones.
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            method: default_get(),
            headers: Vec::new(),
        }
    }

    /// Adds a field after the copied ones.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push(PushField {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// What a promise may be: an origin-form path, `GET` or `HEAD`, lowercase field names.
    pub(crate) fn check(&self) -> Result<(), String> {
        if !self.path.starts_with('/') || self.path.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err("path: an origin-form path".into());
        }
        if self.method != "GET" && self.method != "HEAD" {
            return Err("method: GET or HEAD".into());
        }
        if self.headers.len() > PushPolicy::MAX_FIELDS
            || !self.headers.iter().all(|f| {
                is_lower_token(&f.name) && !f.value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
            })
        {
            return Err(format!(
                "headers: at most {} lowercase fields",
                PushPolicy::MAX_FIELDS
            ));
        }
        Ok(())
    }
}

/// A field name a promised request may carry: a lowercase token.
fn is_lower_token(n: &str) -> bool {
    !n.is_empty()
        && n.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.!#$%&'*+^`|~".contains(&b)
        })
}

/// A field of a promised request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushField {
    pub name: String,
    pub value: String,
}

impl PushPolicy {
    const MAX_RULES: usize = 256;
    const MAX_PROMISES: usize = 64;
    const MAX_FIELDS: usize = 64;

    fn validate(&self) -> Result<(), String> {
        let mut order = self.pseudo_order.clone();
        order.sort();
        if order != [":authority", ":method", ":path", ":scheme"] {
            return Err(
                "push.pseudo_order must be a permutation of :method, :scheme, :authority, :path"
                    .into(),
            );
        }
        if self.urgency > 7 {
            return Err("push.urgency must be in 0..=7".into());
        }
        if self.rules.len() > Self::MAX_RULES {
            return Err(format!("push.rules: at most {}", Self::MAX_RULES));
        }
        if self.copy_headers.len() > Self::MAX_FIELDS
            || !self.copy_headers.iter().all(|n| is_lower_token(n))
        {
            return Err(format!(
                "push.copy_headers: at most {} lowercase field names",
                Self::MAX_FIELDS
            ));
        }
        for (i, r) in self.rules.iter().enumerate() {
            if r.path.is_empty() || r.promises.len() > Self::MAX_PROMISES {
                return Err(format!(
                    "push.rules[{i}]: a path and at most {} promises",
                    Self::MAX_PROMISES
                ));
            }
            for (j, p) in r.promises.iter().enumerate() {
                p.check()
                    .map_err(|e| format!("push.rules[{i}].promises[{j}].{e}"))?;
            }
        }
        Ok(())
    }
}

/// CONNECT handling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectPolicy {
    /// Check `:protocol` (RFC 8441 §4): allowed only on CONNECT, and only when the preface
    /// advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`; otherwise
    /// [`Violation::ProtocolNotEnabled`]. Off: `:protocol` is accepted anywhere.
    pub check_protocol: bool,
}

/// How written frames are grouped into transport writes (each group is one `write_all`
/// followed by a flush, which usually becomes its own TCP segment or TLS record).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlushPolicy {
    /// Everything produced in one engine turn is written at once.
    #[default]
    Batch,
    /// A write ends after each response HEADERS block (with its CONTINUATION frames).
    AfterHeaders,
    /// A write ends after each response frame (HEADERS block, DATA, RST_STREAM).
    PerFrame,
}

/// Whether client priority signals order response writing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityMode {
    /// Priority signals are recorded only; ready streams are served by stream identifier.
    #[default]
    Ignore,
    /// RFC 7540 §5.3: a stream is served before the streams that depend on it; among
    /// streams at the same depth, higher weight first, then stream identifier. Uses the
    /// priority block of HEADERS and later PRIORITY frames.
    Rfc7540,
    /// RFC 9218: lower urgency first, then stream identifier. Uses the `priority` request
    /// header and PRIORITY_UPDATE frames (type 0x10); urgency 3 when absent.
    Rfc9218,
}

/// When the server connection preface is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefaceTiming {
    /// As soon as the HTTP/2 connection starts (accept, or right after the 101 of an h2c
    /// upgrade), before reading anything.
    OnConnect,
    /// Once the 24-byte client preface has been read.
    AfterClientPreface,
    /// Once the client's first SETTINGS frame has been read.
    AfterClientSettings,
}

/// A frame sent right after the server's SETTINGS frame, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrefaceFrame {
    /// A connection-level WINDOW_UPDATE (enlarges the receive window by `increment`).
    WindowUpdate { increment: u32 },
    /// A PING with this opaque payload.
    Ping { opaque: [u8; 8] },
}

/// The server connection preface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefacePolicy {
    pub timing: PrefaceTiming,
    /// SETTINGS parameters, sent in this order (duplicates and unknown identifiers allowed).
    pub settings: Vec<SettingEntry>,
    /// Frames following the SETTINGS frame.
    #[serde(default)]
    pub then: Vec<PrefaceFrame>,
}

/// How the client's SETTINGS frames are acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsAckPolicy {
    /// Acknowledge at all (`false` is non-compliant and models broken servers).
    pub send: bool,
    /// Delay before the acknowledgement is written.
    pub delay_ms: u64,
    /// With timing `after_client_settings`: write the ACK before the server preface.
    pub before_server_preface: bool,
}

/// Where `:status` goes among the response header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PseudoPlacement {
    First,
    /// After the regular fields (non-compliant).
    Last,
}

/// Casing applied to response field names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameCase {
    /// ASCII lower case, as RFC 9113 requires.
    Lowercase,
    /// As the handler gave them (non-compliant if upper case is present).
    Preserve,
}

/// Response header block rules owned by the persona (ordering of regular fields is the
/// handler's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseHeaderPolicy {
    pub pseudo_placement: PseudoPlacement,
    pub name_case: NameCase,
    /// Largest header block fragment per HEADERS or CONTINUATION frame (also capped by the
    /// peer's `SETTINGS_MAX_FRAME_SIZE`).
    pub max_fragment_size: u32,
}

/// Where END_STREAM goes when a response has a body and no trailers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndStreamPlacement {
    /// On the last DATA frame carrying body bytes.
    OnLastData,
    /// On an extra empty DATA frame.
    SeparateEmptyFrame,
}

/// How a response without body and without trailers ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyBodyPolicy {
    /// END_STREAM on the HEADERS frame.
    EndStreamOnHeaders,
    /// HEADERS, then an empty DATA frame with END_STREAM.
    EmptyDataFrame,
}

/// Order in which concurrent responses are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheduling {
    /// One frame per ready stream in turn, lowest stream identifier first.
    RoundRobin,
    /// Each ready stream writes until blocked before the next one starts.
    Sequential,
}

/// DATA frame production.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPolicy {
    /// Default body chunk per DATA frame (capped by the peer's `SETTINGS_MAX_FRAME_SIZE`).
    pub max_frame_size: u32,
    pub end_stream: EndStreamPlacement,
    pub empty_body: EmptyBodyPolicy,
    /// Pad length added to every DATA frame (0: no PADDED flag).
    pub padding: u8,
    /// When the flow-control window is smaller than the next frame: send what fits (`true`)
    /// or wait for a window large enough for the whole frame (`false`).
    pub split_to_window: bool,
    pub scheduling: Scheduling,
    /// Transport write boundaries. Absent: `batch`.
    #[serde(default)]
    pub flush: FlushPolicy,
    /// Use of client priority signals for the order in `scheduling`. Absent: `ignore`.
    #[serde(default)]
    pub priority: PriorityMode,
    /// How streams share the connection when `priority` is not `ignore`. Absent: `order`.
    #[serde(default)]
    pub priority_share: PriorityShare,
}

/// How priority signals divide the connection between ready streams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityShare {
    /// Priority only orders the streams of each turn; `scheduling` then applies.
    #[default]
    Order,
    /// Priority divides the bytes written (`scheduling` is not used):
    /// * `rfc7540`: a stream is served only when none of its ancestors with a response under
    ///   way can progress; the streams served share the bytes in proportion to their weight
    ///   (RFC 7540 §5.3.2). The tree follows §5.3: the exclusive flag adopts the parent's
    ///   other children, a stream moved under its own dependant first gives it its old
    ///   parent, and the children of a closed stream move to its parent.
    /// * `rfc9218`: only the lowest urgency that can progress is served (RFC 9218 §4). Within
    ///   it, the incremental streams (`i`) share the bytes equally, together with the
    ///   lowest-numbered non-incremental stream, which is served alone before the next one.
    Proportional,
}

/// When received DATA is credited back with WINDOW_UPDATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum WindowUpdatePolicy {
    /// Never credit (the peer stalls once its window is used).
    Never,
    /// Credit every DATA frame immediately.
    EveryFrame,
    /// Credit everything consumed once it reaches `bytes`.
    Threshold { bytes: u32 },
}

/// Receive-side flow control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowControlPolicy {
    pub connection: WindowUpdatePolicy,
    /// Stream updates are only sent while the client may still send on the stream.
    pub stream: WindowUpdatePolicy,
}

/// PING handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingPolicy {
    /// Answer PINGs with a PING ACK.
    pub respond: bool,
    pub delay_ms: u64,
}

/// Last-stream-identifier written in server GOAWAY frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LastStreamPolicy {
    /// Highest client stream the server accepted.
    HighestProcessed,
    /// Highest client stream identifier seen, accepted or not.
    HighestSeen,
    Zero,
}

/// What the server does when the client sends GOAWAY.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientGoawayReaction {
    /// Close at once.
    Close,
    /// Finish streams in progress, then close.
    FinishStreams,
    /// Answer with a GOAWAY of its own, then finish streams in progress and close.
    Reply {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
}

/// GOAWAY behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoawayPolicy {
    pub last_stream: LastStreamPolicy,
    /// After a GOAWAY that ends the connection, keep reading and discarding for this long
    /// (lets the peer receive the GOAWAY before the socket closes).
    pub linger_ms: u64,
    pub on_client_goaway: ClientGoawayReaction,
}

/// Visible reaction to a [`Violation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reaction {
    /// The reaction RFC 9113 prescribes for this violation (see
    /// [`Violation::rfc_default`]); the persona's `fallback` where the RFC prescribes none.
    Rfc,
    /// GOAWAY with this code and debug data, then close.
    Goaway {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
    /// RST_STREAM on the stream concerned; GOAWAY with the same code when no stream is.
    RstStream { code: ErrorCode },
    /// Close the transport without a frame.
    Close,
    /// Continue as if the offending frame had not been received (it still counts for flow
    /// control and HPACK). For request-level violations, the request is processed.
    Ignore,
    /// For request-level violations: hand the request to the handler with the violation
    /// listed in [`crate::H2Request::anomalies`]. Otherwise the same as `ignore`.
    Deliver,
}

/// Reactions to protocol errors, limits and timeouts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPolicy {
    /// Reaction where none is listed and RFC 9113 prescribes none (limits, floods,
    /// timeouts). `rfc` here means close.
    pub fallback: Reaction,
    /// Per-violation reactions; unlisted violations use `rfc`.
    #[serde(default)]
    pub reactions: BTreeMap<Violation, Reaction>,
}

/// A count of events allowed within a sliding window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub max: u32,
    pub window_ms: u64,
}

/// Enforced limits. Exceeding one raises the matching [`Violation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Open client streams (independent of the advertised setting).
    pub max_concurrent_streams: u32,
    pub max_streams_per_connection: u32,
    /// Decoded header list size (RFC 9113 §6.5.2 accounting).
    pub max_header_list_size: u32,
    /// Encoded header block size across HEADERS and CONTINUATION frames.
    pub max_header_block_bytes: u32,
    /// CONTINUATION frames per header block.
    pub max_continuation_frames: u32,
    /// Request body bytes kept per stream.
    pub max_request_body_bytes: u32,
    /// HTTP/1 request head read before giving up (h2c detection and rejection).
    pub max_http1_head_bytes: u32,
    /// Client RST_STREAM on streams still in progress (CVE-2023-44487).
    pub rapid_reset: RateLimit,
    /// Client SETTINGS frames (CVE-2019-9515).
    pub settings_flood: RateLimit,
    /// Client PING frames (CVE-2019-9512).
    pub ping_flood: RateLimit,
    /// Client PRIORITY frames (CVE-2019-9513).
    pub priority_flood: RateLimit,
    pub window_update_flood: RateLimit,
    /// Empty DATA without END_STREAM and empty CONTINUATION without END_HEADERS
    /// (CVE-2019-9518).
    pub empty_frame_flood: RateLimit,
    /// RST_STREAM frames the server is provoked into sending (CVE-2019-9514).
    pub reset_flood: RateLimit,
    /// Delayed control frames (PING and SETTINGS acknowledgements) waiting to be written.
    pub max_pending_control_frames: u32,
    /// Items kept in telemetry lists (violations, settings, priorities, unknown frames).
    pub max_telemetry_items: u32,
    /// `Anomaly` events emitted per violation kind and connection; further occurrences are
    /// counted and reported once, at the end, as `AnomaliesSuppressed` (reactions still
    /// apply to every occurrence). Absent: 32.
    #[serde(default = "default_anomaly_events")]
    pub max_anomaly_events_per_kind: u32,
    /// Response bytes a streaming handler may queue on one stream (through its
    /// `ResponseWriter`) before its writes wait for the engine. Absent: 65536.
    #[serde(default = "default_queued_response")]
    pub max_queued_response_bytes: u32,
}

fn default_anomaly_events() -> u32 {
    32
}

fn default_queued_response() -> u32 {
    65_536
}

/// Timeouts. Each raises the matching [`Violation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Time allowed for the client preface (or the HTTP/1 request head).
    pub preface_ms: u64,
    /// Time without client input while no request is in progress.
    pub idle_ms: u64,
    /// Time a response may wait for flow-control window.
    pub send_stall_ms: u64,
    /// Time a write may block; the connection is dropped without a frame afterwards.
    pub write_ms: u64,
    /// Total connection lifetime.
    pub lifetime_ms: u64,
    /// Time the client has to acknowledge the server's SETTINGS (RFC 9113 §6.5.3), from
    /// the moment they are written; [`Violation::SettingsTimeout`] afterwards. Absent: no
    /// limit.
    #[serde(default)]
    pub settings_ack_ms: Option<u64>,
}

/// HTTP/2 over cleartext TCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleartextPolicy {
    /// Accept the client preface directly ("prior knowledge"). When false, a preface on a
    /// cleartext connection is answered like any HTTP/1 request.
    pub prior_knowledge: bool,
    /// Accept `Upgrade: h2c`; `None` when the product does not.
    #[serde(default)]
    pub h2c_upgrade: Option<H2cUpgradePolicy>,
}

/// `Upgrade: h2c` support.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct H2cUpgradePolicy {
    /// Raw bytes of the 101 response, status line to the empty line included.
    pub response: String,
}

/// Answer to an HTTP/1 request that is not upgraded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Http1Reaction {
    /// Close without writing.
    Close,
    /// Write these raw bytes, then close.
    Respond { raw: String },
    /// Write the server preface and a GOAWAY, then close.
    Goaway {
        code: ErrorCode,
        #[serde(default)]
        debug: String,
    },
}

/// Every condition the engine can react to. Used as keys of [`ErrorPolicy::reactions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Violation {
    // Connection start.
    BadPreface,
    FirstFrameNotSettings,
    // Framing.
    FrameTooLarge,
    InvalidFrameLength,
    InvalidPriorityFrame,
    StreamIdRequired,
    StreamIdForbidden,
    InvalidPadding,
    ReservedBitSet,
    UnknownFrameType,
    // Stream identifiers and states.
    EvenStreamId,
    StreamIdRegression,
    FrameOnIdleStream,
    StreamClosed,
    SelfDependency,
    PushPromiseReceived,
    // SETTINGS values.
    InvalidSettingValue,
    InitialWindowTooLarge,
    // Flow control.
    ZeroWindowIncrement,
    WindowOverflow,
    FlowControlViolation,
    // Header blocks.
    CompressionError,
    ContinuationExpected,
    UnexpectedContinuation,
    // Request semantics (RFC 9113 §8).
    PseudoHeaderAfterRegular,
    UnknownPseudoHeader,
    DuplicatePseudoHeader,
    MissingPseudoHeader,
    UppercaseHeaderName,
    InvalidHeaderName,
    InvalidHeaderValue,
    ConnectionSpecificHeader,
    ContentLengthMismatch,
    InvalidTrailers,
    /// `:protocol` on a request that is not CONNECT, or without our
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (checked when `connect.check_protocol`).
    ProtocolNotEnabled,
    // Limits and abuse.
    ConcurrentStreamsExceeded,
    StreamsPerConnectionExceeded,
    HeaderListTooLarge,
    HeaderBlockTooLarge,
    ContinuationFlood,
    RequestBodyTooLarge,
    RapidReset,
    SettingsFlood,
    PingFlood,
    PriorityFlood,
    WindowUpdateFlood,
    EmptyFrameFlood,
    ResetFlood,
    // Time.
    PrefaceTimeout,
    IdleTimeout,
    SendStall,
    LifetimeExceeded,
    /// The client did not acknowledge our SETTINGS within `timeouts.settings_ack_ms`.
    SettingsTimeout,
}

/// What RFC 9113 prescribes for a violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfcDefault {
    /// Connection error with this code.
    Connection(ErrorCode),
    /// Stream error with this code.
    Stream(ErrorCode),
    /// Stream error when a stream is concerned, connection error otherwise.
    Either(ErrorCode),
    /// The frame is ignored.
    Ignore,
    /// Nothing prescribed: the persona's fallback applies.
    Unspecified,
}

impl Violation {
    /// The RFC 9113 reaction for this violation.
    pub fn rfc_default(self) -> RfcDefault {
        use RfcDefault::*;
        use Violation::*;
        match self {
            BadPreface
            | FirstFrameNotSettings
            | StreamIdRequired
            | StreamIdForbidden
            | InvalidPadding
            | EvenStreamId
            | StreamIdRegression
            | FrameOnIdleStream
            | PushPromiseReceived
            | InvalidSettingValue
            | ContinuationExpected
            | UnexpectedContinuation => Connection(ErrorCode::PROTOCOL_ERROR),
            FrameTooLarge | InvalidFrameLength => Connection(ErrorCode::FRAME_SIZE_ERROR),
            InvalidPriorityFrame => Stream(ErrorCode::FRAME_SIZE_ERROR),
            InitialWindowTooLarge => Connection(ErrorCode::FLOW_CONTROL_ERROR),
            CompressionError => Connection(ErrorCode::COMPRESSION_ERROR),
            StreamClosed => Stream(ErrorCode::STREAM_CLOSED),
            SelfDependency
            | PseudoHeaderAfterRegular
            | UnknownPseudoHeader
            | DuplicatePseudoHeader
            | MissingPseudoHeader
            | UppercaseHeaderName
            | InvalidHeaderName
            | InvalidHeaderValue
            | ConnectionSpecificHeader
            | ContentLengthMismatch
            | InvalidTrailers
            | ProtocolNotEnabled => Stream(ErrorCode::PROTOCOL_ERROR),
            SettingsTimeout => Connection(ErrorCode::SETTINGS_TIMEOUT),
            ZeroWindowIncrement => Either(ErrorCode::PROTOCOL_ERROR),
            WindowOverflow | FlowControlViolation => Either(ErrorCode::FLOW_CONTROL_ERROR),
            ConcurrentStreamsExceeded => Stream(ErrorCode::REFUSED_STREAM),
            ReservedBitSet | UnknownFrameType => Ignore,
            StreamsPerConnectionExceeded
            | HeaderListTooLarge
            | HeaderBlockTooLarge
            | ContinuationFlood
            | RequestBodyTooLarge
            | RapidReset
            | SettingsFlood
            | PingFlood
            | PriorityFlood
            | WindowUpdateFlood
            | EmptyFrameFlood
            | ResetFlood
            | PrefaceTimeout
            | IdleTimeout
            | SendStall
            | LifetimeExceeded => Unspecified,
        }
    }

    /// True for violations about one request's content (RFC 9113 §8), where `deliver`
    /// hands the request to the handler.
    pub fn is_request_level(self) -> bool {
        use Violation::*;
        matches!(
            self,
            PseudoHeaderAfterRegular
                | UnknownPseudoHeader
                | DuplicatePseudoHeader
                | MissingPseudoHeader
                | UppercaseHeaderName
                | InvalidHeaderName
                | InvalidHeaderValue
                | ConnectionSpecificHeader
                | ContentLengthMismatch
                | InvalidTrailers
                | ProtocolNotEnabled
                | HeaderListTooLarge
                | RequestBodyTooLarge
        )
    }
}

/// Our own settings as derived from the preface (RFC defaults for absent ones; the last
/// occurrence wins), clamped to what the engine can honour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalSettings {
    pub header_table_size: u32,
    pub initial_window_size: u32,
    pub max_frame_size: u32,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` is advertised (RFC 8441).
    pub connect_protocol: bool,
}

impl H2Persona {
    /// Checks the persona for values the engine cannot work with.
    pub fn validate(&self) -> Result<(), String> {
        let l = &self.limits;
        let positive = [
            ("data.max_frame_size", u64::from(self.data.max_frame_size)),
            (
                "response_headers.max_fragment_size",
                u64::from(self.response_headers.max_fragment_size),
            ),
            (
                "limits.max_concurrent_streams",
                u64::from(l.max_concurrent_streams),
            ),
            (
                "limits.max_streams_per_connection",
                u64::from(l.max_streams_per_connection),
            ),
            (
                "limits.max_header_block_bytes",
                u64::from(l.max_header_block_bytes),
            ),
            (
                "limits.max_http1_head_bytes",
                u64::from(l.max_http1_head_bytes),
            ),
            ("limits.settings_flood.max", u64::from(l.settings_flood.max)),
            ("timeouts.preface_ms", self.timeouts.preface_ms),
            ("timeouts.idle_ms", self.timeouts.idle_ms),
            ("timeouts.send_stall_ms", self.timeouts.send_stall_ms),
            ("timeouts.write_ms", self.timeouts.write_ms),
            ("timeouts.lifetime_ms", self.timeouts.lifetime_ms),
            (
                "timeouts.settings_ack_ms",
                self.timeouts.settings_ack_ms.unwrap_or(1),
            ),
            (
                "limits.max_queued_response_bytes",
                u64::from(l.max_queued_response_bytes),
            ),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        for (name, r) in [
            ("rapid_reset", l.rapid_reset),
            ("settings_flood", l.settings_flood),
            ("ping_flood", l.ping_flood),
            ("priority_flood", l.priority_flood),
            ("window_update_flood", l.window_update_flood),
            ("empty_frame_flood", l.empty_frame_flood),
            ("reset_flood", l.reset_flood),
        ] {
            if r.window_ms == 0 {
                return Err(format!("limits.{name}.window_ms must be greater than zero"));
            }
        }
        if let Some(p) = &self.push {
            p.validate()?;
        }
        let local = self.local_settings();
        if local.header_table_size > MAX_DECODER_TABLE_SIZE {
            return Err(format!(
                "advertised HEADER_TABLE_SIZE above the engine cap of {MAX_DECODER_TABLE_SIZE}"
            ));
        }
        Ok(())
    }

    /// Values of our own SETTINGS the engine enforces on received frames.
    pub fn local_settings(&self) -> LocalSettings {
        let mut s = LocalSettings {
            header_table_size: 4096,
            initial_window_size: crate::frame::DEFAULT_INITIAL_WINDOW,
            max_frame_size: crate::frame::DEFAULT_MAX_FRAME_SIZE,
            connect_protocol: false,
        };
        for e in &self.preface.settings {
            match e.id {
                SettingId::ENABLE_CONNECT_PROTOCOL => s.connect_protocol = e.value == 1,
                SettingId::HEADER_TABLE_SIZE => s.header_table_size = e.value,
                SettingId::INITIAL_WINDOW_SIZE => {
                    s.initial_window_size = e.value.min(crate::frame::MAX_WINDOW);
                }
                SettingId::MAX_FRAME_SIZE => {
                    s.max_frame_size = e.value.clamp(
                        crate::frame::DEFAULT_MAX_FRAME_SIZE,
                        crate::frame::MAX_MAX_FRAME_SIZE,
                    );
                }
                _ => {}
            }
        }
        s
    }
}
