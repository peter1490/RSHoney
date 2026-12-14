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
            | InvalidTrailers => Stream(ErrorCode::PROTOCOL_ERROR),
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
        };
        for e in &self.preface.settings {
            match e.id {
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
