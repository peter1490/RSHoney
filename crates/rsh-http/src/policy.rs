//! [`ConnPolicy`]: every connection-level decision a product makes, as data.
//!
//! The `Default` values are **engine-neutral, not any product's behaviour**: generous limits,
//! one-minute timeouts that close silently, pipelining processed in order. A product profile
//! sets every field from captures of the real system (rule R1).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::grammar::{HeaderLineRules, RequestLineRules};
use crate::head::HttpVersion;
use crate::plan::{After, Interim, ResponsePlan};
use crate::raw::RawBytes;

/// When a line limit is enforced on a line whose terminator has not arrived yet.
///
/// A complete line is always measured once its terminator arrives. The variants differ in
/// how early a line that is still arriving is cut off, which decides how many bytes a client
/// can send before the product answers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineCutoff {
    /// As soon as the bytes received for the line are more than the limit.
    #[default]
    Exceeded,
    /// As soon as the bytes received prove the line will exceed the limit: with
    /// `count_terminator`, when they reach the limit without a line feed (the terminator
    /// still has to come).
    Certain,
    /// Only when the line ends (an unterminated line is bounded by `max_head`).
    LineEnd,
}

/// Size limits. Line limits count the line terminator unless `count_terminator` is false.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Longest request line, terminator included.
    pub max_request_line: usize,
    /// Longest physical header line, terminator included.
    pub max_header_line: usize,
    /// Most physical header lines (continuation lines count).
    pub max_headers: usize,
    /// Largest head, leading empty lines and final empty line included.
    pub max_head: usize,
    /// Largest decoded body.
    pub max_body: u64,
    /// Largest body on the wire (chunk framing and trailers included).
    pub max_body_wire: u64,
    /// Longest chunk-size line, terminator included.
    pub max_chunk_line: usize,
    /// Largest trailer section.
    pub max_trailers: usize,
    /// Most anomalies recorded per exchange (one more entry says how many were dropped).
    pub max_anomalies: usize,
    /// Most bytes asked of the stream per read.
    pub read_chunk: usize,
    /// Longest time still spent reading from a client that can no longer be answered (a
    /// write failed or a read error): what it had sent is read and recorded. 0 reads nothing
    /// more.
    pub close_grace_ms: u64,
    /// Most bytes read from a client that can no longer be answered.
    pub close_grace_bytes: usize,
    /// Largest request a caller keeps as one object of its own (head and body as received),
    /// for a later replay: a longer one is cut there. 0: requests are not kept that way. The
    /// engine only carries the value.
    pub stored_request_bytes: usize,
    /// Most requests of a connection kept that way.
    pub stored_requests: u32,
    /// For a caller that stores and publishes a request's record behind its answer (the
    /// farm): most records of a connection waiting before the next request waits too. The
    /// engine only carries the value.
    pub publish_queue: usize,
    /// The same, for the bytes those records hold.
    pub publish_queue_bytes: usize,
    /// Whether `max_request_line` and `max_header_line` count the line terminator (CRLF or
    /// LF). When false they bound the line content only.
    pub count_terminator: bool,
    /// How early a line that is still arriving is cut off by its limit.
    pub line_cutoff: LineCutoff,
    /// Most empty lines skipped before a request line; one more is a limit violation
    /// (`on_limit.leading_empty_lines`). `None`: bounded by `max_head` only.
    pub max_leading_empty_lines: Option<usize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_line: 16 * 1024,
            max_header_line: 16 * 1024,
            max_headers: 200,
            max_head: 64 * 1024,
            max_body: 1024 * 1024,
            max_body_wire: 2 * 1024 * 1024,
            max_chunk_line: 4 * 1024,
            max_trailers: 16 * 1024,
            max_anomalies: 64,
            read_chunk: 8 * 1024,
            close_grace_ms: 2_000,
            close_grace_bytes: 256 * 1024,
            stored_request_bytes: 64 * 1024,
            stored_requests: 1024,
            publish_queue: 16,
            publish_queue_bytes: 1024 * 1024,
            count_terminator: true,
            line_cutoff: LineCutoff::Exceeded,
            max_leading_empty_lines: None,
        }
    }
}

/// What the engine does when a head size limit is broken.
// Configuration, built once per policy.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OnLimit {
    /// Ask the handler: it receives the bytes received so far as an
    /// [`crate::Unparseable`] with the limit anomaly first.
    #[default]
    Delegate,
    /// Send nothing and close (FIN).
    Close,
    /// Execute this plan (its `after` applies; the request's framing is lost).
    Plan { plan: ResponsePlan },
}

/// The answer to each head size limit, as the product gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitResponses {
    /// `limits.max_request_line`.
    pub request_line: OnLimit,
    /// `limits.max_header_line`.
    pub header_line: OnLimit,
    /// `limits.max_headers`.
    pub headers: OnLimit,
    /// `limits.max_head`.
    pub head: OnLimit,
    /// `limits.max_leading_empty_lines`.
    pub leading_empty_lines: OnLimit,
}

/// What the engine does when a timeout fires.
// Configuration, built once per policy.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OnTimeout {
    /// Send nothing and close (FIN).
    #[default]
    Close,
    /// Ask the handler: it receives the bytes received so far and an
    /// [`crate::Anomaly::IncompleteAtTimeout`].
    Delegate,
    /// Execute this plan (its `after` applies; `KeepAlive` is treated as `Close`).
    Plan { plan: ResponsePlan },
}

/// A timeout and its consequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeoutRule {
    pub after_ms: u64,
    #[serde(default)]
    pub on_fire: OnTimeout,
}

impl TimeoutRule {
    /// Close silently after `after_ms`.
    pub fn close_after(after_ms: u64) -> Self {
        Self {
            after_ms,
            on_fire: OnTimeout::Close,
        }
    }
}

/// A minimum data rate that extends a timeout (the `MinRate` model): every `bytes_per_sec`
/// bytes received during the phase add one second to the phase's `after_ms`, up to `max_ms`
/// in total. A client sending at least that rate is never cut off before `max_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinRate {
    pub bytes_per_sec: u64,
    /// Longest the phase may last however fast the client sends; `None`: no cap.
    #[serde(default)]
    pub max_ms: Option<u64>,
    /// The shortest one read may wait, even when the deadline is closer or has passed (0: the
    /// deadline ends the wait). Bytes that arrive after the deadline that way are too late:
    /// a head is cut even if they complete it, while a body they complete is taken.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub min_read_wait_ms: u64,
    /// The longest one read may wait, however far the deadline is (`None`: no bound of its
    /// own): the phase ends when nothing arrives for this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_read_wait_ms: Option<u64>,
    /// Head only: the bytes of the latest read that belong to a line it did not end count
    /// only once more bytes arrive (a server that reads whole lines).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hold_back_unterminated_line: bool,
}

// `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl MinRate {
    /// Only a rate and an optional cap: no bound on single reads, every byte counts at once.
    pub const fn new(bytes_per_sec: u64, max_ms: Option<u64>) -> Self {
        Self {
            bytes_per_sec,
            max_ms,
            min_read_wait_ms: 0,
            max_read_wait_ms: None,
            hold_back_unterminated_line: false,
        }
    }

    /// The phase timeout in milliseconds once `bytes` were received during the phase.
    pub fn extended_ms(&self, after_ms: u64, bytes: u64) -> u64 {
        let ext = bytes
            .saturating_mul(1000)
            .checked_div(self.bytes_per_sec)
            .unwrap_or(0);
        let total = after_ms.saturating_add(ext);
        match self.max_ms {
            Some(max) => total.min(max.max(after_ms)),
            None => total,
        }
    }
}

/// When the header timeout starts counting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderTimerStart {
    /// At the first byte of each request.
    #[default]
    FirstByte,
    /// At connection accept for the first request (the wait for its first byte counts), at
    /// the first byte for later requests.
    Accept,
    /// When the engine starts waiting for each request: connection accept for the first,
    /// the end of the previous response for later ones.
    WaitStart,
}

/// Timeouts. `None` means no timeout for that phase (the connection is still bounded by
/// `max_connection_ms`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timeouts {
    /// From connection start to the first byte of the first request.
    pub initial_idle: Option<TimeoutRule>,
    /// From the end of a response to the first byte of the next request.
    pub keepalive_idle: Option<TimeoutRule>,
    /// From the first byte of a request (see `header_start`) to the end of its head.
    pub header: Option<TimeoutRule>,
    /// From the end of the head to the end of the body.
    pub body: Option<TimeoutRule>,
    /// Longest wait for one write to complete; the connection is dropped when it fires.
    pub send_ms: u64,
    /// Hard cap on the connection's lifetime, take-over included.
    pub max_connection_ms: u64,
    /// When the header timeout starts. When it starts before the first byte and fires while
    /// the engine still waits for that byte, it is a header timeout (the idle timeout still
    /// applies when it is shorter).
    pub header_start: HeaderTimerStart,
    /// What happens when the `header` timeout fires before the request line has ended
    /// (leading empty lines do not count). `None`: the same as `header.on_fire`.
    pub header_before_request_line: Option<OnTimeout>,
    /// Extends the header timeout with the bytes of the head received so far.
    pub header_min_rate: Option<MinRate>,
    /// Extends the body timeout with the body bytes received so far.
    pub body_min_rate: Option<MinRate>,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            initial_idle: Some(TimeoutRule::close_after(60_000)),
            keepalive_idle: Some(TimeoutRule::close_after(60_000)),
            header: Some(TimeoutRule::close_after(60_000)),
            body: Some(TimeoutRule::close_after(60_000)),
            send_ms: 60_000,
            max_connection_ms: 600_000,
            header_start: HeaderTimerStart::FirstByte,
            header_before_request_line: None,
            header_min_rate: None,
            body_min_rate: None,
        }
    }
}

/// Which framing wins when a request has both `Content-Length` and `Transfer-Encoding`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FramingPrecedence {
    /// RFC 9112 §6.3: `Transfer-Encoding` overrides.
    #[default]
    TransferEncoding,
    /// `Content-Length` wins (some legacy servers).
    ContentLength,
    /// Neither: framing is invalid.
    Invalid,
}

/// Which version tokens a product reads as a version number. The raw token is always in
/// [`crate::RequestHead::version`] and [`crate::RequestHead::version_token`]; this decides
/// [`crate::RequestHead::parsed_version`] and whether the token is reported as
/// [`crate::Anomaly::BadVersion`] or [`crate::Anomaly::NonCanonicalVersion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VersionSyntax {
    /// Accept the protocol name `HTTP` in any letter case.
    pub case_insensitive_name: bool,
    /// Most digits in the major and in the minor number (1: `HTTP/` DIGIT `.` DIGIT only).
    /// Numbers above 255 never parse.
    pub max_digits: u8,
    /// With `max_digits` above 1, accept leading zeros (`HTTP/01.1`, `HTTP/1.01`); in the
    /// minor number `minor_leading_zeros` may say otherwise.
    pub leading_zeros: bool,
    /// Leading zeros of the minor number alone. `None`: as `leading_zeros`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minor_leading_zeros: Option<bool>,
    /// The largest minor number: with it the minor may be written with any number of digits
    /// (leading zeros permitting), and a value above 255 reads as 255. `None`: at most
    /// `max_digits` digits and 255.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minor_max: Option<u32>,
    /// A major number above this makes the token a version whatever follows it (`HTTP/2`,
    /// `HTTP/3x`, `HTTP/3 junk`), with minor 0: some products judge such a request on the
    /// major number alone. The digits may not start with `0`; numbers above 255 read as 255.
    /// `request_line_rules` judge nothing after the deciding digit.
    /// `None`: every token needs a minor number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub major_decides_above: Option<u8>,
    /// With `major_decides_above`: the request is delivered to the handler as soon as the
    /// digit that decides arrives, before the line or the head ends, and nothing after it is
    /// judged (no later byte of the line, no header rule, no body is read; the connection's
    /// framing is lost). A head already complete is delivered whole. Has no effect with
    /// `request_line_rules.reject_at_line_end`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub answer_on_deciding_byte: bool,
}

impl Default for VersionSyntax {
    fn default() -> Self {
        Self {
            case_insensitive_name: false,
            max_digits: 1,
            leading_zeros: true,
            minor_leading_zeros: None,
            minor_max: None,
            major_decides_above: None,
            answer_on_deciding_byte: false,
        }
    }
}

/// Parsing choices that differ between products.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ParsePolicy {
    /// A two-token request line (`GET /`) ends the head as an HTTP/0.9 simple request.
    /// When false, the engine keeps reading header lines until an empty line.
    pub http09_simple_request: bool,
    pub framing_precedence: FramingPrecedence,
    /// Which version tokens parse as a version.
    pub version: VersionSyntax,
}

impl Default for ParsePolicy {
    fn default() -> Self {
        Self {
            http09_simple_request: true,
            framing_precedence: FramingPrecedence::TransferEncoding,
            version: VersionSyntax::default(),
        }
    }
}

/// What to do with a recognised non-HTTP protocol at the start of a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAction {
    /// Ignore the signature (still reported as an anomaly) and parse as HTTP.
    ParseAsHttp,
    /// Hand the bytes received so far to the handler at once.
    Deliver,
    /// For TLS, wait for the whole first record (bounded by `max_head` and the header
    /// timeout) before handing it over; other protocols as `Deliver`.
    #[default]
    DeliverAfterRecord,
}

/// Handling of non-HTTP input.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NonHttpPolicy {
    pub on_signature: SignatureAction,
    /// Hand the bytes to the handler as soon as the method contains a byte that cannot be in
    /// a method (some servers answer at the first invalid byte, others at the end of line).
    pub cutoff_on_invalid_method_byte: bool,
    /// The product's request-line grammar, checked byte by byte as the line arrives: the
    /// first byte it rejects hands the bytes received so far to the handler at once, as an
    /// [`crate::Unparseable`] with [`crate::Anomaly::RequestLineRejected`] first. `None`: no
    /// early rejection.
    pub request_line_rules: Option<RequestLineRules>,
    /// The same for the header lines ([`crate::Anomaly::HeaderLineRejected`] first).
    pub header_line_rules: Option<HeaderLineRules>,
}

/// What to do with bytes already received after a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverAction {
    /// Parse them as the next request.
    #[default]
    Process,
    /// Drop them, then read fresh bytes.
    Discard,
    /// Close the connection after the response.
    Close,
}

/// What to do after a response when the request's framing was lost (invalid framing, body
/// limit, bad chunk) and the plan keeps the connection alive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FramingErrorAction {
    /// Close the connection.
    #[default]
    Close,
    /// Parse whatever follows as the next request (desynchronisation, as some servers do).
    Continue,
}

/// Leftover-byte handling (pipelining and trailing garbage).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LeftoverPolicy {
    /// Leftover bytes that can start a request (a token byte, CR or LF first).
    pub pipelined: LeftoverAction,
    /// Leftover bytes that cannot.
    pub garbage: LeftoverAction,
    pub after_framing_error: FramingErrorAction,
}

/// What to do when the client closes its sending side mid-request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnEof {
    /// Close without answering.
    #[default]
    Close,
    /// Ask the handler (it can still answer: the client may only have half-closed).
    Delegate,
}

/// End-of-stream handling.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EofPolicy {
    pub incomplete_head: OnEof,
    pub incomplete_body: OnEof,
}

/// What the engine does with a complete request when the client has already closed its
/// sending side (half close).
// Configuration, built once per policy.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OnHalfClose {
    /// Ask the handler as usual ([`crate::ExchangeInput::peer_closed`] is set).
    #[default]
    Answer,
    /// Send nothing and close.
    Close,
    /// Execute this plan instead of asking the handler.
    Plan { plan: ResponsePlan },
}

/// Detection of a client half close before a request is answered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HalfClosePolicy {
    /// Look for the client's end of stream after each complete request, before answering:
    /// `None` never (it is noticed when the next request is read), `Some(0)` only what has
    /// already arrived, `Some(ms)` waiting up to `ms` (data arriving ends the wait).
    pub detect_ms: Option<u64>,
    /// The answer to a request whose client has half-closed.
    pub on_request: OnHalfClose,
}

/// Interim responses the engine writes on the product's behalf.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InterimPolicy {
    /// Written before the body is read when the request carries `Expect: 100-continue` and
    /// the handler's `before_body` returns `Read` without interim responses of its own
    /// (the default). Empty: the engine writes none.
    pub expect_continue: Vec<Interim>,
    /// Only when the request's framing declares a body.
    pub only_with_body: bool,
    /// Only for requests of at least this version (`None`: any, unparsed versions included;
    /// `Some`: requests without a parsed version get none).
    pub min_version: Option<HttpVersion>,
}

/// Whether `100 Continue` is still written when the request's body has already arrived with
/// its head. Applies to every `100 Continue` the engine would write for a request with
/// `Expect: 100-continue` and a body, whether it comes from [`InterimPolicy`] or from the
/// handler's `before_body`; other interim responses are not touched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinueWhenBodyArrived {
    /// Written all the same.
    #[default]
    Send,
    /// Left out when any byte that follows the head has arrived.
    SkipIfAny,
    /// Left out when the whole body has arrived.
    SkipIfComplete,
}

impl ContinueWhenBodyArrived {
    /// Whether this is the default, [`ContinueWhenBodyArrived::Send`].
    // `skip_serializing_if` passes a reference.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn is_send(&self) -> bool {
        *self == Self::Send
    }
}

/// One change to the head of a response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HeaderEdit {
    /// Set the value of every field named `name` (ASCII case-insensitive), keeping each
    /// line's name casing, separator and terminator; add `name: value` before the empty line
    /// when there is none.
    Set { name: RawBytes, value: RawBytes },
    /// Remove every field named `name`.
    Remove { name: RawBytes },
    /// Add `name: value` before the empty line.
    Add { name: RawBytes, value: RawBytes },
}

/// How the last exchange `max_requests` allows differs from the others.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LastRequestPolicy {
    /// Edits applied to the final response head of that exchange (interim responses are
    /// left alone). A `Message` payload is edited field by field; raw bytes are edited in
    /// their head (status line to the first empty line).
    pub edits: Vec<HeaderEdit>,
    /// Replaces a `keep_alive` plan's end on that exchange. `None`: close (FIN), reported as
    /// `max_requests`.
    pub after: Option<After>,
}

/// When an `after: close` plan lingers (reads and discards before closing).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LingerOnClose {
    /// Never: close at once.
    #[default]
    Never,
    /// When client bytes remain unread: leftover input, or a body that was not read.
    WhenUnread,
    /// Always.
    Always,
}

/// Lingering-close details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LingerPolicy {
    /// Whether `after: close` lingers.
    pub on_close: LingerOnClose,
    /// Longest lingering after an `after: close` plan (`half_close` plans use their own
    /// `linger_ms`).
    pub close_linger_ms: u64,
    /// Stop lingering when no byte arrives for this long (both `close` and `half_close`).
    pub read_timeout_ms: Option<u64>,
    /// Stop lingering once this many bytes were discarded (both `close` and `half_close`).
    pub max_bytes: Option<u64>,
    /// For `after: close`: send FIN before lingering (`true`) or only once lingering ends
    /// (`false`). `half_close` always sends FIN first.
    pub shutdown_first: bool,
}

impl Default for LingerPolicy {
    fn default() -> Self {
        Self {
            on_close: LingerOnClose::Never,
            close_linger_ms: 0,
            read_timeout_ms: None,
            max_bytes: None,
            shutdown_first: true,
        }
    }
}

/// Connection-level behaviour of a product.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnPolicy {
    pub limits: Limits,
    pub timeouts: Timeouts,
    pub parse: ParsePolicy,
    pub non_http: NonHttpPolicy,
    pub leftover: LeftoverPolicy,
    pub eof: EofPolicy,
    /// Most exchanges per connection; the engine closes after the last one and tells the
    /// handler which one is last ([`crate::ExchangeInput::last_allowed`]).
    pub max_requests: Option<u64>,
    /// The answer to each head size limit.
    pub on_limit: LimitResponses,
    /// Interim responses the engine writes itself.
    pub interim: InterimPolicy,
    /// How the last exchange `max_requests` allows is answered and ended.
    pub last_request: LastRequestPolicy,
    /// Client half-close detection before answering.
    pub half_close: HalfClosePolicy,
    /// Lingering-close details.
    pub linger: LingerPolicy,
    /// Apply `last_request.edits` to the interim (1xx) responses of the last exchange too,
    /// not only to its final response.
    pub edit_interim_responses: bool,
    /// What happens to `100 Continue` when the body arrived with the head.
    #[serde(skip_serializing_if = "ContinueWhenBodyArrived::is_send")]
    pub continue_when_body_arrived: ContinueWhenBodyArrived,
}

/// A policy the engine cannot run.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("limits.{0} must be greater than zero")]
    ZeroLimit(&'static str),
    #[error("limits.read_chunk must be at most 1 MiB")]
    ReadChunkTooLarge,
    #[error(
        "limits.stored_request_bytes must be at most 16 MiB and stored_requests at most 65,536"
    )]
    StoredRequestsTooLarge,
    #[error("limits.publish_queue must be 1 to 1,024 and publish_queue_bytes 1 to 64 MiB")]
    PublishQueue,
    #[error("limits.close_grace_ms must be at most 60000 and close_grace_bytes at most 16 MiB")]
    CloseGrace,
    #[error("timeouts.{0} must be greater than zero")]
    ZeroTimeout(&'static str),
    #[error("max_requests must be greater than zero")]
    ZeroMaxRequests,
    #[error("timeouts.{0}.bytes_per_sec must be greater than zero")]
    ZeroRate(&'static str),
    #[error("timeouts.{0}.max_read_wait_ms must be greater than zero")]
    ZeroReadWait(&'static str),
    #[error("parse.version.max_digits must be between 1 and 9")]
    VersionDigits,
}

impl ConnPolicy {
    /// Checks that the engine can run this policy.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let l = &self.limits;
        for (name, v) in [
            ("max_request_line", l.max_request_line),
            ("max_header_line", l.max_header_line),
            ("max_head", l.max_head),
            ("max_chunk_line", l.max_chunk_line),
            ("read_chunk", l.read_chunk),
        ] {
            if v == 0 {
                return Err(PolicyError::ZeroLimit(name));
            }
        }
        if l.stored_request_bytes > 16 << 20 || l.stored_requests > 1 << 16 {
            return Err(PolicyError::StoredRequestsTooLarge);
        }
        if !(1..=1024).contains(&l.publish_queue)
            || !(1..=64 << 20).contains(&l.publish_queue_bytes)
        {
            return Err(PolicyError::PublishQueue);
        }
        if l.close_grace_ms > 60_000 || l.close_grace_bytes > 16 << 20 {
            return Err(PolicyError::CloseGrace);
        }
        if l.read_chunk > 1024 * 1024 {
            return Err(PolicyError::ReadChunkTooLarge);
        }
        if self.timeouts.send_ms == 0 {
            return Err(PolicyError::ZeroTimeout("send_ms"));
        }
        if self.timeouts.max_connection_ms == 0 {
            return Err(PolicyError::ZeroTimeout("max_connection_ms"));
        }
        if self.max_requests == Some(0) {
            return Err(PolicyError::ZeroMaxRequests);
        }
        for (name, rate) in [
            ("header_min_rate", self.timeouts.header_min_rate),
            ("body_min_rate", self.timeouts.body_min_rate),
        ] {
            if rate.is_some_and(|r| r.bytes_per_sec == 0) {
                return Err(PolicyError::ZeroRate(name));
            }
            if rate.is_some_and(|r| r.max_read_wait_ms == Some(0)) {
                return Err(PolicyError::ZeroReadWait(name));
            }
        }
        if !(1..=9).contains(&self.parse.version.max_digits) {
            return Err(PolicyError::VersionDigits);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_validates_and_round_trips() {
        let p = ConnPolicy::default();
        assert_eq!(p.validate(), Ok(()));
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<ConnPolicy>(&json).unwrap(), p);
    }

    #[test]
    fn partial_document_fills_defaults() {
        let p: ConnPolicy = serde_json::from_str(
            r#"{"limits": {"max_head": 8192},
                "timeouts": {"header": {"after_ms": 5000, "on_fire": {"type": "delegate"}}},
                "max_requests": 100}"#,
        )
        .unwrap();
        assert_eq!(p.limits.max_head, 8192);
        assert_eq!(p.limits.max_body, Limits::default().max_body);
        assert_eq!(p.timeouts.header.unwrap().on_fire, OnTimeout::Delegate);
        assert_eq!(p.max_requests, Some(100));
        assert!(serde_json::from_str::<ConnPolicy>(r#"{"nope": 1}"#).is_err());
    }

    #[test]
    fn invalid_policies() {
        let mut p = ConnPolicy::default();
        p.limits.read_chunk = 0;
        assert_eq!(p.validate(), Err(PolicyError::ZeroLimit("read_chunk")));
        let p = ConnPolicy {
            max_requests: Some(0),
            ..ConnPolicy::default()
        };
        assert_eq!(p.validate(), Err(PolicyError::ZeroMaxRequests));
    }
}
