//! [`ConnPolicy`]: every connection-level decision a product makes, as data.
//!
//! The `Default` values are **engine-neutral, not any product's behaviour**: generous limits,
//! one-minute timeouts that close silently, pipelining processed in order. A product profile
//! sets every field from captures of the real system (rule R1).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::plan::ResponsePlan;

/// Size limits. Line limits count the line terminator.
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
        }
    }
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

/// Timeouts. `None` means no timeout for that phase (the connection is still bounded by
/// `max_connection_ms`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timeouts {
    /// From connection start to the first byte of the first request.
    pub initial_idle: Option<TimeoutRule>,
    /// From the end of a response to the first byte of the next request.
    pub keepalive_idle: Option<TimeoutRule>,
    /// From the first byte of a request to the end of its head.
    pub header: Option<TimeoutRule>,
    /// From the end of the head to the end of the body.
    pub body: Option<TimeoutRule>,
    /// Longest wait for one write to complete; the connection is dropped when it fires.
    pub send_ms: u64,
    /// Hard cap on the connection's lifetime, take-over included.
    pub max_connection_ms: u64,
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

/// Parsing choices that differ between products.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ParsePolicy {
    /// A two-token request line (`GET /`) ends the head as an HTTP/0.9 simple request.
    /// When false, the engine keeps reading header lines until an empty line.
    pub http09_simple_request: bool,
    pub framing_precedence: FramingPrecedence,
}

impl Default for ParsePolicy {
    fn default() -> Self {
        Self {
            http09_simple_request: true,
            framing_precedence: FramingPrecedence::TransferEncoding,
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
}

/// A policy the engine cannot run.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("limits.{0} must be greater than zero")]
    ZeroLimit(&'static str),
    #[error("limits.read_chunk must be at most 1 MiB")]
    ReadChunkTooLarge,
    #[error("timeouts.{0} must be greater than zero")]
    ZeroTimeout(&'static str),
    #[error("max_requests must be greater than zero")]
    ZeroMaxRequests,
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
