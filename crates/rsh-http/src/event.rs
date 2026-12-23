//! Typed telemetry events and the connection summary.

use rsh_base::CapturedCredential;
use serde::{Deserialize, Serialize};

use crate::anomaly::{Anomaly, Phase};
use crate::exchange::{Request, Unparseable};
use crate::plan::After;
use crate::raw::RawBytes;

/// Who decided a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanSource {
    /// [`crate::HttpHandler::respond`].
    Handler,
    /// [`crate::HttpHandler::before_body`] (answered before the body was read).
    BeforeBody,
    /// A fixed plan of the connection policy (timeout).
    Policy,
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client closed while no request was in progress.
    ClientClosed,
    /// The plan's `after` ended the connection.
    Plan { after: After },
    /// The handler took the stream over.
    TakenOver,
    /// `max_requests` was reached.
    MaxRequests,
    /// A timeout fired.
    Timeout { phase: Phase },
    /// The client stopped sending mid-request.
    Eof { phase: Phase },
    /// The request's framing was lost and `after_framing_error` is `close`.
    FramingError,
    /// Leftover bytes with a `close` leftover action.
    Leftover,
    /// A write did not complete within `send_ms`.
    SendTimeout,
    /// Reading failed.
    ReadError { kind: String },
    /// Writing failed.
    WriteError { kind: String },
    /// `max_connection_ms` passed.
    MaxDuration,
}

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSummary {
    /// Exchanges that reached a response decision (handler or policy).
    pub exchanges: u64,
    /// Request heads that were delimited.
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub duration_us: u64,
    pub end: EndReason,
}

/// A typed event, delivered to [`crate::HttpHandler::on_event`] as it happens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum HttpEvent {
    /// The client could no longer be answered when the exchange `index` was read: the
    /// `request_received` or `unparseable` event that follows is recorded, and nothing is
    /// asked of the handler for it.
    Unanswered { index: u64, cause: EndReason },
    /// A request was read (head, body as far as it was read, anomalies).
    RequestReceived { index: u64, request: Box<Request> },
    /// Bytes that do not form a request.
    Unparseable { index: u64, input: Box<Unparseable> },
    /// A credential found in a request head (`Basic` authorization). Emitted right after the
    /// `request_received` or `unparseable` event of the head that carried it.
    Credential {
        index: u64,
        /// Index of the field in the head's header list.
        header: usize,
        /// Whether it came from `Proxy-Authorization`.
        proxy: bool,
        credential: CapturedCredential,
    },
    /// Interim bytes written before the body was read (`100 Continue`).
    InterimSent {
        index: u64,
        bytes: u64,
        at_us: u64,
        complete: bool,
    },
    /// A response plan was executed.
    ResponseSent {
        index: u64,
        source: PlanSource,
        /// Bytes written for this plan (interim responses included).
        bytes: u64,
        first_byte_us: Option<u64>,
        last_byte_us: Option<u64>,
        /// Whether every byte of the plan was written.
        complete: bool,
        after: After,
    },
    /// A body read after an early response (to keep the connection usable).
    BodyDrained {
        index: u64,
        raw: RawBytes,
        complete: bool,
        anomalies: Vec<Anomaly>,
    },
    /// Bytes read and discarded during a lingering close.
    LingerDiscarded { bytes: u64 },
    /// The connection ended.
    ConnectionEnded { summary: HttpSummary },
}
