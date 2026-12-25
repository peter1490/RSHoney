//! `rsh-http` — a byte-exact, tolerant HTTP/1.x server engine.
//!
//! General-purpose HTTP libraries normalise header order and casing and reject malformed
//! input uniformly. Real servers differ exactly there, and scanners use those differences.
//! This crate is the mechanism only: it gives a handler a lossless view of every byte
//! received, and sends exactly the bytes the handler's [`ResponsePlan`] describes. It decides
//! nothing about content.
//!
//! * [`serve_connection`] runs one connection under a [`ConnPolicy`] (limits, timeouts,
//!   pipelining, leftover and end-of-stream behaviour), calling [`HttpHandler::respond`] for
//!   every exchange.
//! * The parser never rejects: it delimits a [`Request`] (exact head, ordered headers with
//!   original casing, body by its framing) and reports an ordered list of [`Anomaly`]
//!   values, or hands over an [`Unparseable`] raw prefix (non-HTTP data, limits, timeouts).
//! * [`parse_request`] is the same parser without I/O.
//! * Every step is reported as a typed [`HttpEvent`] through [`HttpHandler::on_event`],
//!   including `Basic` credentials as [`rsh_base::CapturedCredential`].
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod anomaly;
mod auth;
mod body;
mod edit;
mod engine;
mod event;
mod exchange;
mod grammar;
mod handler;
mod head;
mod pace;
mod plan;
mod policy;
mod raw;
mod response;
mod sniff;

pub use anomaly::{Anomaly, NonHttpKind, Phase};
pub use auth::{
    Authorization, DigestAuthorization, DigestParam, authorizations, basic_credential,
    digest_authorization, digest_credential,
};
pub use body::{BodyFraming, RequestBody};
pub use edit::edit_response_head;
pub use engine::{HttpError, Served, serve_connection, serve_connection_with_abort};
pub use event::{EndReason, HttpEvent, HttpSummary, PlanSource};
pub use exchange::{
    Exchange, ExchangeInput, Parsed, Request, RequestTiming, Unparseable, UnparseableCause,
    parse_request,
};
pub use grammar::{
    ByteClass, ByteSet, HeaderLinePart, HeaderLineRules, Repeat, RequestLinePart, RequestLineRules,
};
pub use handler::{BodyAction, BodyInfo, HttpHandler, TakenStream};
pub use head::{HeaderField, HttpVersion, RequestHead, TargetForm, VersionToken};
pub use pace::{ReadVerdict, read_verdict};
pub use plan::{
    After, BodySpec, ChunkSpec, ChunkedSpec, HeaderSpec, HexCase, Interim, LastChunkSpec, Message,
    Payload, ResponsePlan, Segment, WriteMode,
};
pub use policy::{
    ConnPolicy, ContinueWhenBodyArrived, EofPolicy, FramingErrorAction, FramingPrecedence,
    HalfClosePolicy, HeaderEdit, HeaderTimerStart, InterimPolicy, LastRequestPolicy,
    LeftoverAction, LeftoverPolicy, LimitResponses, Limits, LineCutoff, LingerOnClose,
    LingerPolicy, MinRate, NonHttpPolicy, OnEof, OnHalfClose, OnLimit, OnTimeout, ParsePolicy,
    PolicyError, SignatureAction, TimeoutRule, Timeouts, VersionSyntax,
};
pub use raw::RawBytes;
pub use response::{
    ParsedResponse, ResponseBody, ResponseContext, ResponseFraming, ResponseHead, ResponseLimits,
    ResponseParse, parse_response, response_end,
};

/// Re-exported so handlers can implement [`HttpHandler`] without naming the crate.
pub use async_trait::async_trait;
