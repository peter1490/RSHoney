//! [`HttpHandler`]: the component that decides every response.

use async_trait::async_trait;
use bytes::Bytes;
use rsh_base::{BoxedIo, ConnInfo};

use crate::anomaly::Anomaly;
use crate::body::BodyFraming;
use crate::event::HttpEvent;
use crate::exchange::ExchangeInput;
use crate::head::RequestHead;
use crate::plan::{Interim, ResponsePlan};

/// Facts about a request body before it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyInfo {
    pub index: u64,
    pub framing: BodyFraming,
    pub expect_continue: bool,
}

/// The handler's decision before a body is read.
// Produced once per request with a body; boxing would only complicate handlers.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyAction {
    /// Write `interim` (for example `HTTP/1.1 100 Continue\r\n\r\n`), then read the body.
    Read { interim: Vec<Interim> },
    /// Answer now with this final plan, without reading the body first. When the plan keeps
    /// the connection alive and `drain_body` is set, the engine then reads and discards the
    /// body by its framing (reported as [`HttpEvent::BodyDrained`]); when it is not set,
    /// whatever follows the head is parsed as the next request.
    Respond {
        plan: ResponsePlan,
        drain_body: bool,
    },
    /// Answer now with this final plan, then read and discard the body by its framing
    /// (bounded by the body timeout and the body limits, reported as
    /// [`HttpEvent::BodyDrained`]) before applying the plan's `after`, whatever it is: a
    /// closing plan closes once the body is drained, or once the client stops sending or the
    /// body timeout fires. With `After::KeepAlive` this is `Respond { drain_body: true }`.
    RespondThenDrain { plan: ResponsePlan },
}

impl BodyAction {
    /// Read the body without sending anything first.
    pub fn read() -> Self {
        Self::Read {
            interim: Vec::new(),
        }
    }
}

/// The raw stream handed over after an `After::TakeOver` plan.
pub struct TakenStream {
    pub io: BoxedIo,
    /// Bytes already received after the request that are not part of it.
    pub leftover: Bytes,
}

impl std::fmt::Debug for TakenStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TakenStream")
            .field("leftover", &self.leftover.len())
            .finish_non_exhaustive()
    }
}

/// Decides every response on a connection. Implemented by the profile runtime.
///
/// The default methods are mechanism defaults, not product behaviour: a product handler
/// overrides them from evidence.
#[async_trait]
pub trait HttpHandler: Send + Sync + 'static {
    /// The plan for one exchange: a parsed request, or bytes that are not one.
    async fn respond(&self, conn: &ConnInfo, input: &ExchangeInput) -> ResponsePlan;

    /// Called after the head of a request that declares a body or `Expect: 100-continue`,
    /// before the body is read. Default: read the body, send nothing.
    async fn before_body(
        &self,
        _conn: &ConnInfo,
        _head: &RequestHead,
        _anomalies: &[Anomaly],
        _info: &BodyInfo,
    ) -> BodyAction {
        BodyAction::read()
    }

    /// Receives the raw stream after an `After::TakeOver` plan was written. Default: close.
    async fn take_over(&self, _conn: &ConnInfo, _input: &ExchangeInput, stream: TakenStream) {
        drop(stream);
    }

    /// Receives every event as it happens. Must not block. Default: ignore.
    fn on_event(&self, _conn: &ConnInfo, _event: &HttpEvent) {}
}
