//! `rsh-http2` — an HTTP/2 server engine whose observable behaviour is data-driven.
//!
//! General-purpose HTTP/2 libraries hide exactly what differs between servers: the SETTINGS
//! they send and in which order, the initial WINDOW_UPDATE, how HPACK is used, how DATA is
//! cut, how each protocol error is answered. Here all of that comes from an [`H2Persona`],
//! so a decoy can speak HTTP/2 like a specific product. Framing ([`frame`]) and HPACK
//! ([`hpack`]) are implemented in this crate.
//!
//! Entry point: [`serve_connection`]. The engine never binds or listens; the caller hands it
//! an accepted stream (TCP, TLS after ALPN `h2`, or an in-memory duplex in tests).
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_base::{BoxFuture, ConnInfo, SystemEnv};
//! # use rsh_http2::{H2Handler, H2Persona, H2Request, Response, ResponsePlan, serve_connection};
//! struct Hello;
//! impl H2Handler for Hello {
//!     fn handle<'a>(&'a self, _c: &'a ConnInfo, _r: H2Request) -> BoxFuture<'a, ResponsePlan> {
//!         Box::pin(async { ResponsePlan::Respond(Response::new(200).body("hello")) })
//!     }
//! }
//! # async fn demo(socket: tokio::net::TcpStream, persona: H2Persona) {
//! let summary = serve_connection(
//!     socket,
//!     ConnInfo::for_test(),
//!     Arc::new(persona),
//!     Arc::new(Hello),
//!     Arc::new(SystemEnv::new()),
//! )
//! .await;
//! # }
//! ```
#![forbid(unsafe_code)]

mod conn;
mod date;
pub mod frame;
pub mod hpack;
pub mod http1;
pub mod persona;
mod stream;
mod types;
mod view;

pub use conn::serve_connection;
pub use frame::{ErrorCode, PrioritySpec, SettingEntry, SettingId};
pub use hpack::{DecodedField, FieldRepresentation, HpackEncoderPolicy};
pub use persona::{
    ByteSet, CleartextPolicy, ClientGoawayReaction, ConnectPolicy, DataPolicy, DecoderPolicy,
    EmptyBodyPolicy, EndStreamPlacement, ErrorPolicy, FlowControlPolicy, FlushPolicy, GoawayPolicy,
    H2Persona, H2cUpgradePolicy, Http1Reaction, LastStreamPolicy, Limits, NameCase, PingPolicy,
    PrefaceFrame, PrefacePolicy, PrefaceTiming, PriorityMode, PriorityShare, PseudoPlacement,
    PushField, PushPlacement, PushPolicy, PushPromiseSpec, PushRule, RateLimit, Reaction,
    ReactionOverride, ReadBuffers, RequestChecks, ResponseHeaderPolicy, RfcDefault, Scheduling,
    SettingsAckPolicy, Timeouts, Violation, WindowUpdatePolicy,
};
pub use stream::{
    BodyChunk, CollectedBody, RequestBodyStream, ResponseWriter, StreamingRequest, WriterClosed,
};
pub use types::{
    AppliedReaction, BodyFraming, ClientFingerprint, CloseReason, EntryMode, GoawayInfo, H2Error,
    H2Event, H2Handler, H2Request, H2Summary, PriorityFrameInfo, Response, ResponseField,
    ResponsePlan, StreamEnd, StreamMeta,
};
pub use view::{
    H1RequestView, H1ViewOptions, PseudoFields, h1_request_view, h1_request_view_with,
    violation_name,
};
