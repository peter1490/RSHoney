//! `rsh-proto-tds` — a data-driven TDS (Tabular Data Stream) server engine for RSHoney decoys.
//!
//! The engine speaks the client side's expectations of a SQL server without being one: it
//! frames and reassembles packets, answers pre-login, negotiates TLS (inside pre-login packets,
//! for the login record only or for the whole connection, or TLS-first "strict" mode), parses
//! LOGIN7 and captures every credential, then answers SQL batches and RPCs from recorded data.
//!
//! Everything a client could fingerprint — pre-login option order and values, encryption
//! answers, `LOGINACK`, the `ENVCHANGE`/`INFO` sequence after login, every error with its
//! number, state, class and text, delays, limits and timeouts — comes from a [`TdsPersona`].
//! Answers to queries come from a [`BatchResponder`]; [`RecordedResponder`] replays
//! descriptor-defined exchanges byte-exactly. Nothing is executed: statements are classified
//! as neutral [`Fact`]s from a tolerant tokenizer and reported as events.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_tds::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<TdsPersona>) {
//! let rules = Arc::new(ClassifierRules::shipped().expect("shipped rules"));
//! let handler = Arc::new(TdsServices::new(rules));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod codec;
mod events;
mod handler;
mod persona;
pub mod procedures;
mod reframe;
mod responder;
mod session;
pub mod spec;
pub mod sql;
mod template;
mod tls;
mod wire;
mod yaml;

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io, TlsSummary};
use serde::{Deserialize, Serialize};

pub use codec::bulk::{BulkColumn, BulkLoad};
pub use events::{
    AnomalyKind, AnswerInfo, CallSummary, EndReason, FailureReason, MissRequest, ParamSummary,
    ResponseSource, TdsEvent, TdsEventKind, TlsOutcome,
};
pub use handler::{
    BatchRelay, EventLog, LoginTracker, MemoryLoginTracker, NullObserver, RelayAnswer,
    RelayRequest, TdsHandler, TdsObserver, TdsServices,
};
pub use persona::*;
pub use procedures::{LiteralTypes, ParameterType, Procedures};
pub use responder::{
    Answer, BatchResponder, DescriptorError, Exchange, ExchangeDescriptor, ExchangeMatch,
    NoResponder, ParamMatch, RecordedResponder, Request, RequestContext, RpcMatch, SessionView,
    TextMatch, statement_of,
};
pub use spec::{RenderError, TokenSpec};
pub use sql::classify::{Category, ClassifierRules, Fact, RulesError};
pub use template::{Template, TemplateError, Vars};

/// Service name passed to [`rsh_base::AuthPolicy`] and [`rsh_base::TokenExchangeFactory`].
pub const SERVICE: &str = "tds";

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdsSummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// Server process id shown to the client.
    pub spid: u16,
    /// TDS version the client asked for in LOGIN7.
    pub client_tds_version: Option<u32>,
    /// TDS version answered, after a successful login.
    pub tds_version: Option<u32>,
    /// Encryption mode negotiated in pre-login.
    pub encryption: Option<EncMode>,
    /// TLS parameters, if any TLS was negotiated.
    pub tls: Option<TlsSummary>,
    /// Last user name the client presented.
    pub user: Option<String>,
    /// Principal of a successful login.
    pub principal: Option<String>,
    /// The client logged in.
    pub authenticated: bool,
    /// Credentials captured.
    pub credentials: u32,
    /// SQL batches received after login.
    pub batches: u32,
    /// RPC requests received after login.
    pub rpcs: u32,
    /// Requests answered with the persona's miss behaviour.
    pub misses: u32,
    /// Messages received after login.
    pub messages: u64,
    /// Bytes read from the client.
    pub bytes_in: u64,
    /// Bytes written to the client.
    pub bytes_out: u64,
    /// Largest amount of unconsumed input held at once.
    pub peak_buffered: usize,
    /// Connection duration according to [`rsh_base::Env`].
    pub duration_ms: u64,
}

/// Error that prevents serving a connection at all. Transport failures are not errors: they
/// end the session and are reported in [`TdsSummary::end_reason`].
#[derive(Debug, thiserror::Error)]
pub enum TdsError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one TDS connection to its end.
///
/// `io` is the client stream. The engine never binds or listens. It returns when the client
/// disconnects, a timeout or limit is reached, the persona closes the connection, or the
/// handler signals shutdown.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<TdsPersona>,
    handler: Arc<dyn TdsHandler>,
    env: Arc<dyn Env>,
) -> Result<TdsSummary, TdsError> {
    persona.validate()?;
    let session = session::Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}
