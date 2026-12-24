//! `rsh-proto-postgres` — a persona-driven PostgreSQL server engine for RSHoney decoys.
//!
//! The engine speaks the frontend/backend protocol version 3 byte for byte as a [`PgPersona`]
//! describes it: encryption requests and their single-byte answers, startup and protocol
//! negotiation, authentication (trust, clear-text password, MD5, SCRAM-SHA-256 and
//! SCRAM-SHA-256-PLUS), parameter status, backend key data, simple and extended query, COPY
//! in both directions, fast-path function calls, notices and errors with their exact field
//! layout, limits and timeouts.
//!
//! It contains **no database**. Statements are answered by a [`QueryResponder`]; the shipped
//! [`RecordedResponder`] replays recorded exchanges and reports everything else as a miss (a
//! `miss` event with the statement and the session state) so another component can hand the
//! session to a real database twin. Every credential, statement (with a heuristic
//! [`Classification`]), upload and anomaly is reported as a [`PgEvent`]. The engine never
//! opens a file or a connection on behalf of the client.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_postgres::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<PgPersona>, descriptor: &str) {
//! let responder = Arc::new(RecordedResponder::from_yaml(descriptor).expect("valid descriptor"));
//! let handler = Arc::new(PgServices::new(responder));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod classify;
pub mod codec;
mod copycount;
mod cursor;
mod events;
mod guc;
mod handler;
mod io;
pub mod matcher;
mod persona;
pub mod responder;
mod scan;
pub mod scram;
pub mod secrets;
mod session;
mod slots;
pub mod sqltok;
pub mod template;
mod textsearch;
mod txmodes;
pub mod types;
mod types_more;
mod upload;

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io, TlsSummary};
use serde::{Deserialize, Serialize};

pub use classify::{Classification, Classifier, Heuristics, HeuristicsError, StatementClass};
pub use events::{
    AnomalyKind, EncryptionRequest, EndReason, ParamValue, PgEvent, PgEventKind, StartupParam,
    StatementOutcome, TlsOutcome,
};
pub use guc::{ValueCheck, ValueKind};
pub use handler::{
    Admission, CancelRegistry, DEFAULT_HEURISTICS, EventLog, NullObserver, PgHandler, PgObserver,
    PgServices, default_classifier,
};
pub use io::PrefixedIo;
pub use persona::OauthConfig;
pub use persona::{
    AuthConfig, AuthRule, BackendKeyRule, Clock, ConnType, ConnectionSlots, CurrentOfConfig,
    CursorConfig, CursorView, EarlyData, ErrorSpec, GssAuthConfig, GssEncAnswer, GssEncConfig,
    KeywordError, KeywordSlot, KeywordValue, LimitAction, Limits, MAX_SCRAM_ITERATIONS, Method,
    OPTIONAL_ERRORS, Pacing, PersonaError, PgPersona, ProtocolConfig, REQUIRED_ERRORS,
    ReplicationConfig, ResumedPortalTag, RoleConfig, RoleSwitching, ScramConfig, Setting,
    StartupConfig, StatusEntry, Timeout, Timeouts, TlsAnswer, TlsConfig, UnverifiableBinding,
    ViewColumn,
};
pub use responder::{
    Answer, BoundParams, ConnectionKind, CursorInfo, DescriptorError, Exchanges, FallbackResponder,
    FunctionAnswer, FunctionRequest, MissResponder, QueryPath, QueryRequest, QueryResponder,
    RecordedResponder, SessionState, ShowColumnName, Statement, StatementResult, TxStatus,
};
pub use txmodes::{ColumnType, StatementRule, TransactionConfig};
pub use upload::{
    MemoryUploadSink, NullUploadSink, SinkError, StoredUpload, UploadMeta, UploadOrigin,
    UploadOutcome, UploadSink, UploadWriter,
};

/// Service name passed to [`rsh_base::AuthPolicy`].
pub const SERVICE: &str = "postgresql";

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgSummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// Startup user.
    pub user: Option<String>,
    /// Database.
    pub database: Option<String>,
    /// `application_name` at the end.
    pub application_name: Option<String>,
    /// TLS parameters, if the connection was or became TLS.
    pub tls: Option<TlsSummary>,
    /// Principal of a successful login.
    pub authenticated_as: Option<String>,
    /// Statements processed.
    pub statements: u32,
    /// Statements without an exact answer.
    pub misses: u32,
    /// Authentication attempts captured.
    pub credentials: u32,
    /// Uploads.
    pub uploads: u32,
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
/// end the session and are reported in [`PgSummary::end_reason`].
#[derive(Debug, thiserror::Error)]
pub enum PgError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one PostgreSQL connection to its end.
///
/// `io` is the client stream (already TLS on a direct-TLS listener, with `conn.tls` set). The
/// engine never binds or listens. It returns when the client terminates or disconnects, a
/// timeout or limit is reached, a fatal error is sent, or the handler signals shutdown.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<PgPersona>,
    handler: Arc<dyn PgHandler>,
    env: Arc<dyn Env>,
) -> Result<PgSummary, PgError> {
    persona.validate()?;
    let session = session::Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}
