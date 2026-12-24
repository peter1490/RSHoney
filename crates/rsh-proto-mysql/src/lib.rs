//! `rsh-proto-mysql` — a persona-driven MySQL-family server engine for RSHoney decoys.
//!
//! The engine speaks the MySQL client/server protocol byte for byte as a [`MyPersona`]
//! describes it: the initial handshake (layout, capabilities, scramble, connection id), the
//! SSL request and TLS upgrade, the handshake response with connection attributes,
//! authentication (`mysql_native_password`, `caching_sha2_password` with fast and full
//! authentication, `sha256_password`, `mysql_clear_password`, plugin switching and the RSA
//! public-key path), the command phase (query, prepared statements with binary rows, field
//! list, statistics, ping, change user, reset connection, init db, set option, quit), OK, ERR
//! and EOF packets according to the negotiated capabilities, session-state tracking, packets
//! split at the maximum size, sequence numbers and the zlib-compressed protocol.
//!
//! It contains **no database**. Statements are answered by a [`QueryResponder`]; the shipped
//! [`RecordedResponder`] replays recorded exchanges and reports everything else as a miss (a
//! `miss` event with the statement and the session state) so another component can hand the
//! session to a real database twin. Every credential, statement (with a heuristic
//! [`Classification`]), upload and anomaly is reported as a [`MyEvent`]. The engine never
//! opens a file or a connection on behalf of the client, and never sends a `LOCAL INFILE`
//! request: such statements are recorded and refused.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_mysql::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<MyPersona>, descriptor: &str) {
//! let responder = Arc::new(RecordedResponder::from_yaml(descriptor).expect("valid descriptor"));
//! let handler = Arc::new(MyServices::new(responder));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod auth;
mod budget;
pub mod catalog;
pub mod classify;
pub mod codec;
mod events;
mod handler;
mod io;
pub mod matcher;
mod persona;
pub mod responder;
pub mod secrets;
mod session;
pub mod sqltok;
pub mod tables;
pub mod template;
mod upload;
mod work;

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io, TlsSummary};
use serde::{Deserialize, Serialize};

pub use auth::RsaPadding;
pub use budget::{DEFAULT_PRE_AUTH_BUDGET, PRE_AUTH_ALLOWANCE, PreAuthBudget};
pub use classify::{Classification, Classifier, Heuristics, HeuristicsError, StatementClass};
pub use events::{
    AnomalyKind, Attribute, EndReason, FileRequestKind, InitialResponse, MyEvent, MyEventKind,
    PasswordPath, StatementOutcome, TlsOutcome,
};
pub use handler::{
    Admission, DEFAULT_HEURISTICS, EventLog, MyHandler, MyObserver, MyServices, NullObserver,
    default_classifier,
};
pub use io::PrefixedIo;
pub use persona::{
    AccountMatch, AdmissionPoint, AuthConfig, AuthFactor, AuthRule, BulkConfig, BulkInfo,
    BulkInsertId, CacheMetadata, ChangeUserAuth, CharsetEntry, Charsets, Clock, CollationEntry,
    ColumnTemplate, CommandReply, Compression, ConnType, Cursors, DatabaseAccess, Diagnostics,
    EarlyData, ErrorSpec, FactorAnswer, FastAuth, Field, Greeting, IdRange, ImplicitCommit, Item,
    KeyPair, LimitAction, Limits, LinkedVariables, MalformedScramble, MariaDb, MyPersona,
    OptionalMetadata, OutOfOrderSeq, Pacing, ParsecConfig, PersonaError, Plugin, PrepareMiss,
    Protocol, REQUIRED_ERRORS, ReadOnly, ReadOnlyRule, ReplicationReplies, ScrambleRule,
    SessionConfig, SetOptionReply, SwitchScramble, Timeout, Timeouts, TlsConfig, TlsResponseCaps,
    TrackConfig, UnitColumn, UnitValue, ValueCheck, Variable,
};
pub use responder::{
    Answer, Cell, Characteristics, DescriptorError, Effect, ErrorOut, Exchanges, FallbackResponder,
    MissResponder, OkInfo, PreparedInfo, QueryPath, QueryRequest, QueryResponder,
    RecordedResponder, SelectUserVariables, SessionState, Statement, StatementResult,
    UserValueKind,
};
pub use upload::{
    MemoryUploadSink, NullUploadSink, SinkError, StoredUpload, UploadMeta, UploadOrigin,
    UploadOutcome, UploadSink, UploadWriter,
};

/// Service name passed to [`rsh_base::AuthPolicy`].
pub const SERVICE: &str = "mysql";

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MySummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// Connection id announced in the greeting.
    pub connection_id: u32,
    /// User of the last login attempt.
    pub user: Option<String>,
    /// Database at the end.
    pub database: Option<String>,
    /// Client identification from the connection attributes.
    pub client: Option<String>,
    /// TLS parameters, if the connection was or became TLS.
    pub tls: Option<TlsSummary>,
    /// Principal of a successful login.
    pub authenticated_as: Option<String>,
    /// The compressed protocol was in use.
    pub compression: bool,
    /// Statements processed.
    pub statements: u32,
    /// Statements without an answer.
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
/// end the session and are reported in [`MySummary::end_reason`].
#[derive(Debug, thiserror::Error)]
pub enum MyError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one MySQL connection to its end.
///
/// `io` is the client stream. The engine never binds or listens. It returns when the client
/// quits or disconnects, a timeout or limit is reached, a fatal error is sent, or the handler
/// signals shutdown.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<MyPersona>,
    handler: Arc<dyn MyHandler>,
    env: Arc<dyn Env>,
) -> Result<MySummary, MyError> {
    persona.validate()?;
    let session = session::Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}
