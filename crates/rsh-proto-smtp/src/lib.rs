//! `rsh-proto-smtp` — a data-driven SMTP server engine for RSHoney decoys.
//!
//! Every byte the engine sends — banner, EHLO keyword order, reply codes, enhanced codes,
//! multi-line layout, SASL prompts, limits, timeouts, tolerance of malformed input — comes from
//! an [`SmtpPersona`]. The engine itself holds only the mechanism: the command state machine,
//! STARTTLS through [`rsh_base::TlsUpgrader`], SASL capture (PLAIN, LOGIN, CRAM-MD5, and NTLM /
//! GSSAPI through [`rsh_base::TokenExchangeFactory`]), DATA and BDAT in bounded memory.
//!
//! It never relays or delivers: accepted messages are streamed to the caller's [`MailSink`].
//! Recipients are decided by the caller's [`RecipientPolicy`], credentials by
//! [`rsh_base::AuthPolicy`]. Everything observable is reported as [`SmtpEvent`]s.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_smtp::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<SmtpPersona>) {
//! let sink = Arc::new(MemorySink::new(16 << 20));
//! let handler = Arc::new(SmtpServices::new(sink));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

mod address;
mod auth;
mod command;
mod data;
mod events;
mod handler;
mod hello;
mod persona;
mod policy;
mod reply;
mod secrets;
mod session;
mod sink;
mod stream;
mod template;

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io, TlsSummary};
use serde::{Deserialize, Serialize};

pub use events::{
    AnomalyKind, EndReason, LineEndingSeen, SmtpEvent, SmtpEventKind, StartTlsOutcome,
};
pub use handler::{
    ConnectionCounter, ConnectionSlot, EventLog, NullObserver, SmtpHandler, SmtpObserver,
    SmtpServices,
};
pub use ipnet::IpNet;
pub use persona::{
    AuthCheck, AuthConfig, BareLfPolicy, BdatCheck, CheckOrder, DataCheck, DataConfig, DateFormat,
    DsnSyntax, EhloConfig, EndOfData, EnvelopeSyntax, ErrorCount, ErrorEnforce, ErrorPolicy,
    EtrnCheck, EtrnConfig, FinalToken, FlushPolicy, ForbiddenCommands, GreetingConfig, HeloCharset,
    HeloConfig, HeloValidation, Identity, JunkPolicy, KeywordSets, Limits, LineEnding, LineSplit,
    MailCheck, MailConfig, MechanismKind, OverLongLine, OversizeAction, PersonaError,
    PipeliningPolicy, ProxyCheck, ProxyCommandConfig, ProxyForm, ProxyValue, RcptCheck, RcptConfig,
    RecipientDirectory, Replies, SizeCount, SmtpPersona, SoftDelayScope, StartTlsCheck,
    StartTlsConfig, StartTlsPipelined, SyntaxRules, Timeouts, VerifyBehaviour, ViolationAction,
    XclientEffects,
};
pub use persona::{
    ClientConnections, ClientRates, FailurePenalty, MAX_RATE_WINDOW_SECS, PenaltyGiveUp, RateLimit,
    TlsSessionRate,
};
pub use policy::{
    PersonaRecipientPolicy, QueryPurpose, RecipientDecision, RecipientPolicy, RecipientQuery,
};
pub use reply::{EnhancedPlacement, Reply};
pub use sink::{
    DsnRequest, Envelope, MailParam, MailSink, MemorySink, MessageOutcome, MessageWriter,
    RecipientDsn, SinkError, StoredMessage, Transfer,
};
pub use template::{Template, TemplateError};

/// Service name passed to [`rsh_base::AuthPolicy`] and [`rsh_base::TokenExchangeFactory`].
pub const SERVICE: &str = "smtp";

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpSummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// Last HELO/EHLO name.
    pub client_name: Option<String>,
    /// The last greeting was EHLO.
    pub esmtp: bool,
    /// TLS parameters, if the connection was or became TLS.
    pub tls: Option<TlsSummary>,
    /// Principal of a successful AUTH.
    pub authenticated_as: Option<String>,
    /// Command lines read.
    pub commands: u32,
    /// Replies counted as errors.
    pub errors: u32,
    /// Authentication attempts captured.
    pub credentials: u32,
    /// Messages accepted.
    pub messages: u32,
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
/// end the session and are reported in [`SmtpSummary::end_reason`].
#[derive(Debug, thiserror::Error)]
pub enum SmtpError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one SMTP connection to its end.
///
/// `io` is the client stream (already TLS on an implicit-TLS port, with `conn.tls` set). The
/// engine never binds or listens. It returns when the client quits or disconnects, a timeout
/// or limit is reached, a persona reply closes the connection, or the handler signals shutdown.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<SmtpPersona>,
    handler: Arc<dyn SmtpHandler>,
    env: Arc<dyn Env>,
) -> Result<SmtpSummary, SmtpError> {
    persona.validate()?;
    let session = session::Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}
