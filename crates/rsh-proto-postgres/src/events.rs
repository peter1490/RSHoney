//! Typed telemetry emitted by the engine.

use rsh_base::{AuthDecision, CapturedCredential, TlsSummary};
use serde::{Deserialize, Serialize};

use crate::classify::Classification;
use crate::codec::CodecError;
use crate::persona::Method;
use crate::responder::{QueryPath, SessionState};
use crate::scram::Cbind;
use crate::upload::{UploadMeta, UploadOutcome};

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgEvent {
    /// Position of the event in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the connection was handed to the engine ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: PgEventKind,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client sent `Terminate`.
    Terminate,
    /// The client closed the connection.
    ClientClosed,
    /// A cancel request (the connection carries nothing else).
    CancelRequest,
    /// Authentication failed or was refused.
    AuthFailed,
    /// A fatal error was sent (unknown database, protocol violation…).
    FatalError {
        /// Persona error key, or `inline`.
        error: String,
    },
    /// A message or packet exceeded a limit.
    Oversized,
    /// A timeout fired.
    Timeout {
        /// `authentication`, `idle`, `idle_in_transaction`, `session`.
        state: String,
    },
    /// The input byte limit was reached.
    InputLimit,
    /// The TLS handshake failed.
    TlsFailed {
        /// Error from the upgrader.
        error: String,
    },
    /// The caller asked the engine to stop.
    Shutdown,
    /// A transport error.
    Io {
        /// Error text.
        error: String,
    },
}

/// Protocol anomalies worth recording for client fingerprinting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "anomaly", rename_all = "snake_case")]
pub enum AnomalyKind {
    /// A statement writes more passwords than are reported as credentials from one
    /// statement: these have no credential event.
    PasswordsNotReported {
        /// How many.
        count: u32,
    },
    /// Startup packet length outside the persona bounds.
    InvalidStartupLength {
        /// Declared length.
        length: u32,
    },
    /// A message failed to decode.
    Malformed {
        /// Message type byte (0 for the startup packet).
        tag: u8,
        /// What was wrong.
        error: CodecError,
    },
    /// A message larger than the persona or engine limit.
    Oversized {
        /// Message type byte.
        tag: u8,
        /// Declared length.
        length: u32,
    },
    /// Message length word below 4.
    BadLength {
        /// Message type byte.
        tag: u8,
        /// Declared length.
        length: i32,
    },
    /// A message type that is not valid in the current state.
    UnexpectedMessage {
        /// Type byte.
        tag: u8,
        /// State (`startup`, `auth`, `ready`, `copy`).
        state: String,
    },
    /// Bytes sent after an encryption request before the answer.
    EarlyDataAfterEncryptionRequest {
        /// Number of bytes.
        bytes: u64,
    },
    /// Copy data outside a COPY (ignored, as the protocol says).
    CopyMessageOutsideCopy,
    /// The client's SCRAM messages broke the protocol.
    ScramViolation {
        /// What.
        error: crate::scram::ScramError,
    },
    /// The password message did not have the shape the method expects.
    MalformedAuthResponse,
    /// More statements in one query than the engine examines.
    TooManyStatements {
        /// Statements found.
        count: usize,
    },
    /// The statement could not be tokenised completely (token limit or unterminated quote).
    PartialTokenisation,
    /// A binary result was asked for a value with no binary form.
    BinaryFormatUnavailable {
        /// Type OID.
        type_oid: u32,
    },
    /// The prepared-statement or portal limit was reached.
    TooManyPrepared,
}

/// What an encryption request got.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionRequest {
    /// `SSLRequest`.
    Ssl,
    /// `GSSENCRequest`.
    GssEnc,
    /// A TLS ClientHello as the first bytes.
    DirectTls,
}

/// Outcome of a TLS upgrade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TlsOutcome {
    /// TLS is up.
    Upgraded {
        /// Negotiated parameters.
        tls: TlsSummary,
    },
    /// The handshake failed.
    Failed {
        /// Error.
        error: String,
    },
}

/// A startup option.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupParam {
    /// Name, lossy UTF-8.
    pub name: String,
    /// Value, lossy UTF-8.
    pub value: String,
}

/// How a statement was answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StatementOutcome {
    /// Answered by a responder; `source` names the exchange or rule.
    Answered {
        /// Exchange id or session rule.
        source: String,
        /// The answer ended with an error.
        error: bool,
    },
    /// No exact answer: the persona's miss behaviour was applied.
    Miss,
    /// Received and not run: the client was gone, or an error before it made the server skip
    /// it.
    NotRun,
}

/// A bound parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamValue {
    /// Binary format.
    pub binary: bool,
    /// Value, truncated (`None`: NULL).
    pub value: Option<Vec<u8>>,
    /// Display text (text format as is; some binary types decoded; otherwise hex).
    pub display: Option<String>,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PgEventKind {
    /// What follows was received and is not served: a reply could not be written, or the
    /// session is over. Nothing behind this is answered or run.
    Unanswered {
        /// Why.
        reason: EndReason,
    },
    /// The engine took the connection.
    SessionStart {
        /// The connection was already TLS.
        tls: bool,
    },
    /// An encryption request and the answer.
    EncryptionRequest {
        /// Which request.
        request: EncryptionRequest,
        /// Single-byte answer sent (`S`, `N`, `G`), or 0 for none.
        answer: u8,
    },
    /// TLS upgrade result.
    TlsUpgrade {
        /// Outcome.
        outcome: TlsOutcome,
    },
    /// A cancel request (recorded, never acted upon).
    CancelRequest {
        /// Process id.
        pid: u32,
        /// Secret key bytes.
        secret: Vec<u8>,
    },
    /// The startup packet: raw material for a client fingerprint.
    ClientStartup {
        /// Protocol major version.
        major: u16,
        /// Protocol minor version.
        minor: u16,
        /// Options in the order sent.
        params: Vec<StartupParam>,
        /// The packet body as received (after the length word), truncated.
        raw: Vec<u8>,
    },
    /// `NegotiateProtocolVersion` sent.
    ProtocolNegotiated {
        /// Minor version requested.
        requested_minor: u16,
        /// Newest minor version offered.
        offered_minor: u16,
        /// `_pq_.` options not recognised.
        unrecognised: Vec<String>,
    },
    /// The method selected for the login.
    AuthMethod {
        /// Method.
        method: Method,
        /// Index of the matching rule (`None`: no rule matched).
        rule: Option<usize>,
    },
    /// SASL negotiation details: mechanism chosen and channel binding.
    SaslNegotiation {
        /// Mechanisms offered.
        offered: Vec<String>,
        /// Mechanism chosen by the client.
        chosen: String,
        /// GS2 channel-binding flag.
        cbind: Option<Cbind>,
        /// Channel-binding data the client sent (`tls-server-end-point`: the certificate hash
        /// the client saw).
        binding_data: Option<Vec<u8>>,
        /// User name inside the SCRAM message (servers ignore it).
        scram_username: Option<String>,
    },
    /// An authentication attempt and its verdict.
    Credential {
        /// What was presented.
        credential: CapturedCredential,
        /// The verdict applied.
        decision: AuthDecision,
        /// For challenge-response methods: whether the response matched the honey password
        /// (`None`: no honey password known for the user).
        verified: Option<bool>,
    },
    /// Login completed.
    LoginComplete {
        /// Principal.
        principal: String,
        /// Database.
        database: String,
    },
    /// A statement and how it was answered.
    Statement {
        /// Protocol path.
        path: QueryPath,
        /// Statement text as received, truncated.
        raw: Vec<u8>,
        /// Normalised text, truncated.
        normalized: String,
        /// Classification (heuristics).
        classification: Classification,
        /// Outcome.
        outcome: StatementOutcome,
    },
    /// A statement had no exact answer: material for a twin hand-off.
    Miss {
        /// Protocol path.
        path: QueryPath,
        /// Raw statement, truncated.
        raw: Vec<u8>,
        /// Normalised text.
        normalized: String,
        /// Normalised text with literals as `?`.
        normalized_literals: String,
        /// Bound parameters (execution path).
        params: Vec<ParamValue>,
        /// Session state at the miss.
        session: Box<SessionState>,
    },
    /// A prepared statement was created.
    Prepared {
        /// Name.
        name: String,
        /// Parameter types given by the client.
        client_param_types: Vec<u32>,
    },
    /// A portal was bound.
    Bound {
        /// Portal.
        portal: String,
        /// Statement.
        statement: String,
        /// Parameters.
        params: Vec<ParamValue>,
        /// Result format codes.
        result_formats: Vec<i16>,
    },
    /// A fast-path function call.
    FunctionCall {
        /// Function OID.
        oid: u32,
        /// Arguments.
        args: Vec<ParamValue>,
        /// Answered (`false`: miss).
        answered: bool,
    },
    /// A run-time parameter changed.
    SettingChanged {
        /// Canonical name.
        name: String,
        /// New value.
        value: String,
    },
    /// An upload started.
    UploadStart {
        /// What is known.
        meta: UploadMeta,
    },
    /// An upload ended.
    Upload {
        /// What is known.
        meta: UploadMeta,
        /// Size, hash, truncation.
        outcome: UploadOutcome,
        /// Error reported by the sink.
        sink_error: Option<String>,
    },
    /// A protocol anomaly.
    Anomaly {
        /// What.
        #[serde(flatten)]
        kind: AnomalyKind,
    },
    /// A timeout fired.
    Timeout {
        /// Which.
        state: String,
    },
    /// The connection ended.
    SessionEnd {
        /// Why.
        #[serde(flatten)]
        reason: EndReason,
    },
}
