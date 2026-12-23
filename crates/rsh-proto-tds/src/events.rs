//! Typed telemetry emitted by the engine.

use rsh_base::{AuthDecision, CapturedCredential, TlsSummary};
use serde::{Deserialize, Serialize};

use crate::codec::login7::{FedAuthRequest, Login7};
use crate::codec::prelogin::{Prelogin, PreloginVersion};
use crate::codec::request::AllHeaders;
use crate::persona::EncMode;
use crate::sql::classify::Fact;

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdsEvent {
    /// Position in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the engine took the connection ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: TdsEventKind,
}

/// Where a response came from (see the fidelity engine's miss, twin, learn loop).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseSource {
    /// Persona or recorded data.
    Exact,
    /// A real system (twin) answered.
    Real,
    /// An approximation.
    Degraded,
    /// Nothing knew the request; the persona's miss behaviour was used.
    Miss,
    /// The client was gone: the request was recorded and nothing was done for it.
    Unanswered,
}

/// How a request was answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerInfo {
    /// Source.
    pub source: ResponseSource,
    /// Name of the rule or recorded exchange used.
    pub rule: Option<String>,
}

/// Why a login failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    /// Unknown login name.
    UnknownUser,
    /// Wrong password for a known account.
    WrongPassword,
    /// Empty login name.
    EmptyUser,
    /// Integrated authentication rejected.
    IntegratedRejected,
    /// Integrated authentication unavailable.
    IntegratedUnavailable,
    /// Federated token rejected.
    FedAuthRejected,
    /// Federated authentication unavailable.
    FedAuthUnavailable,
    /// Database does not exist.
    UnknownDatabase,
    /// Protocol version not supported.
    UnsupportedVersion,
    /// Packet size refused.
    BadPacketSize,
    /// Account locked out.
    LockedOut,
    /// Empty password, which the server never accepts.
    EmptyPassword,
    /// The login asked for a new password, which the server does not allow.
    PasswordChangeRefused,
}

/// How the TLS layer went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TlsOutcome {
    /// TLS is up.
    Upgraded {
        /// Negotiated parameters.
        tls: TlsSummary,
        /// `strict` (before pre-login) or `prelogin` (carried in packets).
        stage: String,
    },
    /// TLS was dropped after the login record, as negotiated.
    LoginOnlyEnded,
    /// The handshake failed.
    Failed {
        /// Error from the upgrader.
        error: String,
    },
    /// The persona asked for TLS but no upgrader is configured.
    Unavailable,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client closed the connection.
    ClientClosed,
    /// A timeout expired.
    Timeout {
        /// `login`, `idle`, `session`, `write` or `tls`.
        state: String,
    },
    /// Too many bytes from the client.
    InputLimit,
    /// Too many messages.
    MessageLimit,
    /// A persona reaction closed the connection.
    PolicyClose,
    /// The login failed and the persona closes.
    LoginFailed,
    /// TLS failed or was unavailable.
    TlsFailed {
        /// Error.
        error: String,
    },
    /// The caller asked the engine to stop.
    Shutdown,
    /// A transport error.
    Io {
        /// Error text.
        error: String,
    },
    /// An internal rendering error (a persona or descriptor problem).
    Internal {
        /// Error text.
        error: String,
    },
}

/// Protocol anomalies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Packet framing violation (length, type change, size).
    Framing,
    /// Pre-login that does not parse.
    MalformedPrelogin,
    /// Pre-login parsed with irregularities.
    PreloginIrregular,
    /// Login record that does not parse.
    MalformedLogin,
    /// Login record parsed with irregularities.
    LoginIrregular,
    /// Packet type not expected in this state.
    UnexpectedPacket,
    /// The client asked the server to ignore a message.
    IgnoredMessage,
    /// A request that does not parse.
    MalformedRequest,
    /// RPC parameters that could not be decoded.
    UnparsedRpc,
    /// The transaction descriptor sent differs from the session's.
    TransactionDescriptorMismatch,
    /// Not TLS where strict mode requires it.
    StrictTlsExpected,
    /// A token exchange failed.
    TokenExchangeFailed,
    /// Unterminated string, identifier or comment in SQL text.
    UnterminatedSql,
    /// Login without pre-login.
    LoginWithoutPrelogin,
    /// Pre-7.0 login.
    LegacyLogin,
    /// A declared response could not be rendered.
    RenderFailure,
    /// A limit of the persona cut something short.
    LimitReached,
}

/// Summary of an RPC parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSummary {
    /// Name.
    pub name: String,
    /// Type code.
    pub type_code: u8,
    /// Rendered value (capped), `None` for NULL.
    pub value: Option<String>,
    /// Value length in bytes.
    pub len: usize,
}

/// Summary of one call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSummary {
    /// Procedure name.
    pub proc: String,
    /// Option flags.
    pub option_flags: u16,
    /// Parameters.
    pub params: Vec<ParamSummary>,
    /// All parameters decoded.
    pub complete: bool,
}

/// What was missed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum MissRequest {
    /// A SQL batch.
    Batch {
        /// Text (capped).
        text: String,
        /// Normalised text (capped).
        normalized: String,
        /// UTF-16LE text as sent (capped).
        #[serde(with = "crate::codec::hex_bytes")]
        raw: Vec<u8>,
    },
    /// An RPC call.
    Rpc {
        /// Procedure.
        proc: String,
        /// Statement parameter, if any (capped).
        statement: Option<String>,
        /// Normalised statement.
        normalized: Option<String>,
        /// Raw payload (capped).
        #[serde(with = "crate::codec::hex_bytes")]
        raw: Vec<u8>,
    },
    /// A transaction-manager request.
    TransactionManager {
        /// Request type.
        request_type: u16,
    },
    /// Bulk-load data.
    BulkLoad {
        /// Bytes.
        len: usize,
    },
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TdsEventKind {
    /// The engine took the connection.
    SessionStart {
        /// The connection was already TLS.
        tls: bool,
        /// Session identifier drawn.
        spid: u16,
    },
    /// Client pre-login (raw material for client fingerprints).
    PreLogin {
        /// Options in order with raw values.
        prelogin: Prelogin,
        /// Client version.
        version: Option<PreloginVersion>,
        /// Requested encryption.
        encryption: Option<u8>,
        /// Instance name.
        instance: Option<String>,
        /// Thread identifier.
        thread_id: Option<u32>,
        /// MARS.
        mars: Option<u8>,
        /// Federated authentication required.
        fed_auth_required: Option<u8>,
    },
    /// Encryption decided.
    EncryptionNegotiated {
        /// Client value.
        client: Option<u8>,
        /// Answer.
        answer: u8,
        /// What follows.
        mode: EncMode,
    },
    /// TLS layer.
    Tls(TlsOutcome),
    /// The client can no longer be answered: what follows was read from what it had sent,
    /// and is recorded, not answered or executed.
    Unanswered {
        /// Why.
        reason: EndReason,
    },
    /// The login record (passwords removed; they are in `credential` events).
    Login {
        /// Fields.
        login: Box<Login7>,
        /// The record with password bytes zeroed (capped).
        #[serde(with = "crate::codec::hex_bytes")]
        raw_redacted: Vec<u8>,
    },
    /// A credential and the policy's verdict.
    Credential {
        /// What was presented.
        credential: CapturedCredential,
        /// Verdict.
        decision: AuthDecision,
    },
    /// One leg of an integrated-authentication exchange.
    SspiLeg {
        /// Leg number from 1.
        leg: u32,
        /// Mechanism detected.
        mechanism: String,
        /// Client token (capped).
        #[serde(with = "crate::codec::hex_bytes")]
        client_token: Vec<u8>,
        /// Length of the server token sent back.
        server_token_len: usize,
    },
    /// Federated authentication request.
    FedAuth {
        /// Request.
        request: FedAuthRequest,
        /// Length of the token received.
        token_len: usize,
    },
    /// The outcome of the login.
    LoginResult {
        /// Accepted.
        accepted: bool,
        /// Principal.
        principal: Option<String>,
        /// Failure reason (true reason, not what the client saw).
        reason: Option<FailureReason>,
        /// State the product would log for the reason.
        logged_state: Option<u8>,
        /// Negotiated version.
        tds_version: u32,
        /// Negotiated packet size.
        packet_size: u32,
        /// Database after login.
        database: String,
    },
    /// A SQL batch.
    Batch {
        /// Text (capped).
        text: String,
        /// The text was longer than the cap.
        truncated: bool,
        /// Normalised text (capped).
        normalized: String,
        /// Bytes of text.
        raw_len: usize,
        /// `ALL_HEADERS`.
        headers: Option<AllHeaders>,
        /// Classification facts.
        facts: Vec<Fact>,
        /// How it was answered.
        answer: AnswerInfo,
        /// The message carried the reset-connection bit.
        reset_connection: bool,
    },
    /// A remote procedure call request.
    Rpc {
        /// Calls.
        calls: Vec<CallSummary>,
        /// Undecoded bytes.
        unparsed_len: usize,
        /// Classification facts.
        facts: Vec<Fact>,
        /// How it was answered.
        answer: AnswerInfo,
        /// The message carried the reset-connection bit.
        reset_connection: bool,
    },
    /// Nothing knew the request.
    Miss(MissRequest),
    /// The client cancelled.
    Attention,
    /// A transaction-manager request.
    TransactionManager {
        /// Request type.
        request_type: u16,
        /// How it was answered.
        answer: AnswerInfo,
    },
    /// A protocol anomaly.
    Anomaly {
        /// Kind.
        kind: AnomalyKind,
        /// Detail.
        detail: String,
    },
    /// The connection ended.
    SessionEnd {
        /// Why.
        #[serde(flatten)]
        reason: EndReason,
    },
}
