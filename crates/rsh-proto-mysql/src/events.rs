//! Typed telemetry emitted by the engine.

use rsh_base::{AuthDecision, CapturedCredential, TlsSummary};
use serde::{Deserialize, Serialize};

use crate::auth::RsaPadding;
use crate::classify::Classification;
use crate::codec::{BinParam, CodecError};
use crate::persona::Plugin;
use crate::responder::{QueryPath, SessionState};
use crate::upload::{UploadMeta, UploadOutcome};

/// The response a client sent with its handshake (or `COM_CHANGE_USER`) for a plugin the
/// server then switched away from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialResponse {
    /// What the client sent; the mechanism is the plugin it named.
    pub credential: CapturedCredential,
    /// For challenge-response captures: whether the response matched the honey password
    /// (`None`: no honey password known for the user).
    pub verified: Option<bool>,
    /// For clear-text captures: how the password travelled.
    pub path: Option<PasswordPath>,
}

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyEvent {
    /// Position of the event in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the connection was handed to the engine ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: MyEventKind,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client sent `COM_QUIT`.
    Quit,
    /// The client closed the connection.
    ClientClosed,
    /// Authentication failed or was refused.
    AuthFailed,
    /// A fatal error was sent.
    FatalError {
        /// Persona error key.
        error: String,
    },
    /// A message exceeded the payload limit.
    Oversized,
    /// A timeout fired.
    Timeout {
        /// `connect`, `wait`, `interactive`, `session`.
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
    /// A message failed to decode.
    Malformed {
        /// `handshake`, `auth`, `command`, `execute`, `compression`.
        phase: String,
        /// What was wrong.
        error: CodecError,
    },
    /// A message larger than the persona limit.
    Oversized {
        /// Declared length so far.
        length: u64,
    },
    /// A connection that had not logged in declared more than the shared budget for such
    /// connections had room for; it was refused like an oversized packet.
    PreAuthBudget {
        /// Declared length so far.
        length: u64,
        /// The budget's limit in bytes.
        limit: u64,
    },
    /// A packet sequence number other than the expected one.
    SequenceMismatch {
        /// Expected.
        expected: u8,
        /// Received.
        got: u8,
    },
    /// Bytes received after the SSL request that do not start a TLS handshake record.
    EarlyDataAfterSslRequest {
        /// Number of bytes.
        bytes: u64,
    },
    /// An SSL request although the greeting did not offer TLS.
    SslNotOffered,
    /// The authentication data did not have the shape the plugin expects.
    MalformedAuthResponse {
        /// Plugin.
        plugin: Plugin,
    },
    /// An RSA-encrypted password could not be decrypted with the persona key.
    RsaDecryptFailed {
        /// Ciphertext length.
        length: usize,
    },
    /// More authentication round trips than the limit.
    TooManyAuthRounds,
    /// More statements in one query than the engine examines.
    TooManyStatements {
        /// Statements found.
        count: usize,
    },
    /// The statement could not be tokenised completely (token limit or unterminated quote).
    PartialTokenisation,
    /// A recorded value could not be converted to the binary protocol.
    BinaryConversion {
        /// Column type code.
        type_code: u8,
    },
    /// The prepared-statement limit was reached.
    TooManyPrepared,
    /// A command byte the engine does not know.
    UnknownCommand {
        /// Command byte.
        code: u8,
    },
    /// A compressed frame was inconsistent.
    BadCompressedFrame,
    /// A cursor was requested on execution.
    CursorRequested {
        /// Flags byte.
        flags: u8,
    },
    /// A would-be replica asked for the binary log or registered itself (its password, if
    /// any, is reported as a credential).
    ReplicationCommand {
        /// `binlog_dump`, `binlog_dump_gtid` or `register_replica`.
        command: String,
        /// Server id the replica gives.
        server_id: u32,
        /// Flags (dumps).
        flags: u16,
        /// Binary log file asked for.
        file: Option<String>,
        /// Position asked for.
        position: Option<u64>,
        /// Bytes of the GTID set.
        gtid_bytes: Option<u32>,
        /// Host the replica reports.
        host: Option<String>,
        /// User the replica reports.
        user: Option<String>,
        /// Port the replica reports.
        port: Option<u16>,
    },
    /// A cursor could not be opened within `session.cursors` limits: the rows were sent at
    /// once, as for a statement without a cursor.
    CursorLimit {
        /// Cursors already open.
        open: usize,
        /// Bytes the open cursors hold.
        bytes: usize,
    },
    /// The handshake response after TLS carries other capability flags than the SSL
    /// request (the persona says which ones the engine used).
    TlsCapabilitiesDiffer {
        /// Flags of the SSL request.
        ssl_request: u32,
        /// Flags of the handshake response.
        response: u32,
    },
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

/// A connection attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribute {
    /// Name, lossy UTF-8.
    pub name: String,
    /// Value, lossy UTF-8.
    pub value: String,
}

/// How a statement was answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StatementOutcome {
    /// Answered by a responder; `source` names the exchange or session rule.
    Answered {
        /// Exchange id or rule.
        source: String,
        /// The answer ended with an error.
        error: bool,
    },
    /// No answer: the persona's miss behaviour was applied.
    Miss,
    /// Refused by the engine itself (local-infile requests).
    Refused {
        /// Persona error key.
        error: String,
    },
    /// Received and not run: the client was gone, or an earlier statement of the same query
    /// stopped it.
    NotRun,
}

/// Kind of a file request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRequestKind {
    /// `LOAD DATA LOCAL INFILE` / `LOAD XML LOCAL INFILE`: the server would ask the client
    /// for one of its files. Always refused.
    LocalInfile,
}

/// How the client's password reached the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordPath {
    /// In clear text over TLS.
    Tls,
    /// In clear text without TLS.
    Plain,
    /// RSA-encrypted with the persona key.
    Rsa {
        /// Padding that decrypted it.
        padding: RsaPadding,
    },
    /// Written in a statement (`IDENTIFIED BY`, `SET PASSWORD`, `…_PASSWORD=`): no login was
    /// attempted with it.
    Statement,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MyEventKind {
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
    /// The greeting was sent.
    Greeting {
        /// Connection id.
        connection_id: u32,
        /// Capabilities advertised.
        capabilities: u32,
        /// Scramble.
        scramble: Vec<u8>,
    },
    /// An SSL request.
    SslRequest {
        /// Client capabilities.
        capabilities: u32,
        /// Maximum packet size.
        max_packet: u32,
        /// Character set.
        charset: u8,
        /// The upgrade was attempted.
        accepted: bool,
    },
    /// TLS upgrade result.
    TlsUpgrade {
        /// Outcome.
        outcome: TlsOutcome,
    },
    /// The handshake response: raw material for a client fingerprint.
    ClientHello {
        /// Capabilities as sent.
        capabilities: u32,
        /// Names of the capabilities sent.
        capability_names: Vec<String>,
        /// Capabilities sent that the greeting did not advertise.
        unadvertised: u32,
        /// Maximum packet size.
        max_packet: u32,
        /// Character set.
        charset: u8,
        /// User.
        user: String,
        /// Database requested.
        database: Option<String>,
        /// Plugin the response was computed for.
        plugin: Option<String>,
        /// Connection attributes, in order.
        attributes: Vec<Attribute>,
        /// `_client_name`/`_client_version` (or `program_name`) when present.
        driver: Option<String>,
        /// Filler bytes were not all zero.
        filler_nonzero: bool,
        /// zstd level requested.
        zstd_level: Option<u8>,
        /// Unparsed bytes after the last field.
        trailing: usize,
        /// The payload as received, truncated.
        raw: Vec<u8>,
    },
    /// The plugin selected for the login.
    AuthPlugin {
        /// Plugin.
        plugin: Plugin,
        /// Index of the matching rule (`None`: no rule matched).
        rule: Option<usize>,
        /// Plugin the client used first.
        client_plugin: Option<String>,
        /// An authentication switch was sent.
        switched: bool,
    },
    /// The client asked for the RSA public key (answered with the persona key, if any).
    PublicKeyRequest {
        /// Plugin.
        plugin: Plugin,
        /// A key was sent.
        sent: bool,
    },
    /// An authentication attempt and its verdict.
    Credential {
        /// What was presented.
        credential: CapturedCredential,
        /// The verdict applied.
        decision: AuthDecision,
        /// For challenge-response captures: whether the response matched the honey password
        /// (`None`: no honey password known for the user).
        verified: Option<bool>,
        /// For clear-text captures: how the password travelled.
        path: Option<PasswordPath>,
        /// What the client had sent for another plugin before the server asked it to switch
        /// to the one that judged this attempt. One login is one `Credential` event: that
        /// first response is carried here. Absent: no switch, or the client sent nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial: Option<Box<InitialResponse>>,
    },
    /// Login completed.
    LoginComplete {
        /// Principal.
        principal: String,
        /// Database.
        database: Option<String>,
        /// Compressed protocol in use.
        compression: bool,
        /// Capabilities in effect (client ∧ server).
        capabilities: u32,
    },
    /// A command other than a statement.
    Command {
        /// Command name.
        command: String,
        /// Payload after the command byte, truncated.
        raw: Vec<u8>,
    },
    /// `COM_CHANGE_USER`.
    ChangeUser {
        /// New user.
        user: String,
        /// Database.
        database: Option<String>,
        /// Plugin.
        plugin: Option<String>,
        /// Attributes.
        attributes: Vec<Attribute>,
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
        /// Parameters (execution) or query attributes.
        params: Vec<BinParam>,
        /// Outcome.
        outcome: StatementOutcome,
    },
    /// A statement had no answer: material for a twin hand-off.
    Miss {
        /// Protocol path.
        path: QueryPath,
        /// Raw statement, truncated.
        raw: Vec<u8>,
        /// Normalised text.
        normalized: String,
        /// Normalised text with literals as `?`.
        normalized_literals: String,
        /// Parameters or query attributes.
        params: Vec<BinParam>,
        /// Session state at the miss, bounded: what the session wrote is outlined (tables
        /// without rows, files without contents), and user variables and prepared
        /// statements are cut off at 64 KiB each.
        session: Box<SessionState>,
    },
    /// A request involving a file of the client (recorded and refused; never acted upon).
    FileRequest {
        /// Kind.
        kind: FileRequestKind,
        /// Path as written.
        path: String,
    },
    /// A statement was prepared.
    Prepared {
        /// Statement id.
        statement_id: u32,
        /// Placeholders.
        params: usize,
        /// Result columns.
        columns: usize,
    },
    /// A system variable changed.
    VariableChanged {
        /// Canonical name.
        name: String,
        /// New value.
        value: String,
    },
    /// The current database changed.
    DatabaseChanged {
        /// New database.
        database: String,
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
