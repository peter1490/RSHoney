//! Typed telemetry emitted by the engine.

use rsh_base::{AuthDecision, CapturedCredential, TlsSummary};
use serde::{Deserialize, Serialize};

use crate::policy::RecipientDecision;
use crate::sink::{Envelope, MailParam};

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpEvent {
    /// Position of the event in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the connection was handed to the engine ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: SmtpEventKind,
}

/// How a command line was terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEndingSeen {
    /// CR LF.
    Crlf,
    /// LF without CR.
    Lf,
    /// Not terminated: the line was cut at `limits.command_line_split` and goes on.
    None,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client sent QUIT.
    Quit,
    /// The client closed the connection.
    ClientClosed,
    /// An idle timeout expired.
    Timeout {
        /// `command`, `data`, `auth`, `tls` or `write`.
        state: String,
    },
    /// The total connection time limit was reached.
    SessionLimit,
    /// The client sent more than the input limit.
    InputLimit,
    /// The error limit was reached.
    ErrorLimit,
    /// A persona reply with `close: true` was sent.
    PolicyClose,
    /// The STARTTLS handshake failed.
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

/// Outcome of a STARTTLS command that reached the handshake or was refused for injection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StartTlsOutcome {
    /// TLS is up.
    Upgraded {
        /// Negotiated parameters.
        tls: TlsSummary,
        /// Plain-text bytes pipelined after STARTTLS that were discarded.
        discarded_bytes: u64,
        /// Plain-text bytes pipelined after STARTTLS that will be processed as TLS input.
        carried_bytes: u64,
    },
    /// The handshake failed; the connection is closed.
    Failed {
        /// Error from the upgrader.
        error: String,
    },
    /// The persona refused STARTTLS because input was pipelined after it.
    Refused,
}

/// Protocol anomalies worth recording for client fingerprinting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Input before the banner.
    EarlyTalker,
    /// Input pipelined without permission or after a group-ending command.
    PipeliningViolation,
    /// Command line ended by LF without CR.
    BareLfLineEnding,
    /// LF without CR inside a line or inside message data.
    BareLf,
    /// CR not followed by LF.
    BareCr,
    /// NUL byte in a command line.
    NulByte,
    /// Line longer than the persona limit.
    OverLongLine,
    /// Bytes pipelined after STARTTLS.
    StartTlsInjection,
    /// What followed the `220` of STARTTLS does not start a TLS record.
    InvalidTlsHello,
    /// A dot line ended by a non-CRLF sequence inside message data (SMTP smuggling probe).
    NonStandardDataTerminator,
    /// 8-bit bytes in DATA without `BODY=8BITMIME`.
    EightBitWithoutBody,
    /// Connection closed in the middle of a line.
    UnterminatedLine,
    /// Connection closed or failed in the middle of message data.
    DataInterrupted,
    /// SASL payload not decodable or not of the mechanism's shape.
    MalformedSasl,
    /// The token exchange rejected a token.
    TokenExchangeFailed,
    /// A HELO/EHLO name breaking the persona's validation rules.
    InvalidHeloName,
    /// A line refused before parsing: HTTP verb or mail header sent as a command.
    ForbiddenCommand,
    /// A command line that is not valid UTF-8.
    InvalidUtf8,
    /// XCLIENT: the client claims to be a proxy and overrides client attributes.
    XclientAttempt,
    /// XFORWARD: the client claims to forward another client's attributes.
    XforwardAttempt,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SmtpEventKind {
    /// The engine took the connection.
    SessionStart {
        /// The connection was already TLS (implicit-TLS port).
        tls: bool,
    },
    /// HELO or EHLO with its argument: the client's self-declared identity.
    ClientGreeting {
        /// `HELO` or `EHLO`.
        verb: String,
        /// The argument, lossily decoded.
        name: String,
        /// The raw line without terminator.
        raw: Vec<u8>,
    },
    /// One command line and the reply codes it produced.
    Command {
        /// Upper-case verb, or empty for an empty line.
        verb: String,
        /// Raw line without terminator (truncated for over-long lines). For AUTH, the
        /// initial response is removed (it is reported as a credential instead), and the
        /// later pieces of a cut AUTH line are empty.
        raw: Vec<u8>,
        /// Whether `raw` had an AUTH argument removed.
        redacted: bool,
        /// Line terminator.
        line_ending: LineEndingSeen,
        /// Codes of the replies sent while handling the command, in order.
        replies: Vec<u16>,
    },
    /// The client used an ESMTP extension.
    CapabilityUsed {
        /// Extension keyword (`PIPELINING`, `SIZE`, `8BITMIME`, `SMTPUTF8`, `CHUNKING`,
        /// `STARTTLS`, `AUTH`, `DSN`, `ETRN`, `XCLIENT`, `XFORWARD`). For `DSN` the detail
        /// carries the DSN parameters of the command (`RET=HDRS ENVID=x`, `NOTIFY=… ORCPT=…`);
        /// for `ETRN` the domain.
        capability: String,
        /// Detail such as the mechanism or the BODY value.
        detail: Option<String>,
    },
    /// An authentication attempt and its verdict.
    Credential {
        /// What was presented.
        credential: CapturedCredential,
        /// PLAIN authorisation identity, if any.
        authzid: Option<String>,
        /// The verdict applied.
        decision: AuthDecision,
    },
    /// The client cancelled AUTH or the exchange stopped before a credential was complete.
    AuthAborted {
        /// Upper-case mechanism.
        mechanism: String,
        /// User name received before the abort, if any.
        username: Option<String>,
    },
    /// MAIL FROM parsed.
    MailFrom {
        /// Reverse path without brackets (empty for the null sender).
        address: String,
        /// ESMTP parameters.
        params: Vec<MailParam>,
        /// Whether the sender was accepted.
        accepted: bool,
    },
    /// RCPT TO parsed.
    RcptTo {
        /// Forward path without brackets.
        address: String,
        /// The recipient policy's verdict, when it was asked.
        decision: Option<RecipientDecision>,
        /// Whether the recipient was accepted.
        accepted: bool,
    },
    /// A message transfer ended (accepted, rejected or interrupted).
    Message {
        /// The envelope.
        envelope: Envelope,
        /// Message size in bytes after dot-unstuffing.
        size: u64,
        /// Bytes handed to the sink (`size` capped at the limit).
        stored: u64,
        /// SHA-256 of the stored bytes, lower-case hex.
        sha256: String,
        /// The message passed the size limit.
        truncated: bool,
        /// The end of the message was received.
        complete: bool,
        /// The message was accepted (2xx).
        accepted: bool,
        /// Queue identifier given to the client.
        queue_id: Option<String>,
    },
    /// STARTTLS outcome.
    StartTls(StartTlsOutcome),
    /// A protocol anomaly.
    Anomaly {
        /// Kind.
        kind: AnomalyKind,
        /// Human-readable detail.
        detail: String,
        /// Offending bytes (capped), when relevant.
        raw: Option<Vec<u8>>,
    },
    /// The error limit was reached.
    ErrorLimitReached {
        /// Errors counted.
        errors: u32,
    },
    /// The connection ended.
    SessionEnd(EndReason),
}
