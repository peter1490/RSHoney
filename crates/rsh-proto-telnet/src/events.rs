//! Typed telemetry emitted by the engine, and the connection summary.

use rsh_base::{AuthDecision, CapturedCredential};
use serde::{Deserialize, Serialize};

use crate::option::{TelnetOption, Verb};
use crate::subneg::{EnvVar, SubnegInfo};

/// Hex (de)serialisation of byte strings in events.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialises as lower-case hex.
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    /// Deserialises from hex.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

/// Hex (de)serialisation of optional byte strings.
pub mod hex_bytes_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialises as lower-case hex or null.
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }

    /// Deserialises from hex or null.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| hex::decode(s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelnetEvent {
    /// Position of the event in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the connection was handed to the engine ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: TelnetEventKind,
}

/// Where the connection was when something happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The persona's opening negotiation, before the banner.
    Opening,
    /// The login prompts.
    Login,
    /// After login, with the backend running.
    Session,
}

/// Direction of a negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// From the server.
    Sent,
    /// From the client.
    Received,
}

/// An in-band Telnet command (`IAC x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InbandCommand {
    /// `NOP`.
    Nop,
    /// `DM` (the data mark of a synch).
    DataMark,
    /// `BRK`.
    Break,
    /// `IP`.
    InterruptProcess,
    /// `AO`.
    AbortOutput,
    /// `AYT`.
    AreYouThere,
    /// `EC`.
    EraseCharacter,
    /// `EL`.
    EraseLine,
    /// `GA`.
    GoAhead,
    /// `EOR`.
    EndOfRecord,
    /// `ABORT`.
    Abort,
    /// `SUSP`.
    Suspend,
    /// `EOF`.
    EndOfFile,
    /// `SE` outside a subnegotiation, or an unassigned code.
    Other(u8),
}

impl InbandCommand {
    /// From the byte after `IAC`.
    pub fn from_byte(b: u8) -> Self {
        use crate::option as o;
        match b {
            o::NOP => Self::Nop,
            o::DM => Self::DataMark,
            o::BRK => Self::Break,
            o::IP => Self::InterruptProcess,
            o::AO => Self::AbortOutput,
            o::AYT => Self::AreYouThere,
            o::EC => Self::EraseCharacter,
            o::EL => Self::EraseLine,
            o::GA => Self::GoAhead,
            o::EOR => Self::EndOfRecord,
            o::ABORT => Self::Abort,
            o::SUSP => Self::Suspend,
            o::XEOF => Self::EndOfFile,
            other => Self::Other(other),
        }
    }
}

/// How a line ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnd {
    /// CR LF.
    Crlf,
    /// CR NUL.
    CrNul,
    /// A bare LF.
    Lf,
    /// A bare CR.
    Cr,
    /// The connection ended mid-line.
    Unterminated,
}

/// What became of an over-long line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineFate {
    /// Used as typed.
    Used,
    /// Cut at the limit, then used.
    Truncated,
    /// Thrown away.
    Discarded,
}

/// Kinds of protocol anomaly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// A subnegotiation exceeded `limits.subneg_max` (excess dropped).
    SubnegTooLong,
    /// A subnegotiation ended with `IAC x` instead of `IAC SE`.
    MalformedSubneg,
    /// The connection ended inside a subnegotiation.
    UnterminatedSubneg,
    /// A subnegotiation for an option that was not enabled.
    UnsolicitedSubneg,
    /// Negotiation beyond the per-option or total limit (ignored).
    NegotiationLoop,
    /// An answer the RFC 1143 state machine did not expect.
    ProtocolViolation,
    /// A line longer than `limits.line_max`.
    OverLongLine,
    /// Control bytes or invalid UTF-8 in a line.
    BinaryInput,
    /// An environment value starting with `-` (argument injection into `login`).
    EnvInjection,
    /// Input beyond a byte limit.
    InputLimit,
}

/// Why a backend ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "exit", rename_all = "snake_case")]
pub enum BackendExitReason {
    /// The backend closed the session normally.
    Closed,
    /// The backend refused the session.
    Refused,
    /// The backend failed.
    Error {
        /// Description.
        message: String,
    },
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client closed the connection.
    ClientClosed,
    /// Too many failed logins.
    LoginLimit,
    /// Login was not completed in time.
    LoginTimeout,
    /// No input during login for `timeouts.idle_secs`.
    IdleTimeout,
    /// No input in the session for `timeouts.session_idle_secs`.
    SessionIdleTimeout,
    /// The total connection time limit was reached.
    SessionLimit,
    /// The client sent more than `limits.max_input_bytes`.
    InputLimit,
    /// An over-long line with `over_long: disconnect`.
    OverLongLine,
    /// An interrupt during login with `interrupt_at_login: disconnect`.
    Interrupted,
    /// The backend ended.
    BackendExit(BackendExitReason),
    /// A write did not complete in time.
    WriteTimeout,
    /// The caller asked the engine to stop.
    Shutdown,
    /// A read or write failed.
    IoError {
        /// Description.
        message: String,
    },
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TelnetEventKind {
    /// The engine took the connection.
    SessionStart {
        /// The persona's host name.
        hostname: String,
    },
    /// A `WILL`/`WONT`/`DO`/`DONT`.
    Negotiation {
        /// Who sent it.
        direction: Direction,
        /// Verb.
        verb: Verb,
        /// Option.
        option: TelnetOption,
        /// Stage.
        stage: Stage,
    },
    /// A subnegotiation from the client.
    Subnegotiation {
        /// Option.
        option: TelnetOption,
        /// Payload as received (unescaped, at most `limits.subneg_max` bytes).
        #[serde(with = "hex_bytes")]
        raw: Vec<u8>,
        /// Parsed content.
        info: SubnegInfo,
        /// Payload bytes beyond the limit.
        dropped: usize,
        /// Ended by `IAC x` instead of `IAC SE`.
        malformed: bool,
        /// The option had been enabled for the client.
        enabled: bool,
    },
    /// An in-band command from the client.
    Command {
        /// Command.
        command: InbandCommand,
        /// Stage.
        stage: Stage,
    },
    /// From here on, what the client had sent is recorded and not served: nothing more is
    /// written to it and nothing is run for it. A password is still judged by the policy
    /// where the login dialogue was still being played (a client that left), and is reported
    /// as rejected, without asking, behind the end of the dialogue.
    Unanswered {
        /// Why: the failed write or the close that ends the connection, or the server's own
        /// end of the dialogue.
        reason: EndReason,
    },
    /// A line typed by the client.
    Line {
        /// Stage.
        stage: Stage,
        /// Login step index, during login.
        step: Option<usize>,
        /// Bytes as received for this line, including editing keys and the terminator (at most
        /// twice `limits.line_max`). Empty when redacted.
        #[serde(with = "hex_bytes")]
        raw: Vec<u8>,
        /// Raw bytes not kept.
        raw_dropped: usize,
        /// The line after editing. Empty when redacted.
        #[serde(with = "hex_bytes")]
        edited: Vec<u8>,
        /// A password line: the secret is in the `credential` event only.
        redacted: bool,
        /// Terminator.
        end: LineEnd,
        /// Over-long handling.
        fate: LineFate,
        /// Bytes typed (including editing keys).
        keystrokes: u32,
        /// Number of separate arrivals (reads) that carried this line.
        arrivals: u32,
        /// Milliseconds between consecutive arrivals (at most `limits.max_keystroke_gaps`).
        gaps_ms: Vec<u32>,
        /// Milliseconds from the first byte to the terminator.
        duration_ms: u64,
    },
    /// A credential captured at a password step.
    Credential {
        /// Login step index.
        step: usize,
        /// The credential (`mechanism` from the step, default `password`).
        credential: CapturedCredential,
        /// The user name bytes as typed (after editing).
        #[serde(with = "hex_bytes_opt")]
        username_raw: Option<Vec<u8>>,
        /// The policy's verdict.
        decision: AuthDecision,
        /// Failed attempts before this one.
        attempt: u32,
    },
    /// Login completed.
    Login {
        /// Principal the session runs as.
        principal: String,
        /// The user name entered, if any.
        username: Option<String>,
    },
    /// The backend ended.
    BackendExit {
        /// Why.
        reason: BackendExitReason,
        /// Bytes the backend produced.
        bytes_out: u64,
        /// Data bytes handed to the backend.
        bytes_in: u64,
    },
    /// A protocol anomaly.
    Anomaly {
        /// Kind.
        kind: AnomalyKind,
        /// Human-readable detail.
        detail: String,
        /// Offending bytes (bounded).
        #[serde(with = "hex_bytes")]
        raw: Vec<u8>,
    },
    /// The connection ended.
    SessionEnd {
        /// Why.
        reason: EndReason,
    },
    /// A `START_TLS` handshake ran.
    StartTls {
        /// Whether it completed.
        ok: bool,
        /// Negotiated parameters.
        tls: Option<rsh_base::TlsSummary>,
        /// Why it failed.
        error: Option<String>,
        /// Stage it happened in.
        stage: Stage,
    },
    /// A subnegotiation the engine answered (`charset`, `linemode`, `subneg_replies`).
    SubnegAnswered {
        /// Option.
        option: TelnetOption,
        /// The payload sent (unescaped).
        #[serde(with = "hex_bytes")]
        payload: Vec<u8>,
    },
}

/// One negotiation received from the client, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Negotiated {
    /// Verb.
    pub verb: Verb,
    /// Option.
    pub option: TelnetOption,
}

/// Window size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSize {
    /// Columns.
    pub cols: u16,
    /// Rows.
    pub rows: u16,
}

/// Most negotiations kept in the fingerprint.
pub const FP_MAX_NEGOTIATIONS: usize = 64;
/// Most terminal types kept.
pub const FP_MAX_TTYPES: usize = 8;
/// Most environment entries kept.
pub const FP_MAX_ENV: usize = 32;

/// Raw material for a client fingerprint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFingerprint {
    /// Negotiations received, in order (at most [`FP_MAX_NEGOTIATIONS`]).
    pub negotiation: Vec<Negotiated>,
    /// Options the client subnegotiated, in order of first appearance.
    pub subnegotiated: Vec<TelnetOption>,
    /// Terminal types announced, in order (at most [`FP_MAX_TTYPES`]).
    pub terminal_types: Vec<String>,
    /// Last window size.
    pub window: Option<WindowSize>,
    /// Terminal speed text.
    pub terminal_speed: Option<String>,
    /// X display location text.
    pub x_display: Option<String>,
    /// Environment entries (at most [`FP_MAX_ENV`]).
    pub environment: Vec<EnvVar>,
    /// Milliseconds before the client's first byte.
    pub first_input_ms: Option<u64>,
    /// The client sent data before any negotiation.
    pub data_before_negotiation: bool,
}

impl ClientFingerprint {
    /// Compact form of the negotiation sequence, e.g. `WILL ttype,WILL naws,DO echo`.
    pub fn negotiation_signature(&self) -> String {
        self.negotiation
            .iter()
            .map(|n| {
                let v = match n.verb {
                    Verb::Will => "WILL",
                    Verb::Wont => "WONT",
                    Verb::Do => "DO",
                    Verb::Dont => "DONT",
                };
                format!("{v} {}", n.option)
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// What the engine returns when the connection ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelnetSummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// Client fingerprint material.
    pub fingerprint: ClientFingerprint,
    /// Last user name entered.
    pub username: Option<String>,
    /// Principal, when login succeeded.
    pub principal: Option<String>,
    /// Credentials captured.
    pub credentials: u32,
    /// Rejected passwords.
    pub failed_attempts: u32,
    /// Lines typed (all, including those beyond the event limit).
    pub lines: u32,
    /// In-band commands received.
    pub commands: u32,
    /// Anomalies (all, including those beyond the event limit).
    pub anomalies: u32,
    /// Bytes read from the client.
    pub bytes_in: u64,
    /// Bytes written to the client.
    pub bytes_out: u64,
    /// Bytes produced by the backend.
    pub backend_bytes_out: u64,
    /// Data bytes handed to the backend.
    pub backend_bytes_in: u64,
    /// Duration in milliseconds ([`rsh_base::Env`] clock).
    pub duration_ms: u64,
}
