//! Typed telemetry emitted by the engine.

use std::net::SocketAddr;

use rsh_base::{AuthDecision, CapturedCredential, TlsSummary};
use serde::{Deserialize, Serialize};

use crate::fs::{FsError, WriteMode};
use crate::path::PathShape;
use crate::upload::UploadOutcome;

/// One event, numbered within the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtpEvent {
    /// Position of the event in the connection, from 0.
    pub seq: u64,
    /// Milliseconds since the connection was handed to the engine ([`rsh_base::Env`] clock).
    pub elapsed_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: FtpEventKind,
}

/// How a command line was terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEndingSeen {
    /// CR LF.
    Crlf,
    /// LF without CR.
    Lf,
}

/// Why the connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client sent QUIT.
    Quit,
    /// The client closed the control connection.
    ClientClosed,
    /// The idle timeout expired.
    IdleTimeout,
    /// Login was not completed in time.
    LoginTimeout,
    /// A write did not complete in time.
    WriteTimeout,
    /// The total connection time limit was reached.
    SessionLimit,
    /// The client sent more than the input limit.
    InputLimit,
    /// The failed-login limit was reached.
    LoginLimit,
    /// A persona reply with `close: true` was sent.
    PolicyClose,
    /// The control-connection TLS handshake failed.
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

/// Outcome of `AUTH` on the control connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TlsOutcome {
    /// TLS is up.
    Upgraded {
        /// Mechanism argument (`TLS`, `SSL`...).
        mechanism: String,
        /// Negotiated parameters.
        tls: TlsSummary,
        /// Plain-text bytes pipelined after `AUTH` that were discarded.
        discarded_bytes: u64,
        /// Plain-text bytes pipelined after `AUTH` that will be processed as TLS input.
        carried_bytes: u64,
    },
    /// The handshake failed; the connection is closed.
    Failed {
        /// Error from the upgrader.
        error: String,
    },
}

/// Protocol anomalies worth recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Command line ended by LF without CR.
    BareLfLineEnding,
    /// CR not followed by LF inside a line.
    BareCr,
    /// NUL byte in a command line.
    NulByte,
    /// Line longer than the persona limit.
    OverLongLine,
    /// Argument longer than `limits.argument_anomaly_len`.
    OversizedArgument,
    /// Telnet sequence on the control connection.
    TelnetSequence,
    /// A path argument with a traversal or encoding shape.
    PathTraversal,
    /// `PORT`/`EPRT` to an address other than the client's own (FTP bounce).
    BounceAttempt,
    /// `PORT`/`EPRT` to a port below 1024.
    PrivilegedPort,
    /// A data connection came from another address than the control connection.
    DataPeerMismatch,
    /// Plain-text bytes pipelined after `AUTH`.
    AuthTlsInjection,
    /// Something else than a TLS record where the hello after `AUTH` was due.
    NotTlsAfterAuth,
    /// Connection closed in the middle of a line.
    UnterminatedLine,
    /// Verb with bytes outside printable ASCII.
    BinaryVerb,
    /// Malformed `PORT`/`EPRT`/`EPSV` argument.
    BadAddressArgument,
    /// The client closed the control connection while the server waited for its data
    /// connection. The wait goes on, as on the imitated servers.
    LeftAwaitingData,
}

/// Passive or active data connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataDirection {
    /// The client connected to a listener.
    Passive,
    /// The engine asked the provider to connect out.
    Active,
}

/// What happened when a data connection was needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataOutcome {
    /// Established.
    Established,
    /// Another address connected (and was dropped).
    BadPeer,
    /// Nothing within the timeout.
    Timeout,
    /// Refused by the provider.
    Refused,
    /// Failed (provider error or TLS handshake failure).
    Failed,
}

/// Filesystem changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsOp {
    /// `MKD`.
    Mkdir,
    /// `RMD`.
    Rmdir,
    /// `DELE`.
    Delete,
    /// `RNFR` + `RNTO`.
    Rename,
    /// `SITE CHMOD`; `to` holds the new mode in octal.
    Chmod,
    /// `SITE CPFR` + `SITE CPTO`; `to` is the copy.
    Copy,
    /// A file's time set by the client (`MDTM` with a time, `MFMT`, `SITE UTIME`); `to` is
    /// the new time in Unix seconds.
    SetTime,
    /// `SITE CHGRP`; `to` holds the group asked for.
    ChangeGroup,
    /// `SITE SYMLINK`; `path` is the link, `to` what it points at.
    Symlink,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FtpEventKind {
    /// The engine took the connection.
    SessionStart {
        /// The connection was already TLS (implicit FTPS).
        tls: bool,
    },
    /// One command line and the reply codes it produced.
    Command {
        /// Upper-case verb (after alias resolution), or empty for an empty line.
        verb: String,
        /// Raw line without terminator, Telnet sequences included (truncated for over-long
        /// lines). For PASS the argument is removed (it is in the credential event).
        raw: Vec<u8>,
        /// Whether `raw` had the PASS argument removed.
        redacted: bool,
        /// Line terminator.
        line_ending: LineEndingSeen,
        /// Codes of the replies sent while handling the command, in order.
        replies: Vec<u16>,
        /// `false`: the line was received and the server did not act on it, so nothing was
        /// answered or executed. It was sent by a client that was gone, or lay behind the end
        /// of the session, or was discarded by the persona's read discipline.
        served: bool,
    },
    /// A login attempt and its verdict.
    Credential {
        /// What was presented (`mechanism` is `password` or `anonymous`).
        credential: CapturedCredential,
        /// The USER argument exactly as sent.
        username_raw: Vec<u8>,
        /// The verdict applied.
        decision: AuthDecision,
        /// `false`: the line carrying the password was not served (see `Command::served`).
        /// The policy was not asked and `decision` is `Reject`.
        served: bool,
    },
    /// A login succeeded.
    Login {
        /// Principal.
        principal: String,
        /// Anonymous login.
        anonymous: bool,
        /// Jail root and home in the filesystem.
        root: String,
    },
    /// `AUTH` outcome.
    Tls(TlsOutcome),
    /// A passive listener was opened.
    PassiveOpened {
        /// `PASV` or `EPSV`.
        verb: String,
        /// Where the caller's listener is bound.
        listener: SocketAddr,
        /// Address and port announced to the client.
        announced: SocketAddr,
    },
    /// `PORT`/`EPRT`: an address of the attacker's choosing (often their infrastructure).
    ActiveTarget {
        /// `PORT` or `EPRT`.
        verb: String,
        /// The target.
        target: SocketAddr,
        /// The target is not the client's address.
        foreign: bool,
        /// The target port is below 1024.
        privileged: bool,
        /// The command was accepted.
        accepted: bool,
    },
    /// A data connection attempt.
    DataConnection {
        /// Passive or active.
        direction: DataDirection,
        /// Remote address, when known.
        peer: Option<SocketAddr>,
        /// Result.
        outcome: DataOutcome,
        /// TLS was negotiated on it.
        tls: bool,
    },
    /// A listing was sent (`LIST`, `NLST`, `MLSD`, `MLST`, `STAT <path>`).
    Listing {
        /// Verb.
        verb: String,
        /// Listed path.
        path: String,
        /// Entries sent.
        entries: u32,
        /// Bytes sent.
        bytes: u64,
    },
    /// A file was read.
    Download {
        /// Full path.
        path: String,
        /// Restart offset.
        offset: u64,
        /// File size.
        size: u64,
        /// Bytes read from the file (before ASCII conversion).
        bytes: u64,
        /// SHA-256 of the bytes read, lower-case hex.
        sha256: String,
        /// Sent in TYPE A.
        ascii: bool,
        /// The whole remainder was sent.
        complete: bool,
    },
    /// A file was uploaded.
    Upload {
        /// Full path.
        path: String,
        /// The name argument exactly as sent.
        name_raw: Vec<u8>,
        /// STOR, APPE or STOU.
        mode: WriteMode,
        /// Restart offset.
        offset: u64,
        /// Size, stored bytes, hash.
        outcome: UploadOutcome,
        /// The upload sink accepted it.
        stored_in_sink: bool,
        /// The filesystem overlay accepted it.
        stored_in_fs: bool,
    },
    /// A filesystem change was attempted.
    FsChange {
        /// Operation.
        op: FsOp,
        /// Path.
        path: String,
        /// Rename target.
        to: Option<String>,
        /// Error, if it failed.
        error: Option<FsError>,
    },
    /// A protocol anomaly.
    Anomaly {
        /// Kind.
        kind: AnomalyKind,
        /// Detail.
        detail: String,
        /// Offending bytes (capped), when relevant.
        raw: Option<Vec<u8>>,
        /// Path shapes, for `path_traversal`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        shapes: Vec<PathShape>,
    },
    /// The connection ended.
    SessionEnd(EndReason),
}
