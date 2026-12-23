//! Typed telemetry emitted through [`crate::SshHandler::event`].

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use serde::{Deserialize, Serialize};

use crate::algorithms::{KexInit, Negotiated};
use crate::userkey::SignatureCheck;

/// Who ended the connection, and how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndReason {
    /// The client sent SSH_MSG_DISCONNECT.
    ClientDisconnect {
        /// Reason code.
        code: u32,
        /// Description (lossy UTF-8).
        description: String,
    },
    /// The client closed the TCP stream.
    ClientClosed,
    /// The server sent SSH_MSG_DISCONNECT (persona reaction).
    ServerDisconnect {
        /// Reason code.
        code: u32,
        /// Description as sent.
        description: String,
    },
    /// The server closed without a disconnect message (persona reaction).
    ServerClosed {
        /// Why.
        reason: String,
    },
    /// An I/O error on the stream.
    Io {
        /// The error text.
        error: String,
    },
}

/// Class of protocol anomaly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Client line not an SSH identification.
    BadIdentification,
    /// Unsupported protocol version.
    UnsupportedVersion,
    /// Identification line too long or too many pre-identification lines.
    IdentificationTooLong,
    /// Bad packet length.
    BadPacketLength,
    /// Bad padding length.
    BadPadding,
    /// MAC or AEAD failure.
    MacError,
    /// No common algorithm.
    NoCommonAlgorithm,
    /// Negotiated an algorithm the engine cannot run.
    UnimplementedAlgorithm,
    /// Invalid key-exchange value.
    BadKexValue,
    /// Unexpected message during key exchange.
    KexUnexpectedMessage,
    /// Strict key-exchange violation.
    StrictKex,
    /// Valid message at the wrong time.
    UnexpectedMessage,
    /// Unknown message number.
    UnknownMessage,
    /// Unparseable message.
    MalformedMessage,
    /// Unknown service.
    UnknownService,
    /// Window or packet-size violation.
    WindowExceeded,
    /// Unknown channel.
    UnknownChannel,
    /// Decompression failure.
    CompressionError,
    /// Resource limit reached.
    ResourceLimit,
    /// Identification timeout.
    IdentificationTimeout,
    /// Login grace time expired.
    LoginGraceTimeout,
    /// Idle timeout.
    IdleTimeout,
    /// Keep-alive probes unanswered.
    KeepAliveTimeout,
    /// Authentication attempts exhausted.
    MaxAuthAttempts,
    /// User name or service changed between authentication requests.
    UserChange,
}

/// What a `hostbased` request says about the machine the client claims to come from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostbasedClient {
    /// Client host name as sent (lossy).
    pub host_name: String,
    /// User name on that host (lossy).
    pub user_name: String,
}

/// What a `gssapi-with-mic` request offers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GssapiOffer {
    /// Mechanism object identifiers, DER encoded as sent.
    pub mechanisms: Vec<Vec<u8>>,
    /// The first context token, when the exchange got that far.
    pub token: Vec<u8>,
}

/// Authentication method family of an attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthAttempt {
    /// 1-based index of this USERAUTH_REQUEST on the connection.
    pub index: u32,
    /// Method name as sent.
    pub method: String,
    /// Service name as sent.
    pub service: String,
    /// What was captured (the rsh-base form).
    pub credential: CapturedCredential,
    /// The policy's verdict.
    pub policy_decision: AuthDecision,
    /// Whether the attempt succeeded on the wire (policy verdict combined with the persona:
    /// method offered, key algorithm accepted, signature valid).
    pub accepted: bool,
    /// Public key: whether the request carried a signature.
    pub with_signature: Option<bool>,
    /// Public key: signature check result.
    pub signature: Option<SignatureCheck>,
    /// Password change requests: the new password (lossy).
    pub new_password: Option<String>,
    /// Password change requests: the new password with its bytes as sent
    /// (`plaintext_bytes` when they are not UTF-8).
    #[serde(default)]
    pub new_secret: Option<CapturedSecret>,
    /// Keyboard-interactive: all responses (lossy).
    pub responses: Vec<String>,
    /// Public key: the certificate, when the key is one.
    #[serde(default)]
    pub certificate: Option<crate::userkey::Certificate>,
    /// Public key: what a security key reported with its signature.
    #[serde(default)]
    pub security_key: Option<crate::userkey::SecurityKeySignature>,
    /// Host-based: the client's claim; the host key is in `credential` and the check of its
    /// signature in `signature`. Such an attempt is never accepted.
    #[serde(default)]
    pub hostbased: Option<HostbasedClient>,
    /// GSSAPI: the mechanisms offered and the token sent. Never accepted: the engine holds
    /// no key to verify it with.
    #[serde(default)]
    pub gssapi: Option<GssapiOffer>,
}

/// Direction of channel data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataStream {
    /// Client → server (stdin).
    Stdin,
    /// Server → client, stdout.
    Stdout,
    /// Server → client, stderr.
    Stderr,
}

/// Something worth recording.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SshEvent {
    /// The client identification line and anything it sent before it.
    ClientIdentification {
        /// The line without terminator, raw.
        raw: Vec<u8>,
        /// Lossy text form.
        text: String,
        /// Protocol version part (`2.0`).
        proto_version: String,
        /// Software version part.
        software_version: String,
        /// Comments after the first space, if any.
        comments: Option<String>,
        /// Lines received before the identification line, raw.
        pre_lines: Vec<Vec<u8>>,
        /// Whether the line ended with `\r\n` (else a bare `\n`).
        crlf: bool,
    },
    /// The client's KEXINIT: raw payload and parsed lists (HASSH material).
    ClientKexInit {
        /// The payload, message number included, exactly as received.
        raw: Vec<u8>,
        /// Parsed form.
        parsed: KexInit,
        /// HASSH input string.
        hassh_algorithms: String,
        /// HASSH (MD5 of the input string).
        hassh: String,
        /// Whether this KEXINIT started a re-key.
        rekey: bool,
        /// Bytes after the KEXINIT fields.
        trailing_bytes: bool,
    },
    /// Algorithms negotiated for a key exchange.
    Negotiated {
        /// The algorithms.
        algorithms: Negotiated,
        /// Whether strict key exchange is in force.
        strict_kex: bool,
        /// Whether the client asked for EXT_INFO.
        client_ext_info: bool,
        /// Whether this is a re-key.
        rekey: bool,
    },
    /// A key exchange finished (new keys in both directions).
    KexComplete {
        /// 1-based count of key exchanges on this connection.
        count: u32,
    },
    /// EXT_INFO sent by the client.
    ClientExtInfo {
        /// Extension name/value pairs (lossy).
        extensions: Vec<(String, String)>,
    },
    /// SERVICE_REQUEST.
    ServiceRequest {
        /// Service name (lossy).
        service: String,
    },
    /// One authentication attempt.
    Auth(Box<AuthAttempt>),
    /// Authentication succeeded.
    AuthSuccess {
        /// User name sent by the client.
        username: String,
        /// Principal chosen by the policy.
        principal: String,
        /// Method that succeeded.
        method: String,
    },
    /// CHANNEL_OPEN of any type.
    ChannelOpen {
        /// Channel type.
        channel_type: String,
        /// The client's channel number.
        client_channel: u32,
        /// Our channel number if accepted.
        server_channel: Option<u32>,
        /// Initial window offered by the client.
        window: u32,
        /// Maximum packet size offered by the client.
        max_packet: u32,
        /// Refusal code if refused.
        refused: Option<u32>,
        /// The path a `direct-streamlocal@openssh.com` open names (lossy): its target is
        /// reported nowhere else.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket_path: Option<String>,
    },
    /// Local forwarding attempt (`direct-tcpip`). Nothing is connected.
    DirectTcpip {
        /// Requested host (lossy).
        host: String,
        /// Requested port.
        port: u32,
        /// Claimed originator address (lossy).
        originator: String,
        /// Claimed originator port.
        originator_port: u32,
        /// Whether the persona confirmed the channel.
        accepted: bool,
    },
    /// Data the client sent into a forwarding channel (truncated to the capture limit).
    ForwardData {
        /// Our channel number.
        channel: u32,
        /// The bytes.
        data: Vec<u8>,
    },
    /// Remote forwarding request (`tcpip-forward` / `cancel-tcpip-forward`). Nothing is bound.
    RemoteForward {
        /// Request name.
        request: String,
        /// Bind address (lossy).
        address: String,
        /// Bind port.
        port: u32,
        /// Whether success was replied.
        accepted: bool,
    },
    /// A global request.
    GlobalRequest {
        /// Request name.
        name: String,
        /// Whether a reply was wanted.
        want_reply: bool,
        /// Request-specific data, raw.
        data: Vec<u8>,
    },
    /// A channel request of any type.
    ChannelRequest {
        /// Our channel number.
        channel: u32,
        /// Request type.
        request: String,
        /// Whether a reply was wanted.
        want_reply: bool,
        /// Whether success was (or would have been) replied.
        success: bool,
    },
    /// `pty-req`.
    PtyRequest {
        /// Our channel number.
        channel: u32,
        /// TERM value (lossy).
        term: String,
        /// Columns.
        cols: u32,
        /// Rows.
        rows: u32,
        /// Width in pixels.
        width_px: u32,
        /// Height in pixels.
        height_px: u32,
        /// Encoded terminal modes, raw.
        modes: Vec<u8>,
    },
    /// `env`.
    Env {
        /// Our channel number.
        channel: u32,
        /// Name (lossy).
        name: String,
        /// Value (lossy).
        value: String,
        /// Whether the persona accepted it.
        accepted: bool,
    },
    /// `shell`.
    Shell {
        /// Our channel number.
        channel: u32,
    },
    /// `exec`.
    Exec {
        /// Our channel number.
        channel: u32,
        /// Command, raw.
        command: Vec<u8>,
        /// Command, lossy text.
        text: String,
    },
    /// `subsystem`.
    Subsystem {
        /// Our channel number.
        channel: u32,
        /// Subsystem name (lossy).
        name: String,
    },
    /// `window-change`.
    WindowChange {
        /// Our channel number.
        channel: u32,
        /// Columns.
        cols: u32,
        /// Rows.
        rows: u32,
    },
    /// `signal`.
    Signal {
        /// Our channel number.
        channel: u32,
        /// Signal name (lossy).
        name: String,
    },
    /// Session channel data.
    ChannelData {
        /// Our channel number.
        channel: u32,
        /// Direction and stream.
        stream: DataStream,
        /// The bytes.
        data: Vec<u8>,
        /// The server gave them to no program: they were past a window or a packet limit,
        /// for a channel that is not open, or on a session with nothing to read them
        /// (before its program, after its input ended, or extended data). Nothing else
        /// records them.
        #[serde(default)]
        refused: bool,
    },
    /// A session ended and its exit status was sent.
    SessionEnded {
        /// Our channel number.
        channel: u32,
        /// The status.
        status: crate::backend::ExitStatus,
    },
    /// A protocol anomaly, and how the persona reacted.
    Anomaly {
        /// Class.
        kind: AnomalyKind,
        /// Details.
        detail: String,
    },
    /// SSH_MSG_DEBUG from the client.
    ClientDebug {
        /// Message (lossy).
        message: String,
    },
    /// The connection ended.
    Disconnected {
        /// How.
        reason: EndReason,
    },
}
