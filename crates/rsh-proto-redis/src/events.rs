//! Typed, serde-serialisable telemetry.

use rsh_base::{AuthDecision, CapturedCredential};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::resp::ProtoError;

/// One event of a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisEvent {
    /// Position in the connection, from 1.
    pub seq: u64,
    /// Milliseconds since the connection started.
    pub elapsed_ms: u64,
    /// What happened.
    pub kind: RedisEventKind,
}

/// A command argument as recorded: the content up to the persona's limit (UTF-8 as text,
/// anything else as hex) and, when longer, the SHA-256 of the whole argument.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arg {
    /// Length in bytes.
    pub len: usize,
    /// Content (or its prefix) when it is UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Content (or its prefix), hexadecimal, when it is not UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// SHA-256 of the whole argument, when only a prefix is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Text of an argument withheld from events because it is a secret.
pub const REDACTED: &str = "[redacted]";

impl Arg {
    /// A secret of `len` bytes, withheld: only its length is kept.
    pub fn redacted(len: usize) -> Self {
        Self {
            len,
            text: Some(REDACTED.to_owned()),
            hex: None,
            sha256: None,
        }
    }

    /// Records `bytes`, keeping at most `max` of them.
    pub fn new(bytes: &[u8], max: usize) -> Self {
        let kept = bytes.get(..max.min(bytes.len())).unwrap_or(&[]);
        let truncated = kept.len() < bytes.len();
        let (text, hex) = match std::str::from_utf8(kept) {
            Ok(s) => (Some(s.to_owned()), None),
            Err(e) if truncated && e.error_len().is_none() => {
                // A multi-byte character cut by the limit: keep the valid prefix as text.
                let valid = kept.get(..e.valid_up_to()).unwrap_or(&[]);
                (Some(String::from_utf8_lossy(valid).into_owned()), None)
            }
            Err(_) => (None, Some(hex::encode(kept))),
        };
        Self {
            len: bytes.len(),
            text,
            hex,
            sha256: truncated.then(|| hex::encode(Sha256::digest(bytes))),
        }
    }
}

/// How the client presented a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthForm {
    /// `AUTH password`.
    PasswordOnly,
    /// `AUTH user password` or `HELLO … AUTH user password`.
    UserPassword,
}

/// Where client identification came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientInfoSource {
    /// `HELLO`.
    Hello,
    /// `CLIENT SETNAME`.
    SetName,
    /// `CLIENT SETINFO`.
    SetInfo,
}

/// How a command was answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// Answered by the engine.
    Answered,
    /// Answered from a recorded reply.
    Recorded,
    /// Known command without an answer: the persona's miss reply.
    Miss,
    /// Queued inside `MULTI`.
    Queued,
    /// Refused with an error reply.
    Error {
        /// Error text as sent.
        text: String,
    },
    /// No reply (monitor mode, connection closed).
    Silent,
    /// A blocking command that found nothing: its reply follows later, if at all.
    Blocked,
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    /// The client closed the connection.
    ClientClosed,
    /// `QUIT`.
    Quit,
    /// `SHUTDOWN`.
    Shutdown,
    /// No input for `timeouts.idle_secs`.
    IdleTimeout,
    /// `timeouts.session_secs` elapsed.
    SessionTimeout,
    /// A write took longer than `timeouts.write_secs`.
    WriteTimeout,
    /// `limits.max_input_bytes` reached.
    InputLimit,
    /// `limits.max_commands` reached.
    CommandLimit,
    /// Unparsed input over `limits.max_query_buffer`.
    QueryBufferLimit,
    /// A reply over `limits.max_output_buffer`.
    OutputLimit,
    /// Malformed input.
    ProtocolError,
    /// Refused by protected mode.
    ProtectedMode,
    /// The server is shutting down.
    ServerShutdown,
    /// A `protocol.close_commands` command.
    PolicyClose,
    /// `ACL DELUSER` removed the user the connection was logged in as.
    UserDeleted,
    /// `ACL SETUSER` took away a channel the connection was subscribed to.
    PermissionsRevoked,
    /// Transport error.
    Io {
        /// Error text.
        message: String,
    },
}

/// Something unusual that is not a protocol error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// A write was refused because the principal's overlay is full.
    OverlayFull,
    /// Persistence content over `limits.max_persist_bytes`: the sink got a prefix.
    PersistTruncated,
    /// `MULTI` queue full.
    MultiQueueFull,
    /// Subscription limit reached.
    SubscriptionLimit,
    /// Script cache full.
    ScriptCacheFull,
    /// Inline command while the persona refuses inline input.
    InlineRefused,
    /// Command name that is not printable ASCII.
    BinaryCommandName,
    /// A full resynchronisation sent the connection's view of the keyspace (size, keys and
    /// SHA-256 of the RDB in the detail).
    ReplicaSync,
    /// A replication payload over `replication.max_payload_bytes`: not sent.
    PayloadLimit,
    /// Server-wide state full (ACL users per scope): the change is refused.
    StateFull,
    /// A replica fell behind the replication stream: commands were skipped.
    ReplicaLagged,
    /// A key has `limits.max_blocked_per_key` blocked commands: the next one is not queued.
    BlockedQueueFull,
}

/// Event payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RedisEventKind {
    /// Connection accepted.
    SessionStart {
        /// Client address.
        peer: String,
        /// Decoy address.
        local: String,
    },
    /// Protected mode refused a non-loopback client.
    ProtectedModeRefusal,
    /// Client identification (fingerprint material).
    ClientInfo {
        /// Source command.
        source: ClientInfoSource,
        /// Protocol version asked for with `HELLO`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<String>,
        /// Client name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<Arg>,
        /// `LIB-NAME`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lib_name: Option<Arg>,
        /// `LIB-VER`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lib_ver: Option<Arg>,
    },
    /// A credential and the policy's verdict.
    Credential {
        /// The credential.
        credential: CapturedCredential,
        /// Password only or user and password.
        form: AuthForm,
        /// `AUTH` or `HELLO`.
        via: String,
        /// Verdict.
        decision: AuthDecision,
    },
    /// Every command, with its raw arguments.
    Command {
        /// Command index on the connection, from 1.
        index: u64,
        /// Name exactly as sent (casing is fingerprint material).
        name: Arg,
        /// Arguments after the name, bounded.
        args: Vec<Arg>,
        /// Arguments sent, including those not recorded.
        argc: usize,
        /// Sent as an inline command.
        inline: bool,
        /// Sent in the same read as another command.
        pipelined: bool,
        /// Selected database.
        db: u32,
        /// Authenticated at the time.
        authenticated: bool,
        /// Answer.
        #[serde(flatten)]
        outcome: Outcome,
    },
    /// `SAVE`, `BGSAVE` or `SHUTDOWN` would have written a file: the content went to the sink.
    Persistence {
        /// Command that triggered it.
        trigger: String,
        /// `dir` at the time.
        dir: String,
        /// `dbfilename` at the time.
        dbfilename: String,
        /// Path the server would have written.
        path: String,
        /// Size of the whole would-be content.
        size: u64,
        /// SHA-256 of the whole would-be content.
        sha256: String,
        /// The sink got only a prefix.
        truncated: bool,
        /// Keys in the content.
        keys: u64,
    },
    /// `CONFIG SET` of one parameter.
    ConfigSet {
        /// Parameter as sent.
        param: Arg,
        /// Value as sent.
        value: Arg,
        /// The persona let it change.
        accepted: bool,
    },
    /// `REPLICAOF` / `SLAVEOF` to an address: an indicator, never contacted. The farm may
    /// route it to the fetch-proxy policy path.
    ReplicationRequest {
        /// Command as sent.
        command: String,
        /// Host as sent.
        host: Arg,
        /// Port as sent.
        port: Arg,
        /// `NO ONE`: stop replicating.
        reset: bool,
    },
    /// `MODULE LOAD` / `LOADEX`: the path is captured, nothing is loaded.
    ModuleLoad {
        /// Subcommand as sent.
        subcommand: String,
        /// Path.
        path: Arg,
        /// Remaining arguments.
        args: Vec<Arg>,
    },
    /// A script or function call: captured, never interpreted.
    Script {
        /// Command (upper case), with the subcommand for `SCRIPT` / `FUNCTION`.
        command: String,
        /// SHA-1 of the script (computed for `EVAL` / `SCRIPT LOAD`, as sent for `EVALSHA`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha1: Option<String>,
        /// Script body or function name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        script: Option<Arg>,
        /// `numkeys`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        numkeys: Option<i64>,
        /// Keys.
        keys: Vec<Arg>,
        /// Arguments.
        args: Vec<Arg>,
        /// Answered from a recorded reply.
        answered: bool,
    },
    /// Administrative or debugging command (`DEBUG`, `SHUTDOWN`, `CLIENT KILL`, `MIGRATE`,
    /// `SYNC`, `FLUSHALL`…).
    Admin {
        /// Command (upper case).
        command: String,
        /// Arguments.
        args: Vec<Arg>,
    },
    /// `MONITOR` entered.
    Monitor,
    /// Subscription change.
    Subscribe {
        /// Command (upper case).
        command: String,
        /// Channels or patterns.
        channels: Vec<Arg>,
    },
    /// `PUBLISH` / `SPUBLISH`.
    Publish {
        /// Channel.
        channel: Arg,
        /// Message.
        message: Arg,
    },
    /// A command the persona knows but has no answer for.
    Miss {
        /// Command (upper case).
        command: String,
        /// Arguments.
        args: Vec<Arg>,
    },
    /// Malformed input; the connection closes.
    ProtocolError {
        /// What was wrong.
        error: ProtoError,
        /// Up to 64 bytes of the offending input, hexadecimal.
        input_hex: String,
    },
    /// Something unusual.
    Anomaly {
        /// Kind.
        kind: AnomalyKind,
        /// Detail.
        detail: String,
    },
    /// Connection ended.
    SessionEnd {
        /// Why.
        #[serde(flatten)]
        reason: EndReason,
    },
}
