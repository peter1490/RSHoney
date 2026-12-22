//! Telemetry emitted by the engine, and the caller-supplied handler.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, ConnInfo, TokenExchangeFactory};
use serde::{Deserialize, Serialize};

use crate::fs::{OpenId, SmbFilesystem};
use crate::host::{ServiceStart, SmbHost, Upload};
use crate::scope::CachingScope;

/// How a session was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Null session (`SMB2_SESSION_FLAG_IS_NULL`).
    Anonymous,
    /// Guest session (`SMB2_SESSION_FLAG_IS_GUEST`).
    Guest,
    /// A honey account accepted by the token exchange.
    Authenticated,
}

/// One element of a `LOCK` request, as the client sent it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockRange {
    pub offset: u64,
    pub length: u64,
    /// `SMB2_LOCKFLAG_*`: 1 shared, 2 exclusive, 4 unlock, 0x10 fail immediately (SMB1
    /// ranges are given the first three).
    pub flags: u32,
}

/// Who a session belongs to, passed to [`SmbHandler::filesystem`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPrincipal {
    pub kind: SessionKind,
    /// Principal of an accepted honey account.
    pub principal: Option<String>,
    /// User name the client presented.
    pub username: Option<String>,
    pub domain: Option<String>,
}

/// One outcome of a `SESSION_SETUP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthOutcome {
    Anonymous,
    Guest,
    Authenticated,
    Rejected,
}

/// Category of a malformed or unusual request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Transport frame longer than the configured limit.
    FrameTooLarge,
    /// Unknown NetBIOS session message type.
    BadTransportType,
    /// Payload that is neither SMB1 nor SMB2.
    UnknownProtocol,
    /// SMB2 transform (encrypted) message that could not be accepted: no session or cipher
    /// for its session id, failed authentication, or a decrypted header naming another session.
    EncryptedMessage,
    /// SMB2 compressed message that could not be accepted: compression not negotiated, an
    /// algorithm not negotiated or not supported, or data that does not decompress to an SMB2
    /// message of the declared size.
    CompressedMessage,
    /// SMB1 after SMB2 was negotiated, or an SMB1 command this engine does not serve.
    UnexpectedSmb1,
    /// Request before `NEGOTIATE`.
    RequestBeforeNegotiate,
    /// Second `NEGOTIATE` on a connection.
    RepeatedNegotiate,
    /// Malformed SMB2 header or compound chain.
    MalformedHeader,
    /// Malformed request body.
    MalformedRequest,
    /// Unknown SMB2 command code.
    UnknownCommand,
    /// Request signature that does not verify.
    BadSignature,
    /// Unsigned request on a session that requires signing.
    UnsignedRequest,
    /// Request for an unknown session, tree or file.
    UnknownHandle,
    /// Security token rejected by the token exchange as malformed.
    AuthTokenMalformed,
    /// Path with `.`/`..`, a leading separator or invalid characters.
    SuspiciousPath,
    /// `FSCTL_VALIDATE_NEGOTIATE_INFO` that does not match the negotiate.
    ValidateNegotiateMismatch,
    /// Malformed DCE/RPC.
    RpcMalformed,
    /// A configured limit was reached.
    LimitReached,
    /// Anything else worth a look.
    Other,
}

/// A client-offered negotiate context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientContext {
    pub context_type: u16,
    pub data: Vec<u8>,
}

/// Client fingerprint material from an SMB2 `NEGOTIATE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiateInfo {
    pub dialects: Vec<u16>,
    pub security_mode: u16,
    pub capabilities: u32,
    /// `ClientGuid`, in GUID string form.
    pub client_guid: String,
    /// `ClientStartTime` (dialects below 3.1.1).
    pub client_start_time: Option<u64>,
    pub contexts: Vec<ClientContext>,
    /// Dialect selected, `None` when nothing was common.
    pub selected_dialect: Option<u16>,
    /// The request as received (bounded by `limits.max_event_bytes`).
    pub raw: Vec<u8>,
}

/// One thing that happened on a connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SmbEvent {
    /// NetBIOS session request (port 139 style).
    NetbiosSession {
        called_name: String,
        calling_name: String,
        accepted: bool,
    },
    /// SMB1 `NEGOTIATE`: the dialect strings the client offered.
    Smb1Negotiate {
        dialects: Vec<String>,
        /// `upgrade_wildcard`, `upgrade_2002`, `legacy`, `error` or `close`.
        outcome: String,
        raw: Vec<u8>,
    },
    /// SMB2 `NEGOTIATE`.
    Negotiate(NegotiateInfo),
    /// Every completed authentication attempt.
    Authentication {
        session_id: u64,
        dialect: u16,
        /// `ntlm` or `spnego`.
        mechanism: String,
        credential: CapturedCredential,
        decision: AuthDecision,
        outcome: AuthOutcome,
        /// Whether responses of this session are signed.
        signing: bool,
    },
    /// A token exchange that ended without a credential.
    AuthenticationFailed {
        session_id: u64,
        mechanism: String,
        reason: String,
    },
    Logoff {
        session_id: u64,
    },
    TreeConnect {
        session_id: u64,
        /// Path as sent (`\\server\share`).
        path: String,
        server: String,
        share: String,
        accepted: bool,
        status: u32,
    },
    TreeDisconnect {
        session_id: u64,
        share: String,
    },
    /// `CREATE` on a disk share.
    FileOpen {
        /// The open, as [`SmbFilesystem`](crate::SmbFilesystem) knows it.
        open: OpenId,
        session_id: u64,
        share: String,
        path: String,
        desired_access: u32,
        disposition: u32,
        options: u32,
        directory: bool,
        /// `CreateAction` on success.
        action: Option<u32>,
        status: u32,
    },
    /// Read of a file. A server-side copy is one such event for all it read: `offset` of its
    /// first piece, `requested` and `returned` in total.
    FileRead {
        /// The open, as [`SmbFilesystem`](crate::SmbFilesystem) knows it.
        open: OpenId,
        session_id: u64,
        share: String,
        path: String,
        offset: u64,
        requested: u32,
        returned: u32,
    },
    /// Write attempt (file or pipe excluded). `data` holds the first bytes the client sent,
    /// up to `limits.max_event_bytes`; `length` is the full length.
    ///
    /// A server-side copy is one such event for all it wrote: `offset` of its first piece,
    /// `length` of what the target took (of what it refused, when it took nothing), `data` the
    /// first bytes handed to it, `accepted` if it took anything, and `status` as the copy
    /// ended (not success after a partial copy).
    FileWrite {
        /// The open, as [`SmbFilesystem`](crate::SmbFilesystem) knows it.
        open: OpenId,
        session_id: u64,
        share: String,
        path: String,
        offset: u64,
        length: u32,
        accepted: bool,
        status: u32,
        data: Vec<u8>,
    },
    /// SMB1 session setup: the client's native strings are fingerprint material.
    Smb1SessionSetup {
        native_os: String,
        native_lan_manager: String,
        capabilities: u32,
    },
    /// Delete, rename, truncation or attribute change.
    FileModify {
        /// The open it was done through; `None` for a command that names a path.
        open: Option<OpenId>,
        session_id: u64,
        share: String,
        path: String,
        /// `delete`, `rename`, `set_end_of_file`, `set_basic_info`, `set_info`,
        /// `set_security`, `create_directory`, `set_sparse`, `set_zero_data`.
        operation: String,
        target: Option<String>,
        /// The range an operation works on (`set_zero_data`), as the client gave it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<u64>,
        accepted: bool,
        status: u32,
    },
    FileClose {
        /// The open, as [`SmbFilesystem`](crate::SmbFilesystem) knows it.
        open: OpenId,
        session_id: u64,
        share: String,
        path: String,
        bytes_read: u64,
        bytes_written: u64,
    },
    DirectoryList {
        session_id: u64,
        share: String,
        path: String,
        pattern: String,
        info_class: u8,
        entries: u32,
        status: u32,
    },
    QueryInfo {
        session_id: u64,
        share: String,
        path: String,
        info_type: u8,
        info_class: u8,
        status: u32,
    },
    PipeOpen {
        session_id: u64,
        name: String,
        accepted: bool,
    },
    RpcBind {
        session_id: u64,
        pipe: String,
        /// Interfaces offered, as `uuid vMAJOR.MINOR`.
        interfaces: Vec<String>,
        accepted: bool,
    },
    RpcCall {
        session_id: u64,
        pipe: String,
        interface: String,
        opnum: u16,
        /// Operation name when known.
        operation: Option<String>,
        /// Information level and arguments worth keeping, as text.
        detail: String,
        /// `WERROR` or fault status.
        result: u32,
    },
    /// A service a client created or reconfigured through `svcctl`, or tried to.
    ServiceConfig {
        session_id: u64,
        /// `create` or `change`.
        operation: String,
        name: String,
        display_name: String,
        service_type: u32,
        start_type: u32,
        account: String,
        /// The whole command line.
        command_line: String,
        /// Files clients uploaded that the command line names.
        uploaded: Vec<Upload>,
        /// Win32 error.
        status: u32,
    },
    /// A service a client started, stopped, otherwise controlled or deleted, or tried to.
    ServiceControl {
        session_id: u64,
        /// `start`, `stop`, `control` or `delete`.
        operation: String,
        name: String,
        /// `SERVICE_CONTROL_*` of `stop` and `control`.
        control: Option<u32>,
        command_line: String,
        /// Arguments of a start.
        arguments: Vec<String>,
        uploaded: Vec<Upload>,
        status: u32,
    },
    /// A password given with a service, decrypted with the session key when it can be.
    ServiceCredential {
        session_id: u64,
        service: String,
        credential: CapturedCredential,
    },
    /// A key or value a client created, set or deleted through `winreg`, or tried to.
    RegistryChange {
        session_id: u64,
        /// `create_key`, `delete_key`, `set_value` or `delete_value`.
        operation: String,
        key: String,
        /// Value name of `set_value` and `delete_value`.
        value: Option<String>,
        value_type: Option<u32>,
        /// The first bytes of the data set, up to `limits.max_event_bytes`.
        data: Vec<u8>,
        data_length: u32,
        status: u32,
    },
    /// `BaseRegSaveKey`: a client asked for a key to be saved to a file. Nothing is written.
    RegistrySave {
        session_id: u64,
        key: String,
        target: String,
        status: u32,
    },
    Ioctl {
        session_id: u64,
        ctl_code: u32,
        path: Option<String>,
        status: u32,
    },
    /// A `LOCK` (SMB1: `LOCKING_ANDX`) request on an open file: byte ranges taken, released or
    /// refused. One event a request; one that waited is reported when it ends, with its final
    /// status.
    Lock {
        /// The open, as [`SmbFilesystem`](crate::SmbFilesystem) knows it.
        open: OpenId,
        session_id: u64,
        share: String,
        path: String,
        /// Ranges the request named.
        elements: u32,
        /// The first of them: as many as `limits.max_event_bytes` holds.
        ranges: Vec<LockRange>,
        status: u32,
    },
    Anomaly {
        kind: AnomalyKind,
        command: Option<String>,
        detail: String,
        raw: Vec<u8>,
    },
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    ClientClosed,
    IdleTimeout,
    LifetimeExceeded,
    RequestLimit,
    /// The engine closed the connection as the persona's server would.
    ServerClosed {
        detail: String,
    },
}

/// One session seen on a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: u64,
    pub outcome: AuthOutcome,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub workstation: Option<String>,
    pub principal: Option<String>,
}

/// What happened on a connection, returned by `serve_connection`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbSummary {
    pub dialect: Option<u16>,
    pub client_guid: Option<String>,
    pub sessions: Vec<SessionSummary>,
    pub shares: Vec<String>,
    pub files_opened: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub requests: u64,
    pub anomalies: u64,
    pub end: EndReason,
}

impl Default for SmbSummary {
    fn default() -> Self {
        Self {
            dialect: None,
            client_guid: None,
            sessions: Vec::new(),
            shares: Vec::new(),
            files_opened: 0,
            bytes_read: 0,
            bytes_written: 0,
            requests: 0,
            anomalies: 0,
            end: EndReason::ClientClosed,
        }
    }
}

/// Caller-supplied services of the engine: telemetry, authentication, content.
pub trait SmbHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn event(&self, conn: &ConnInfo, event: SmbEvent);

    /// Token exchanges for `SESSION_SETUP` (SPNEGO or raw NTLMSSP).
    fn token_exchange(&self) -> &dyn TokenExchangeFactory;

    /// The filesystem behind the disk share `share` for this session; `None` refuses the
    /// tree connect with `status.bad_network_name`.
    fn filesystem(&self, share: &str, session: &SessionPrincipal)
    -> Option<Arc<dyn SmbFilesystem>>;

    /// Whether an account named `username` exists on the impersonated server: `Some(true)`
    /// for a honey account, `Some(false)` for any other name, `None` when unknown. Used by
    /// `session.guest_unknown_accounts_only` to tell a wrong password (logon failure) from an
    /// unknown user (guest session). The default knows nothing.
    fn account_exists(&self, _username: &str, _domain: Option<&str>) -> Option<bool> {
        None
    }

    /// The connections this one behaves with as clients of one server. Asked once, when the
    /// connection starts; the default keeps everything private to the connection.
    ///
    /// A [`CachingScope`] shares more than caching: oplocks and leases, share modes,
    /// byte-range locks, and `CHANGE_NOTIFY`, which tells a watching connection the names of
    /// the files the others create, rename and delete. It names files by share and path. An
    /// embedder that gives each attacker a filesystem of their own must therefore give each
    /// its own scope (or none): in a shared one they would see each other's file names and
    /// stand in each other's way.
    fn caching_scope(&self, _conn: &ConnInfo) -> Option<Arc<CachingScope>> {
        None
    }

    /// The services and registry the `svcctl` and `winreg` pipes of this connection answer
    /// for. Asked once, when the connection starts; the default gives each connection its own
    /// [`MemHost`](crate::MemHost) seeded from the persona.
    fn host(&self, _conn: &ConnInfo) -> Option<Arc<dyn SmbHost>> {
        None
    }

    /// A client starts a service. `Some(status)` answers it (0: the service runs), so that a
    /// system behind the decoy can take over; `None` leaves it to the persona. Nothing here
    /// may run the command on the host.
    fn start_service<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _start: &'a ServiceStart,
    ) -> BoxFuture<'a, Option<u32>> {
        Box::pin(async { None })
    }
}

/// Event sink of a [`BasicHandler`].
pub type EventSink = Arc<dyn Fn(&ConnInfo, SmbEvent) + Send + Sync>;

/// A ready-made [`SmbHandler`]: one token-exchange factory, one filesystem per share (the same
/// for every session), events to a closure.
pub struct BasicHandler {
    auth: Arc<dyn TokenExchangeFactory>,
    shares: HashMap<String, Arc<dyn SmbFilesystem>>,
    sink: EventSink,
    accounts: Option<Vec<String>>,
    scope: Option<Arc<CachingScope>>,
    host: Option<Arc<dyn SmbHost>>,
}

impl fmt::Debug for BasicHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicHandler")
            .field("shares", &self.shares.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl BasicHandler {
    /// A handler with no share and a sink that drops events.
    pub fn new(auth: Arc<dyn TokenExchangeFactory>) -> Self {
        Self {
            auth,
            shares: HashMap::new(),
            sink: Arc::new(|_, _| {}),
            accounts: None,
            scope: None,
            host: None,
        }
    }

    /// Serves `fs` behind the disk share `name` (case-insensitive).
    pub fn with_share(mut self, name: &str, fs: Arc<dyn SmbFilesystem>) -> Self {
        self.shares.insert(name.to_uppercase(), fs);
        self
    }

    /// Sends events to `sink`.
    pub fn with_sink(mut self, sink: EventSink) -> Self {
        self.sink = sink;
        self
    }

    /// Puts all connections in `scope` (see [`SmbHandler::caching_scope`] for what they then
    /// see of each other).
    pub fn with_caching_scope(mut self, scope: Arc<CachingScope>) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Lets all connections read and change the same services and registry.
    pub fn with_host(mut self, host: Arc<dyn SmbHost>) -> Self {
        self.host = Some(host);
        self
    }

    /// Declares the accounts that exist (case-insensitive); any other name is unknown.
    pub fn with_accounts<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.accounts = Some(names.into_iter().map(Into::into).collect());
        self
    }
}

impl SmbHandler for BasicHandler {
    fn event(&self, conn: &ConnInfo, event: SmbEvent) {
        (self.sink)(conn, event);
    }

    fn token_exchange(&self) -> &dyn TokenExchangeFactory {
        &*self.auth
    }

    fn filesystem(
        &self,
        share: &str,
        _session: &SessionPrincipal,
    ) -> Option<Arc<dyn SmbFilesystem>> {
        self.shares.get(&share.to_uppercase()).cloned()
    }

    fn caching_scope(&self, _conn: &ConnInfo) -> Option<Arc<CachingScope>> {
        self.scope.clone()
    }

    fn host(&self, _conn: &ConnInfo) -> Option<Arc<dyn SmbHost>> {
        self.host.clone()
    }

    fn account_exists(&self, username: &str, _domain: Option<&str>) -> Option<bool> {
        self.accounts
            .as_ref()
            .map(|a| a.iter().any(|n| n.eq_ignore_ascii_case(username)))
    }
}
