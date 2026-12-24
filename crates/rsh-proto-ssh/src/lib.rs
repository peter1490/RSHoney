//! `rsh-proto-ssh` — a data-driven SSH-2 server engine for RSHoney decoys.
//!
//! Every wire-visible choice (identification string, KEXINIT name-lists, authentication
//! behaviour, texts, codes, delays, limits, reactions to violations) comes from an
//! [`SshPersona`]. The transport is implemented here on RustCrypto primitives so the bytes
//! sent are exactly the persona's. Everything the client does is reported as typed
//! [`SshEvent`]s; credentials are captured as [`rsh_base::CapturedCredential`] and decided by
//! the caller's [`rsh_base::AuthPolicy`]. After authentication, sessions are handed to the
//! caller's [`SessionBackend`]: this crate never executes anything, never connects anywhere
//! and never binds a port.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_ssh::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: SshPersona, keys: HostKeySet) {
//! let services = SshServices::new(keys, Arc::new(rsh_base::RejectAll), Arc::new(RefuseAll))
//!     .with_events(|_conn, event| println!("{event:?}"));
//! let summary = serve_connection(
//!     io,
//!     rsh_base::ConnInfo::for_test(),
//!     Arc::new(persona),
//!     Arc::new(services),
//!     Arc::new(rsh_base::SystemEnv::new()),
//! )
//! .await;
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod admission;
pub mod algorithms;
pub mod backend;
mod budget;
mod cipher;
pub mod events;
pub mod files;
pub mod forward;
mod glob;
pub mod hostkey;
mod kex;
mod modp;
pub mod persona;
mod pipe;
pub mod probe;
mod rng;
mod scp;
mod server;
mod sftp;
mod sntrup761;
#[cfg(test)]
mod testclient;
mod transfer;
mod transport;
mod umac;
pub mod userkey;
pub mod wire;

use std::sync::Arc;

use rsh_base::{AuthPolicy, ConnInfo, Env, Io};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use algorithms::{KexInit, Negotiated};
pub use backend::{
    BackendRefusal, ChannelReader, ChannelWriter, ExitStatus, PtyRequest, RefuseAll,
    SessionBackend, SessionIo, SessionKind, SessionRequest, SessionSignal,
};
pub use budget::{UploadBudget, UploadReservation};
pub use events::{
    AnomalyKind, AuthAttempt, DataStream, EndReason, GssapiOffer, HostbasedClient, SshEvent,
};
pub use files::{
    DirEntry, FileAttributes, FileContext, FileEvent, FileProtocol, FileSink, FsError, FsStats,
    OpenFlags, ScpMode, SshFileSystem, UploadedFile,
};
pub use forward::{
    DirectTcpipRequest, ForwardDecision, ForwardPolicy, ForwardedConnection, RemoteForwardDecision,
    RemoteForwardRequest,
};
pub use hostkey::{HostKey, HostKeyError, HostKeySet};
pub use persona::{PersonaIssue, SshPersona};

/// Service name passed to [`AuthPolicy::check`].
pub const SERVICE: &str = "ssh";

/// What the engine needs from its caller besides the persona.
pub trait SshHandler: Send + Sync + 'static {
    /// The decoy's host keys.
    fn host_keys(&self) -> &HostKeySet;
    /// Decides authentication attempts.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// Runs sessions after authentication.
    fn backend(&self) -> &dyn SessionBackend;
    /// Receives telemetry. Must not block.
    fn event(&self, conn: &ConnInfo, event: SshEvent);

    /// The decoy's file system for SFTP and SCP served by the engine (when the persona has
    /// `sftp` / `scp`). Default: none, the backend gets those sessions.
    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        None
    }

    /// Where uploads over SFTP and SCP go. Default: none (uploads are still summarised in
    /// [`FileEvent::Upload`]).
    fn file_sink(&self) -> Option<Arc<dyn FileSink>> {
        None
    }

    /// Receives file-transfer telemetry. Must not block. Default: dropped.
    fn file_event(&self, conn: &ConnInfo, event: FileEvent) {
        let _ = (conn, event);
    }

    /// Decides `direct-tcpip` channels and `tcpip-forward` requests, and may hand them to
    /// streams the caller supplies. Default: none, the persona decides.
    fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>> {
        None
    }
}

type EventSink = Arc<dyn Fn(&ConnInfo, SshEvent) + Send + Sync>;
type FileEventSink = Arc<dyn Fn(&ConnInfo, FileEvent) + Send + Sync>;

/// A ready-made [`SshHandler`] from parts.
#[derive(Clone)]
pub struct SshServices {
    host_keys: HostKeySet,
    auth: Arc<dyn AuthPolicy>,
    backend: Arc<dyn SessionBackend>,
    sink: Option<EventSink>,
    file_system: Option<Arc<dyn SshFileSystem>>,
    file_sink: Option<Arc<dyn FileSink>>,
    file_events: Option<FileEventSink>,
    forward_policy: Option<Arc<dyn ForwardPolicy>>,
}

impl std::fmt::Debug for SshServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshServices")
            .field("host_keys", &self.host_keys)
            .finish_non_exhaustive()
    }
}

impl SshServices {
    /// Host keys, policy and backend; events are dropped until [`SshServices::with_events`].
    pub fn new(
        host_keys: HostKeySet,
        auth: Arc<dyn AuthPolicy>,
        backend: Arc<dyn SessionBackend>,
    ) -> Self {
        Self {
            host_keys,
            auth,
            backend,
            sink: None,
            file_system: None,
            file_sink: None,
            file_events: None,
            forward_policy: None,
        }
    }

    /// Serves SFTP and SCP (per persona) against `fs`.
    pub fn with_file_system(mut self, fs: Arc<dyn SshFileSystem>) -> Self {
        self.file_system = Some(fs);
        self
    }

    /// Sends uploads to `sink`.
    pub fn with_file_sink(mut self, sink: Arc<dyn FileSink>) -> Self {
        self.file_sink = Some(sink);
        self
    }

    /// Sends file-transfer events to `sink`.
    pub fn with_file_events(
        mut self,
        sink: impl Fn(&ConnInfo, FileEvent) + Send + Sync + 'static,
    ) -> Self {
        self.file_events = Some(Arc::new(sink));
        self
    }

    /// Lets `policy` decide forwarding.
    pub fn with_forward_policy(mut self, policy: Arc<dyn ForwardPolicy>) -> Self {
        self.forward_policy = Some(policy);
        self
    }

    /// Sends events to `sink`.
    pub fn with_events(
        mut self,
        sink: impl Fn(&ConnInfo, SshEvent) + Send + Sync + 'static,
    ) -> Self {
        self.sink = Some(Arc::new(sink));
        self
    }
}

impl SshHandler for SshServices {
    fn host_keys(&self) -> &HostKeySet {
        &self.host_keys
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn backend(&self) -> &dyn SessionBackend {
        self.backend.as_ref()
    }

    fn event(&self, conn: &ConnInfo, event: SshEvent) {
        if let Some(sink) = &self.sink {
            sink(conn, event);
        }
    }

    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        self.file_system.clone()
    }

    fn file_sink(&self) -> Option<Arc<dyn FileSink>> {
        self.file_sink.clone()
    }

    fn file_event(&self, conn: &ConnInfo, event: FileEvent) {
        if let Some(sink) = &self.file_events {
            sink(conn, event);
        }
    }

    fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>> {
        self.forward_policy.clone()
    }
}

/// Outcome of one connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSummary {
    /// The client identification line (lossy), if received.
    pub client_identification: Option<String>,
    /// HASSH of the client's first KEXINIT.
    pub hassh: Option<String>,
    /// Algorithms of the first key exchange.
    pub negotiated: Option<Negotiated>,
    /// USERAUTH_REQUEST messages received.
    pub auth_attempts: u32,
    /// User name that authenticated, if any.
    pub username: Option<String>,
    /// Principal chosen by the policy, if any.
    pub principal: Option<String>,
    /// Channels opened.
    pub channels_opened: u32,
    /// `exec` commands (lossy): the first ones, about 1 MiB of them. Every command is in its
    /// [`SshEvent::Exec`].
    pub commands: Vec<String>,
    /// Bytes received in binary packets.
    pub bytes_in: u64,
    /// Bytes sent in binary packets.
    pub bytes_out: u64,
    /// How the connection ended.
    pub end: Option<EndReason>,
    /// What [`admission::Admission::ended`] is told about it.
    #[serde(default)]
    pub admission: admission::Outcome,
}

/// Configuration errors detected before anything is sent.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SshError {
    /// The persona failed validation.
    #[error("invalid SSH persona: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    InvalidPersona(Vec<PersonaIssue>),
    /// Host-key algorithms offered without key material.
    #[error("no host key for: {}", .0.join(", "))]
    MissingHostKeys(Vec<String>),
}

/// Checks a persona and host keys together, as `serve_connection` does.
pub fn check_configuration(persona: &SshPersona, host_keys: &HostKeySet) -> Result<(), SshError> {
    persona.validate().map_err(SshError::InvalidPersona)?;
    let mut missing: Vec<String> = host_keys
        .missing(&persona.kexinit.server_host_key_algorithms)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if let Some(rekey) = &persona.rekey.rekey_kexinit {
        missing.extend(
            host_keys
                .missing(&rekey.server_host_key_algorithms)
                .into_iter()
                .map(str::to_owned),
        );
    }
    if missing.is_empty() {
        Ok(())
    } else {
        missing.dedup();
        Err(SshError::MissingHostKeys(missing))
    }
}

/// Serves one SSH connection on `io` until it ends.
///
/// Returns an error only for configuration problems detected before any byte is sent;
/// everything the client does (including misbehaving and disconnecting) ends in a summary.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<SshPersona>,
    handler: Arc<dyn SshHandler>,
    env: Arc<dyn Env>,
) -> Result<SshSummary, SshError> {
    check_configuration(&persona, handler.host_keys())?;
    let session = server::Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}

#[cfg(test)]
mod send_check {
    /// `serve_connection` must be spawnable on a multi-threaded runtime.
    #[allow(dead_code)]
    fn serve_connection_is_send(
        io: tokio::io::DuplexStream,
        persona: std::sync::Arc<crate::SshPersona>,
        handler: std::sync::Arc<dyn crate::SshHandler>,
        env: std::sync::Arc<dyn rsh_base::Env>,
    ) {
        fn is_send<T: Send>(_: &T) {}
        let f = crate::serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env);
        is_send(&f);
    }
}
