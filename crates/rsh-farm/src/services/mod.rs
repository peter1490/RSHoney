//! The service extension point.
//!
//! A [`Service`] is a protocol the farm can serve. For each surface of a decoy whose
//! `protocol` it claims, the node calls [`Service::build`] once (when the decoy version is
//! loaded) and gets a [`ServiceInstance`]; every connection to that surface is then handed to
//! [`ServiceInstance::serve`] with a [`SessionCtx`]. Services live in `src/services/<name>/`
//! and are listed in [`registry`]. See `SERVICES.md` for how to add one.

pub mod http;
pub mod registry;

#[cfg(feature = "svc-ftp")]
pub mod ftp;
#[cfg(feature = "svc-datagram")]
pub mod ike;
#[cfg(feature = "svc-mail")]
pub mod imap;
#[cfg(feature = "svc-directory")]
pub mod kerberos;
#[cfg(feature = "svc-directory")]
pub mod ldap;
#[cfg(feature = "svc-mail")]
pub mod pop3;
#[cfg(feature = "svc-windows")]
pub mod rdp;
#[cfg(feature = "svc-windows")]
pub mod smb;
#[cfg(feature = "svc-mail")]
pub mod smtp;
#[cfg(feature = "svc-datagram")]
pub mod snmp;
#[cfg(feature = "svc-shell")]
pub mod ssh;
#[cfg(feature = "svc-shell")]
pub mod telnet;

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, TlsUpgrader, Transport};
use rsh_core::fleet::{Decoy, ProfileBinding, Surface};
use rsh_profile::StateStore;
use rsh_recorder::{RecordingTlsUpgrader, SessionHandle, StreamHandle};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::catalog::{Catalog, LoadedPersona};
use crate::config::{HttpSection, NodeConfig};
use crate::events::Emitter;
use crate::frontend::ConnAbort;
use crate::metrics::Metrics;
use crate::shared::auth::HoneyAuth;
use crate::twin::{DecoyTwin, TwinManager};

/// Node-wide dependencies a service may use when it builds.
#[derive(Clone)]
pub struct SharedDeps {
    /// Time and randomness.
    pub env: Arc<dyn Env>,
    /// Per-actor and per-session state (memory or bus key-value store).
    pub state: Arc<dyn StateStore>,
    /// WASM handler host, when enabled.
    pub handlers: Option<Arc<dyn rsh_profile::HandlerHost>>,
    /// HTTP settings.
    pub http: HttpSection,
    /// Node configuration (read-only).
    pub config: Arc<NodeConfig>,
    /// Counters.
    pub metrics: Arc<Metrics>,
    /// Twin hand-over (absent when no pool is configured).
    pub twins: Option<Arc<TwinManager>>,
    /// Honeytoken values planted by profiles and vuln packs.
    pub honeytokens: Arc<crate::shared::honeytokens::NodeHoneytokens>,
}

impl std::fmt::Debug for SharedDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedDeps").finish_non_exhaustive()
    }
}

/// What a service sees when a decoy version is built.
pub struct DecoyContext<'a> {
    /// The decoy, as the signed desired state describes it.
    pub decoy: &'a Decoy,
    /// Its persona.
    pub persona: &'a LoadedPersona,
    /// The runtime fact tree (persona facts with the free `facts` merged in).
    pub facts: &'a Value,
    /// The profile binding the surface belongs to.
    pub binding: &'a ProfileBinding,
    /// The surface.
    pub surface: &'a Surface,
    /// Local catalogue (bundles, TLS personas, certificates…).
    pub catalog: &'a Catalog,
    /// Accept/reject policy from the persona's honey accounts.
    pub auth: &'a HoneyAuth,
    /// The decoy's twin hand-over, when its policy enables twins and a pool exists.
    pub twin: Option<Arc<DecoyTwin>>,
    /// Node dependencies.
    pub shared: &'a SharedDeps,
}

/// How a session ended, as the service reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionEnd {
    /// Close reason written to the summary event (`client_closed`, `timeout`, `reset`…).
    pub close_reason: String,
    /// Whether the connection was upgraded to TLS.
    pub tls_upgraded: bool,
}

impl SessionEnd {
    /// An end with `reason`.
    pub fn reason(reason: impl Into<String>) -> Self {
        Self {
            close_reason: reason.into(),
            tls_upgraded: false,
        }
    }
}

/// Everything a service needs for one session.
#[derive(Clone)]
pub struct SessionCtx {
    /// Connection identity (the logical decoy address as `local`).
    pub conn: ConnInfo,
    /// Actor key, when the node identifies actors.
    pub actor: Option<String>,
    /// Event emitter carrying the session's annotations.
    pub emitter: Arc<Emitter>,
    /// The session's recording.
    pub recorder: SessionHandle,
    /// The recorded wire stream, parent of any TLS plaintext stream.
    pub wire: Option<StreamHandle>,
    /// Reset capability of the frontend.
    pub abort: Option<Arc<dyn ConnAbort>>,
    /// Cancelled on drain, decoy removal or kill switch: end the session promptly.
    pub cancel: CancellationToken,
    /// Time and randomness.
    pub env: Arc<dyn Env>,
    /// Counters.
    pub metrics: Arc<Metrics>,
}

impl std::fmt::Debug for SessionCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCtx")
            .field("session", &self.conn.session_id)
            .field("decoy", &self.conn.decoy_id)
            .finish_non_exhaustive()
    }
}

impl SessionCtx {
    /// Wraps a TLS upgrader so that the clear text of the upgrade is recorded too.
    pub fn recording_upgrader(&self, inner: Arc<dyn TlsUpgrader>) -> RecordingTlsUpgrader {
        self.recorder.tls_upgrader(inner, self.wire.clone())
    }

    /// Marks the connection for reset (RST) when it is dropped.
    pub fn reset_connection(&self) {
        if let Some(a) = &self.abort {
            a.reset();
        }
    }
}

/// A datagram for a service, with its session context (one session per datagram).
#[derive(Debug, Clone)]
pub struct DatagramIn {
    /// Payload.
    pub payload: bytes::Bytes,
}

/// A protocol the node can serve.
pub trait Service: Send + Sync + 'static {
    /// Engine name (events, logs, metrics).
    fn name(&self) -> &'static str;
    /// Surface `protocol` values this service serves.
    fn protocols(&self) -> &'static [&'static str];
    /// Transports it serves.
    fn transports(&self) -> &'static [Transport];
    /// Builds the instance for one surface of one decoy version. Errors refuse the decoy
    /// version (the previous version keeps running).
    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String>;
}

/// A built service, ready to serve sessions.
pub trait ServiceInstance: Send + Sync + 'static {
    /// Profile reference (`name@version`) stamped on events, when profile-backed.
    fn profile(&self) -> Option<String>;
    /// Problems found while building that do not prevent serving (reported by `--check`).
    fn warnings(&self) -> Vec<String> {
        Vec::new()
    }
    /// Serves one stream session to its end.
    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd>;
    /// Handles one datagram and returns the replies (sans-IO). Stream-only services keep
    /// the default, which ignores datagrams.
    fn datagram(
        self: Arc<Self>,
        _datagram: DatagramIn,
        _ctx: SessionCtx,
    ) -> BoxFuture<'static, Vec<bytes::Bytes>> {
        Box::pin(async { Vec::new() })
    }
}
