//! The caller's side of a connection: telemetry and the services the engine needs.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsh_base::{
    AuthPolicy, BoxFuture, BoxedIo, ConnInfo, RejectAll, TlsSummary, TlsUpgrader, UpgradeError,
};
use tokio_util::sync::CancellationToken;

use crate::data::{DataChannelProvider, NoDataChannels};
use crate::events::FtpEvent;
use crate::fs::{FtpFileSystem, OverlayRegistry};
use crate::upload::{NullUploadSink, UploadSink};

/// Everything the engine calls back into. [`FtpServices`] is a ready-made implementation.
pub trait FtpHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &FtpEvent);
    /// TLS upgrader for `AUTH` and protected data connections. `None`: `AUTH` gets the
    /// persona's `unavailable` reply.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// Verdict on captured credentials.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// The filesystem `principal` sees (normally a per-principal overlay of the seeded tree).
    fn filesystem(&self, conn: &ConnInfo, principal: &str) -> Arc<dyn FtpFileSystem>;
    /// Passive listeners and (policy-gated) active connections.
    fn data_channels(&self) -> &dyn DataChannelProvider;
    /// Destination of uploads.
    fn upload_sink(&self) -> &dyn UploadSink;
    /// Resolves when the engine should stop. Must be level-triggered (a fresh call after the
    /// signal resolves at once).
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    /// The Unix identity of `principal`, for personas with `unix_permissions`. Default: none
    /// (no permission bits are enforced).
    fn unix_identity(&self, _conn: &ConnInfo, _principal: &str) -> Option<UnixIdentity> {
        None
    }
    /// Number of clients connected when this session started (`{client_count}`). Default: 1.
    fn client_count(&self, _conn: &ConnInfo) -> u32 {
        1
    }
    /// TLS upgrader for protected data connections that also reports session resumption.
    /// Default: none; data connections then use [`FtpHandler::tls_upgrader`] and resumption
    /// is unknown, so the persona's `tls.data_not_resumed` check never fires.
    fn data_tls_upgrader(&self) -> Option<&dyn DataTlsUpgrader> {
        None
    }
}

/// A completed data-connection TLS handshake.
pub struct UpgradedData {
    /// The protected stream.
    pub io: BoxedIo,
    /// Negotiated parameters.
    pub summary: TlsSummary,
    /// Whether the client resumed an earlier session (`None`: unknown).
    pub resumed: Option<bool>,
}

/// Server side of a data-connection TLS handshake that says whether the client resumed an
/// earlier session (products such as vsFTPd refuse data connections that do not reuse the
/// control connection's session).
pub trait DataTlsUpgrader: Send + Sync + 'static {
    /// Performs the handshake on `io`, a data connection of the control connection `conn`.
    fn upgrade_data<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<UpgradedData, UpgradeError>>;
}

/// A user and its groups, for Unix permission checks.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnixIdentity {
    /// User id; 0 bypasses every check, as for root.
    pub uid: u32,
    /// Primary group id.
    pub gid: u32,
    /// Supplementary group ids.
    #[serde(default)]
    pub groups: Vec<u32>,
}

impl UnixIdentity {
    /// Whether `mode` grants the permission `bit` (4 read, 2 write, 1 execute or search) to
    /// this identity on a node owned by `uid`:`gid`.
    pub fn allows(&self, mode: u32, uid: u32, gid: u32, bit: u32) -> bool {
        if self.uid == 0 {
            // Root needs one execute bit to execute, nothing else.
            return bit != 1 || mode & 0o111 != 0;
        }
        let shift = if self.uid == uid {
            6
        } else if self.gid == gid || self.groups.contains(&gid) {
            3
        } else {
            0
        };
        (mode >> shift) & bit != 0
    }
}

/// Receives events.
pub trait FtpObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &FtpEvent);
}

/// An observer that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl FtpObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &FtpEvent) {}
}

/// An observer that keeps events in memory, up to `capacity`. For tests.
#[derive(Debug, Clone)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<FtpEvent>>>,
    capacity: usize,
}

impl EventLog {
    /// A log keeping at most `capacity` events.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::new())),
            capacity,
        }
    }

    /// Events recorded so far.
    pub fn events(&self) -> Vec<FtpEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl FtpObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &FtpEvent) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

#[derive(Clone)]
enum FsSource {
    Shared(Arc<dyn FtpFileSystem>),
    Overlays(Arc<OverlayRegistry>),
}

/// A plain [`FtpHandler`] assembled from parts.
#[derive(Clone)]
pub struct FtpServices {
    observer: Arc<dyn FtpObserver>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    auth: Arc<dyn AuthPolicy>,
    fs: FsSource,
    data: Arc<dyn DataChannelProvider>,
    sink: Arc<dyn UploadSink>,
    shutdown: CancellationToken,
    identities: Arc<BTreeMap<String, UnixIdentity>>,
    data_tls: Option<Arc<dyn DataTlsUpgrader>>,
}

impl FtpServices {
    /// Services serving `fs` to every principal, with no TLS, [`RejectAll`] credentials,
    /// [`NoDataChannels`], [`NullUploadSink`] and no observer.
    pub fn new(fs: Arc<dyn FtpFileSystem>) -> Self {
        Self {
            observer: Arc::new(NullObserver),
            tls: None,
            auth: Arc::new(RejectAll),
            fs: FsSource::Shared(fs),
            data: Arc::new(NoDataChannels),
            sink: Arc::new(NullUploadSink),
            shutdown: CancellationToken::new(),
            identities: Arc::new(BTreeMap::new()),
            data_tls: None,
        }
    }

    /// Sets the data-connection upgrader (see [`FtpHandler::data_tls_upgrader`]).
    pub fn with_data_tls(mut self, t: Arc<dyn DataTlsUpgrader>) -> Self {
        self.data_tls = Some(t);
        self
    }

    /// Unix identities of principals (see [`FtpHandler::unix_identity`]).
    pub fn with_unix_identities(mut self, ids: BTreeMap<String, UnixIdentity>) -> Self {
        self.identities = Arc::new(ids);
        self
    }

    /// Serves each principal its own overlay from `registry`.
    pub fn with_overlays(mut self, registry: Arc<OverlayRegistry>) -> Self {
        self.fs = FsSource::Overlays(registry);
        self
    }

    /// Sets the event observer.
    pub fn with_observer(mut self, o: Arc<dyn FtpObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the TLS upgrader.
    pub fn with_tls(mut self, t: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(t);
        self
    }

    /// Sets the credential policy.
    pub fn with_auth_policy(mut self, a: Arc<dyn AuthPolicy>) -> Self {
        self.auth = a;
        self
    }

    /// Sets the data-channel provider.
    pub fn with_data_channels(mut self, d: Arc<dyn DataChannelProvider>) -> Self {
        self.data = d;
        self
    }

    /// Sets the upload sink.
    pub fn with_upload_sink(mut self, s: Arc<dyn UploadSink>) -> Self {
        self.sink = s;
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl FtpHandler for FtpServices {
    fn on_event(&self, conn: &ConnInfo, event: &FtpEvent) {
        self.observer.on_event(conn, event);
    }
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_deref()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }
    fn filesystem(&self, _conn: &ConnInfo, principal: &str) -> Arc<dyn FtpFileSystem> {
        match &self.fs {
            FsSource::Shared(fs) => Arc::clone(fs),
            FsSource::Overlays(r) => r.get(principal),
        }
    }
    fn data_channels(&self) -> &dyn DataChannelProvider {
        self.data.as_ref()
    }
    fn upload_sink(&self) -> &dyn UploadSink {
        self.sink.as_ref()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
    fn unix_identity(&self, _conn: &ConnInfo, principal: &str) -> Option<UnixIdentity> {
        self.identities.get(principal).cloned()
    }
    fn data_tls_upgrader(&self) -> Option<&dyn DataTlsUpgrader> {
        self.data_tls.as_deref()
    }
}
