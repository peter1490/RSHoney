//! The caller's side of a connection: telemetry and the services the engine needs.

use std::sync::{Arc, Mutex};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader};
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
        }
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
}
