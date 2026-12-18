//! The caller's side of a connection: telemetry and the services the engine needs.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader};
use tokio_util::sync::CancellationToken;

use crate::backend::{RefusingBackend, SessionBackend};
use crate::events::TelnetEvent;

/// Everything the engine calls back into. [`TelnetServices`] is a ready-made implementation.
pub trait TelnetHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &TelnetEvent);
    /// Verdict on captured credentials.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// The session behind the login.
    fn backend(&self) -> &dyn SessionBackend;
    /// Resolves when the engine should stop. Must be level-triggered (a fresh call after the
    /// signal resolves at once).
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    /// The TLS handshake for `START_TLS` (with `negotiation.start_tls` in the persona).
    /// Default: none, the option's subnegotiations are recorded only.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        None
    }
}

/// Receives events.
pub trait TelnetObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &TelnetEvent);
}

/// An observer that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl TelnetObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &TelnetEvent) {}
}

/// An observer that keeps events in memory, up to `capacity`. For tests.
#[derive(Debug, Clone)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<TelnetEvent>>>,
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
    pub fn events(&self) -> Vec<TelnetEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl TelnetObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &TelnetEvent) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A plain [`TelnetHandler`] assembled from parts.
#[derive(Clone)]
pub struct TelnetServices {
    observer: Arc<dyn TelnetObserver>,
    auth: Arc<dyn AuthPolicy>,
    backend: Arc<dyn SessionBackend>,
    shutdown: CancellationToken,
    tls: Option<Arc<dyn TlsUpgrader>>,
}

impl Default for TelnetServices {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetServices {
    /// No observer, [`RejectAll`] credentials and a [`RefusingBackend`] with no message.
    pub fn new() -> Self {
        Self {
            observer: Arc::new(NullObserver),
            auth: Arc::new(RejectAll),
            backend: Arc::new(RefusingBackend {
                message: Bytes::new(),
            }),
            shutdown: CancellationToken::new(),
            tls: None,
        }
    }

    /// Sets the TLS upgrader used by `START_TLS`.
    pub fn with_tls_upgrader(mut self, t: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(t);
        self
    }

    /// Sets the event observer.
    pub fn with_observer(mut self, o: Arc<dyn TelnetObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the credential policy.
    pub fn with_auth_policy(mut self, a: Arc<dyn AuthPolicy>) -> Self {
        self.auth = a;
        self
    }

    /// Sets the session backend.
    pub fn with_backend(mut self, b: Arc<dyn SessionBackend>) -> Self {
        self.backend = b;
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl TelnetHandler for TelnetServices {
    fn on_event(&self, conn: &ConnInfo, event: &TelnetEvent) {
        self.observer.on_event(conn, event);
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }
    fn backend(&self) -> &dyn SessionBackend {
        self.backend.as_ref()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_deref()
    }
}
