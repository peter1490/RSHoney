//! The caller's side of a connection: telemetry sink and the services the engine needs.

use std::sync::{Arc, Mutex};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader};
use tokio_util::sync::CancellationToken;

use crate::classify::{Classifier, Heuristics};
use crate::events::PgEvent;
use crate::responder::{MissResponder, QueryResponder};
use crate::upload::{NullUploadSink, UploadSink};

/// The heuristics table shipped with the crate (`heuristics/postgres.yaml`).
pub const DEFAULT_HEURISTICS: &str = include_str!("../heuristics/postgres.yaml");

/// Compiles [`DEFAULT_HEURISTICS`].
pub fn default_classifier() -> Arc<Classifier> {
    let compiled = serde_yaml_ng::from_str::<Heuristics>(DEFAULT_HEURISTICS)
        .ok()
        .and_then(|h| h.compile().ok());
    // The shipped table is tested; an empty table is the safe fallback.
    Arc::new(compiled.unwrap_or_else(Classifier::empty))
}

/// Whether a new connection may proceed past the startup packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Proceed.
    Accept,
    /// Answer with the persona's `too_many_connections` error.
    TooManyConnections,
}

/// Everything the engine calls back into. [`PgServices`] is a ready-made implementation.
pub trait PgHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &PgEvent);
    /// TLS upgrader. `None`: `SSLRequest` is answered `N` whatever the persona says.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// Verdict on captured credentials; honey passwords for challenge-response methods.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// Answers statements.
    fn responder(&self) -> &dyn QueryResponder;
    /// Statement classification table.
    fn classifier(&self) -> &Classifier;
    /// Destination of uploaded data.
    fn upload_sink(&self) -> &dyn UploadSink;
    /// Admission control (connection counting is the caller's business).
    fn admit(&self, _conn: &ConnInfo) -> Admission {
        Admission::Accept
    }
    /// Process id for `BackendKeyData` (`None`: drawn from the persona range).
    fn backend_pid(&self, _conn: &ConnInfo) -> Option<u32> {
        None
    }
    /// Resolves when the engine should stop. Must be level-triggered.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}

/// Receives events.
pub trait PgObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &PgEvent);
}

/// An observer that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl PgObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &PgEvent) {}
}

/// An observer that keeps events in memory, up to `capacity`. For tests.
#[derive(Debug, Clone)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<PgEvent>>>,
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
    pub fn events(&self) -> Vec<PgEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl PgObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &PgEvent) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A plain [`PgHandler`] assembled from parts.
#[derive(Clone)]
pub struct PgServices {
    observer: Arc<dyn PgObserver>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    auth: Arc<dyn AuthPolicy>,
    responder: Arc<dyn QueryResponder>,
    classifier: Arc<Classifier>,
    sink: Arc<dyn UploadSink>,
    admission: Admission,
    pid: Option<u32>,
    shutdown: CancellationToken,
}

impl Default for PgServices {
    fn default() -> Self {
        Self::new(Arc::new(MissResponder))
    }
}

impl PgServices {
    /// Services with the given responder, no TLS, [`RejectAll`] credentials, the shipped
    /// heuristics, a discarding upload sink and no observer.
    pub fn new(responder: Arc<dyn QueryResponder>) -> Self {
        Self {
            observer: Arc::new(NullObserver),
            tls: None,
            auth: Arc::new(RejectAll),
            responder,
            classifier: default_classifier(),
            sink: Arc::new(NullUploadSink),
            admission: Admission::Accept,
            pid: None,
            shutdown: CancellationToken::new(),
        }
    }

    /// Sets the event observer.
    pub fn with_observer(mut self, o: Arc<dyn PgObserver>) -> Self {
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

    /// Sets the classification table.
    pub fn with_classifier(mut self, c: Arc<Classifier>) -> Self {
        self.classifier = c;
        self
    }

    /// Sets the upload sink.
    pub fn with_upload_sink(mut self, s: Arc<dyn UploadSink>) -> Self {
        self.sink = s;
        self
    }

    /// Sets the admission verdict for every connection.
    pub fn with_admission(mut self, a: Admission) -> Self {
        self.admission = a;
        self
    }

    /// Uses a fixed process id.
    pub fn with_backend_pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl PgHandler for PgServices {
    fn on_event(&self, conn: &ConnInfo, event: &PgEvent) {
        self.observer.on_event(conn, event);
    }
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_deref()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }
    fn responder(&self) -> &dyn QueryResponder {
        self.responder.as_ref()
    }
    fn classifier(&self) -> &Classifier {
        &self.classifier
    }
    fn upload_sink(&self) -> &dyn UploadSink {
        self.sink.as_ref()
    }
    fn admit(&self, _conn: &ConnInfo) -> Admission {
        self.admission
    }
    fn backend_pid(&self, _conn: &ConnInfo) -> Option<u32> {
        self.pid
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_heuristics_compile() {
        let h: Heuristics = serde_yaml_ng::from_str(DEFAULT_HEURISTICS).expect("parses");
        let n = h.rules.len();
        assert!(n > 20);
        h.compile().expect("compiles");
    }
}
