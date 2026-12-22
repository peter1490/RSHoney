//! The caller's side of a connection: telemetry sink and the services the engine needs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader, TokenExchangeFactory};
use tokio::sync::Notify;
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
    /// A credential event: `false` when it could not be kept. The engine cuts a password out
    /// of its other events only once a credential event that reports it was kept. Default:
    /// [`Self::on_event`], kept.
    fn on_credential(&self, conn: &ConnInfo, event: &PgEvent) -> bool {
        self.on_event(conn, event);
        true
    }
    /// Resolves when the handler can take more events; awaited before the engine handles the
    /// next message of the client. It must resolve within a bound. Default: at once.
    fn wait_for_room(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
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
    /// Token exchange for GSSAPI and SSPI authentication (NTLM, SPNEGO). `None`: the first
    /// token is captured and the policy decides on it alone.
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        None
    }
    /// The session sent `BackendKeyData` with this key: the caller may register it to route
    /// cancel requests that other connections carry (see [`CancelRegistry`]).
    fn on_backend_key(&self, _conn: &ConnInfo, _pid: u32, _secret: &[u8]) {}
    /// A session that sent `BackendKeyData` ended.
    fn on_backend_end(&self, _conn: &ConnInfo, _pid: u32) {}
    /// A `CancelRequest` arrived on `conn` (which then closes). The caller may cancel the
    /// statement of the session that owns the key (see [`CancelRegistry::cancel`]).
    fn on_cancel_request(&self, _conn: &ConnInfo, _pid: u32, _secret: &[u8]) {}
    /// Resolves when a cancel request for the session on `conn` arrives. The engine polls it
    /// only while a statement waits (pacing, responder), and acts on it only when the persona
    /// defines `query_canceled`. Default: never.
    fn cancel_signal(&self, _conn: &ConnInfo) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

/// Routes cancel requests between connections: sessions register their backend key, a
/// cancel request with a matching key wakes the session's [`PgHandler::cancel_signal`].
/// Bounded: past `capacity` sessions, new keys are not registered (their cancels are only
/// recorded).
#[derive(Debug)]
pub struct CancelRegistry {
    capacity: usize,
    inner: Mutex<CancelInner>,
}

#[derive(Debug, Default)]
struct CancelInner {
    by_key: HashMap<(u32, Vec<u8>), String>,
    by_session: HashMap<String, (u32, Vec<u8>, Arc<Notify>)>,
}

impl CancelRegistry {
    /// A registry for at most `capacity` sessions at once.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Mutex::new(CancelInner::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CancelInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers the key of the session `session_id`. Returns `false` when full.
    pub fn register(&self, session_id: &str, pid: u32, secret: &[u8]) -> bool {
        let mut g = self.lock();
        if let Some((p, s, _)) = g.by_session.remove(session_id) {
            g.by_key.remove(&(p, s));
        }
        if g.by_session.len() >= self.capacity {
            return false;
        }
        g.by_key
            .insert((pid, secret.to_vec()), session_id.to_owned());
        g.by_session.insert(
            session_id.to_owned(),
            (pid, secret.to_vec(), Arc::new(Notify::new())),
        );
        true
    }

    /// Forgets the session.
    pub fn unregister(&self, session_id: &str) {
        let mut g = self.lock();
        if let Some((p, s, _)) = g.by_session.remove(session_id) {
            g.by_key.remove(&(p, s));
        }
    }

    /// Wakes the session that owns `(pid, secret)`, if any is registered and waiting.
    /// Returns whether the key matched a session.
    pub fn cancel(&self, pid: u32, secret: &[u8]) -> bool {
        let g = self.lock();
        let Some(session) = g.by_key.get(&(pid, secret.to_vec())) else {
            return false;
        };
        if let Some((_, _, n)) = g.by_session.get(session) {
            n.notify_waiters();
        }
        true
    }

    /// Number of registered sessions.
    pub fn len(&self) -> usize {
        self.lock().by_session.len()
    }

    /// No session is registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A future that resolves at the next cancel of `session_id` (never, when it is not
    /// registered).
    pub fn signal(&self, session_id: &str) -> BoxFuture<'static, ()> {
        let n = self
            .lock()
            .by_session
            .get(session_id)
            .map(|(_, _, n)| n.clone());
        Box::pin(async move {
            match n {
                Some(n) => n.notified().await,
                None => std::future::pending().await,
            }
        })
    }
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
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    cancels: Option<Arc<CancelRegistry>>,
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
            tokens: None,
            cancels: None,
        }
    }

    /// Sets the token exchange used by GSSAPI and SSPI authentication.
    pub fn with_token_exchange(mut self, t: Arc<dyn TokenExchangeFactory>) -> Self {
        self.tokens = Some(t);
        self
    }

    /// Routes cancel requests between the connections served with these services.
    pub fn with_cancel_registry(mut self, r: Arc<CancelRegistry>) -> Self {
        self.cancels = Some(r);
        self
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
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.tokens.as_deref()
    }
    fn on_backend_key(&self, conn: &ConnInfo, pid: u32, secret: &[u8]) {
        if let Some(r) = &self.cancels {
            r.register(&conn.session_id, pid, secret);
        }
    }
    fn on_backend_end(&self, conn: &ConnInfo, _pid: u32) {
        if let Some(r) = &self.cancels {
            r.unregister(&conn.session_id);
        }
    }
    fn on_cancel_request(&self, _conn: &ConnInfo, pid: u32, secret: &[u8]) {
        if let Some(r) = &self.cancels {
            r.cancel(pid, secret);
        }
    }
    fn cancel_signal(&self, conn: &ConnInfo) -> BoxFuture<'_, ()> {
        match &self.cancels {
            Some(r) => r.signal(&conn.session_id),
            None => Box::pin(std::future::pending()),
        }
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
