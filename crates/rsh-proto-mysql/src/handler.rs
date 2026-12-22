//! The caller's side of a connection: telemetry sink and the services the engine needs.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader};
use tokio_util::sync::CancellationToken;

use crate::budget::PreAuthBudget;
use crate::classify::{Classifier, Heuristics};
use crate::events::MyEvent;
use crate::responder::{MissResponder, QueryResponder};
use crate::upload::{NullUploadSink, UploadSink};

/// The heuristics table shipped with the crate (`heuristics/mysql.yaml`).
pub const DEFAULT_HEURISTICS: &str = include_str!("../heuristics/mysql.yaml");

/// Compiles [`DEFAULT_HEURISTICS`].
pub fn default_classifier() -> Arc<Classifier> {
    let compiled = serde_yaml_ng::from_str::<Heuristics>(DEFAULT_HEURISTICS)
        .ok()
        .and_then(|h| h.compile().ok());
    // The shipped table is tested; an empty table is the safe fallback.
    Arc::new(compiled.unwrap_or_else(Classifier::empty))
}

/// Whether a new connection may proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Proceed.
    Accept,
    /// Answer with the persona's `too_many_connections` error.
    TooManyConnections,
}

/// Everything the engine calls back into. [`MyServices`] is a ready-made implementation.
pub trait MyHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &MyEvent);
    /// A credential event: `false` when it could not be kept. The engine cuts a password out
    /// of its other events only once a credential event that reports it was kept. Default:
    /// [`Self::on_event`], kept.
    fn on_credential(&self, conn: &ConnInfo, event: &MyEvent) -> bool {
        self.on_event(conn, event);
        true
    }
    /// Resolves when the handler can take more events; awaited before the engine handles the
    /// next message of the client. It must resolve within a bound. Default: at once.
    fn wait_for_room(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
    /// TLS upgrader. `None`: the `ssl` capability is withdrawn from the greeting.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// Verdict on captured credentials; honey passwords for challenge-response methods.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// Answers statements.
    fn responder(&self) -> &dyn QueryResponder;
    /// Statement classification table.
    fn classifier(&self) -> &Classifier;
    /// Destination of uploaded data.
    fn upload_sink(&self) -> &dyn UploadSink;
    /// The memory budget for connections that have not logged in. The default is one budget
    /// for the whole process.
    fn pre_auth_budget(&self) -> Arc<PreAuthBudget> {
        PreAuthBudget::process()
    }
    /// Admission control (connection counting is the caller's business).
    fn admit(&self, _conn: &ConnInfo) -> Admission {
        Admission::Accept
    }
    /// Connection id for the greeting (`None`: drawn from the persona range).
    fn connection_id(&self, _conn: &ConnInfo) -> Option<u32> {
        None
    }
    /// The next statement id of a server that numbers prepared statements across its
    /// connections (persona `mariadb.server_statement_ids`). `None`: each connection numbers
    /// its own.
    fn statement_id(&self, _conn: &ConnInfo) -> Option<u32> {
        None
    }
    /// Whether the `caching_sha2_password` cache holds `user` (persona `fast_auth: cached`).
    /// The cache is shared by the connections of one server; the default holds nothing.
    fn auth_cache_contains(&self, _user: &str) -> bool {
        false
    }
    /// Records a successful full authentication of `user`.
    fn auth_cache_insert(&self, _user: &str) {}
    /// Empties the cache (the `flush_auth_cache` effect, `FLUSH PRIVILEGES` on a real server).
    fn auth_cache_flush(&self) {}
    /// Resolves when the engine should stop. Must be level-triggered.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}

/// Receives events.
pub trait MyObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &MyEvent);
}

/// An observer that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl MyObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &MyEvent) {}
}

/// An observer that keeps events in memory, up to `capacity`. For tests.
#[derive(Debug, Clone)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<MyEvent>>>,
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
    pub fn events(&self) -> Vec<MyEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl MyObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &MyEvent) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A plain [`MyHandler`] assembled from parts.
#[derive(Clone)]
pub struct MyServices {
    observer: Arc<dyn MyObserver>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    auth: Arc<dyn AuthPolicy>,
    responder: Arc<dyn QueryResponder>,
    classifier: Arc<Classifier>,
    sink: Arc<dyn UploadSink>,
    pre_auth: Arc<PreAuthBudget>,
    admission: Admission,
    conn_id: Option<u32>,
    next_id: Option<Arc<AtomicU32>>,
    next_statement: Arc<AtomicU32>,
    auth_cache: Option<Arc<AuthCache>>,
    shutdown: CancellationToken,
}

/// Accounts that completed a full `caching_sha2_password` authentication, bounded.
#[derive(Debug)]
struct AuthCache {
    users: Mutex<BTreeSet<String>>,
    capacity: usize,
}

impl Default for MyServices {
    fn default() -> Self {
        Self::new(Arc::new(MissResponder))
    }
}

impl MyServices {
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
            pre_auth: PreAuthBudget::process(),
            admission: Admission::Accept,
            conn_id: None,
            next_id: None,
            next_statement: Arc::new(AtomicU32::new(1)),
            auth_cache: None,
            shutdown: CancellationToken::new(),
        }
    }

    /// Sets the event observer.
    pub fn with_observer(mut self, o: Arc<dyn MyObserver>) -> Self {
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

    /// Gives the connections served with these services their own budget for bytes held
    /// before login, instead of the process-wide one.
    pub fn with_pre_auth_budget(mut self, b: Arc<PreAuthBudget>) -> Self {
        self.pre_auth = b;
        self
    }

    /// Sets the admission verdict for every connection.
    pub fn with_admission(mut self, a: Admission) -> Self {
        self.admission = a;
        self
    }

    /// Uses a fixed connection id.
    pub fn with_connection_id(mut self, id: u32) -> Self {
        self.conn_id = Some(id);
        self
    }

    /// Numbers connections in order from `first` (as a server counts its threads); clones
    /// of these services share the counter. Overrides [`MyServices::with_connection_id`].
    pub fn with_sequential_ids(mut self, first: u32) -> Self {
        self.next_id = Some(Arc::new(AtomicU32::new(first)));
        self
    }

    /// Keeps a `caching_sha2_password` authentication cache of at most `capacity` accounts,
    /// shared by clones of these services (used by personas with `fast_auth: cached`).
    pub fn with_auth_cache(mut self, capacity: usize) -> Self {
        self.auth_cache = Some(Arc::new(AuthCache {
            users: Mutex::new(BTreeSet::new()),
            capacity,
        }));
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl MyHandler for MyServices {
    fn on_event(&self, conn: &ConnInfo, event: &MyEvent) {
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
    fn pre_auth_budget(&self) -> Arc<PreAuthBudget> {
        Arc::clone(&self.pre_auth)
    }
    fn admit(&self, _conn: &ConnInfo) -> Admission {
        self.admission
    }
    fn connection_id(&self, _conn: &ConnInfo) -> Option<u32> {
        match &self.next_id {
            Some(n) => Some(n.fetch_add(1, Ordering::Relaxed)),
            None => self.conn_id,
        }
    }
    fn statement_id(&self, _conn: &ConnInfo) -> Option<u32> {
        Some(self.next_statement.fetch_add(1, Ordering::Relaxed))
    }
    fn auth_cache_contains(&self, user: &str) -> bool {
        self.auth_cache.as_ref().is_some_and(|c| {
            c.users
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(user)
        })
    }
    fn auth_cache_insert(&self, user: &str) {
        if let Some(c) = &self.auth_cache {
            let mut g = c
                .users
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.len() < c.capacity || g.contains(user) {
                g.insert(user.to_owned());
            }
        }
    }
    fn auth_cache_flush(&self) {
        if let Some(c) = &self.auth_cache {
            c.users
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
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
