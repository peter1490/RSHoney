//! The caller's side: telemetry sink and the services the engine needs.

use std::sync::{Arc, Mutex};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll};
use tokio::sync::watch;

use crate::events::KdcEvent;
use crate::principal::PrincipalStore;
use crate::state::DecoyState;

/// Everything the engine calls back into. [`KdcServices`] is a ready-made implementation.
pub trait KdcHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &KdcEvent);
    /// Verdict on attempts against principals without planted keys, and source of passwords
    /// for principals declared `password_from_auth_policy`.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// The principal directory.
    fn principals(&self) -> &dyn PrincipalStore;
    /// The decoy's shared state (its generated keys, budgets, counters).
    fn state(&self) -> &DecoyState;
    /// Resolves when stream connections should stop. Must be level-triggered.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}

/// Receives events.
pub trait KdcObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &KdcEvent);
}

/// Drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl KdcObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &KdcEvent) {}
}

/// Keeps events in memory, up to a capacity. For tests.
#[derive(Clone, Debug)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<(ConnInfo, KdcEvent)>>>,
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
    pub fn events(&self) -> Vec<KdcEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(_, e)| e.clone())
            .collect()
    }

    /// Events with their connection.
    pub fn entries(&self) -> Vec<(ConnInfo, KdcEvent)> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Forgets recorded events.
    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl KdcObserver for EventLog {
    fn on_event(&self, conn: &ConnInfo, event: &KdcEvent) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push((conn.clone(), event.clone()));
        }
    }
}

/// A plain [`KdcHandler`] assembled from parts.
#[derive(Clone)]
pub struct KdcServices {
    observer: Arc<dyn KdcObserver>,
    auth: Arc<dyn AuthPolicy>,
    store: Arc<dyn PrincipalStore>,
    state: Arc<DecoyState>,
    shutdown_tx: Arc<watch::Sender<bool>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl KdcServices {
    /// Services over `store` and `state`, with [`RejectAll`] and no observer.
    pub fn new(store: Arc<dyn PrincipalStore>, state: Arc<DecoyState>) -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            observer: Arc::new(NullObserver),
            auth: Arc::new(RejectAll),
            store,
            state,
            shutdown_tx: Arc::new(tx),
            shutdown_rx: rx,
        }
    }

    /// Sets the observer.
    pub fn with_observer(mut self, o: Arc<dyn KdcObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the auth policy.
    pub fn with_auth_policy(mut self, a: Arc<dyn AuthPolicy>) -> Self {
        self.auth = a;
        self
    }

    /// Asks every connection to stop.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl KdcHandler for KdcServices {
    fn on_event(&self, conn: &ConnInfo, event: &KdcEvent) {
        self.observer.on_event(conn, event);
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }

    fn principals(&self) -> &dyn PrincipalStore {
        self.store.as_ref()
    }

    fn state(&self) -> &DecoyState {
        &self.state
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        let mut rx = self.shutdown_rx.clone();
        Box::pin(async move {
            loop {
                if *rx.borrow() {
                    return;
                }
                if rx.changed().await.is_err() {
                    // Sender gone: never shut down.
                    std::future::pending::<()>().await;
                }
            }
        })
    }
}
