//! The caller's side of a connection: telemetry and the services the engine needs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader, TokenExchangeFactory};
use tokio_util::sync::CancellationToken;

use crate::codec::bulk::BulkLoad;
use crate::events::TdsEvent;
use crate::responder::{BatchResponder, NoResponder, SessionView};
use crate::sql::classify::ClassifierRules;

/// Everything the engine calls back into. [`TdsServices`] is a ready-made implementation.
pub trait TdsHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &TdsEvent);
    /// TLS upgrader. `None`: modes that need TLS end the connection after pre-login.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// TLS upgrader for strict (TLS-first) connections, whose TLS differs from the in-protocol
    /// kind: TDS 8.0 strict mode asks for TLS 1.3, TLS inside pre-login stops at 1.2. The
    /// default is [`TdsHandler::tls_upgrader`].
    fn strict_tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls_upgrader()
    }
    /// Verdict on credentials.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// NTLM / SPNEGO exchanges. `None`: integrated authentication is unavailable.
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;
    /// Answers batches and procedure calls.
    fn responder(&self) -> &dyn BatchResponder;
    /// Failed-login memory shared across connections (lockout).
    fn login_tracker(&self) -> &dyn LoginTracker;
    /// Statement classification table.
    fn classifier(&self) -> &ClassifierRules;
    /// Resolves when the engine should stop. Level-triggered: a fresh call after the signal
    /// resolves at once.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
    /// Relay to a real twin, used as the persona's `relay` mode says. `None`: no relay.
    fn relay(&self) -> Option<&dyn BatchRelay> {
        None
    }
    /// Receives the decoded data of every bulk load (`INSERT BULK`, `bcp`). Must not block.
    fn on_bulk_load(&self, _conn: &ConnInfo, _load: &BulkLoad) {}
}

/// A request handed to a [`BatchRelay`]: the client's message exactly as reassembled.
#[derive(Debug)]
pub struct RelayRequest<'a> {
    /// The connection.
    pub conn: &'a ConnInfo,
    /// Session state the engine keeps (database, options, transaction).
    pub session: &'a SessionView,
    /// Packet type of the message (`SQL_BATCH`, `RPC`).
    pub packet_type: u8,
    /// Status byte of its first packet (reset-connection bits).
    pub status: u8,
    /// The message payload (headers included).
    pub payload: &'a [u8],
    /// TDS version in use.
    pub tds_version: u32,
    /// SMP session the message came on (MARS).
    pub mars_session: Option<u16>,
}

/// What a relay answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayAnswer {
    /// Token-stream bytes to send as the response (the engine frames them).
    Respond {
        /// Tokens.
        tokens: Vec<u8>,
        /// Label for telemetry.
        rule: Option<String>,
    },
    /// No answer: the engine goes on as without a relay.
    Decline,
}

/// Passes requests to a real twin. One relay serves every connection; it keys its twin
/// sessions by [`ConnInfo::session_id`] and ends them on the `session_end` event.
pub trait BatchRelay: Send + Sync + 'static {
    /// Relays one request.
    fn relay<'a>(&'a self, req: &'a RelayRequest<'a>) -> BoxFuture<'a, RelayAnswer>;
}

/// Remembers failed logins per account across connections.
pub trait LoginTracker: Send + Sync + 'static {
    /// Failures for `account` since `now - window`.
    fn failures(&self, account: &str, now: SystemTime, window: Duration) -> u32;
    /// Records a failure.
    fn record_failure(&self, account: &str, now: SystemTime);
    /// Clears the failures of `account` after a success.
    fn record_success(&self, account: &str);
}

/// In-memory [`LoginTracker`] bounded in accounts and entries per account.
#[derive(Debug)]
pub struct MemoryLoginTracker {
    inner: Mutex<HashMap<String, Vec<SystemTime>>>,
    max_accounts: usize,
    max_entries: usize,
}

impl MemoryLoginTracker {
    /// A tracker keeping at most `max_accounts` accounts and `max_entries` failures each.
    pub fn new(max_accounts: usize, max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_accounts,
            max_entries,
        }
    }
}

impl Default for MemoryLoginTracker {
    fn default() -> Self {
        Self::new(10_000, 64)
    }
}

impl LoginTracker for MemoryLoginTracker {
    fn failures(&self, account: &str, now: SystemTime, window: Duration) -> u32 {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let since = now.checked_sub(window).unwrap_or(SystemTime::UNIX_EPOCH);
        g.get(account).map_or(0, |v| {
            u32::try_from(v.iter().filter(|t| **t >= since).count()).unwrap_or(u32::MAX)
        })
    }

    fn record_failure(&self, account: &str, now: SystemTime) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.contains_key(account) && g.len() >= self.max_accounts {
            return;
        }
        let v = g.entry(account.to_owned()).or_default();
        if v.len() >= self.max_entries {
            v.remove(0);
        }
        v.push(now);
    }

    fn record_success(&self, account: &str) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.remove(account);
    }
}

/// Receives events.
pub trait TdsObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &TdsEvent);
    /// Called with the decoded data of every bulk load. Must not block.
    fn on_bulk_load(&self, _conn: &ConnInfo, _load: &BulkLoad) {}
}

/// Drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl TdsObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &TdsEvent) {}
}

/// Keeps events in memory up to a capacity. For tests.
#[derive(Clone, Debug)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<TdsEvent>>>,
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

    /// Events so far.
    pub fn events(&self) -> Vec<TdsEvent> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TdsObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &TdsEvent) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A [`TdsHandler`] assembled from parts.
#[derive(Clone)]
pub struct TdsServices {
    observer: Arc<dyn TdsObserver>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    strict_tls: Option<Arc<dyn TlsUpgrader>>,
    auth: Arc<dyn AuthPolicy>,
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    responder: Arc<dyn BatchResponder>,
    tracker: Arc<dyn LoginTracker>,
    classifier: Arc<ClassifierRules>,
    shutdown: CancellationToken,
    relay: Option<Arc<dyn BatchRelay>>,
}

impl TdsServices {
    /// Services with no observer, no TLS, [`RejectAll`], no token exchange, [`NoResponder`],
    /// a [`MemoryLoginTracker`] and the given classification table.
    pub fn new(classifier: Arc<ClassifierRules>) -> Self {
        Self {
            observer: Arc::new(NullObserver),
            tls: None,
            strict_tls: None,
            auth: Arc::new(RejectAll),
            tokens: None,
            responder: Arc::new(NoResponder),
            tracker: Arc::new(MemoryLoginTracker::default()),
            classifier,
            shutdown: CancellationToken::new(),
            relay: None,
        }
    }

    /// Sets the relay to a real twin.
    pub fn with_relay(mut self, r: Arc<dyn BatchRelay>) -> Self {
        self.relay = Some(r);
        self
    }

    /// Sets the observer.
    pub fn with_observer(mut self, o: Arc<dyn TdsObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the TLS upgrader.
    pub fn with_tls(mut self, t: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(t);
        self
    }

    /// Sets a TLS upgrader of its own for strict (TLS-first) connections.
    pub fn with_strict_tls(mut self, t: Arc<dyn TlsUpgrader>) -> Self {
        self.strict_tls = Some(t);
        self
    }

    /// Sets the credential policy.
    pub fn with_auth_policy(mut self, a: Arc<dyn AuthPolicy>) -> Self {
        self.auth = a;
        self
    }

    /// Sets the token-exchange factory.
    pub fn with_token_exchange(mut self, t: Arc<dyn TokenExchangeFactory>) -> Self {
        self.tokens = Some(t);
        self
    }

    /// Sets the responder.
    pub fn with_responder(mut self, r: Arc<dyn BatchResponder>) -> Self {
        self.responder = r;
        self
    }

    /// Sets the login tracker (share one across connections for lockout).
    pub fn with_login_tracker(mut self, t: Arc<dyn LoginTracker>) -> Self {
        self.tracker = t;
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl TdsHandler for TdsServices {
    fn on_event(&self, conn: &ConnInfo, event: &TdsEvent) {
        self.observer.on_event(conn, event);
    }
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_deref()
    }
    fn strict_tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.strict_tls.as_deref().or(self.tls.as_deref())
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.tokens.as_deref()
    }
    fn responder(&self) -> &dyn BatchResponder {
        self.responder.as_ref()
    }
    fn login_tracker(&self) -> &dyn LoginTracker {
        self.tracker.as_ref()
    }
    fn classifier(&self) -> &ClassifierRules {
        &self.classifier
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
    fn relay(&self) -> Option<&dyn BatchRelay> {
        self.relay.as_deref()
    }
    fn on_bulk_load(&self, conn: &ConnInfo, load: &BulkLoad) {
        self.observer.on_bulk_load(conn, load);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_counts_within_window() {
        let t = MemoryLoginTracker::new(1, 2);
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        t.record_failure("sa", t0);
        t.record_failure("sa", t0 + Duration::from_secs(10));
        t.record_failure("sa", t0 + Duration::from_secs(20));
        t.record_failure("other", t0);
        assert_eq!(
            t.failures("sa", t0 + Duration::from_secs(20), Duration::from_secs(15)),
            2
        );
        assert_eq!(t.failures("other", t0, Duration::from_secs(15)), 0);
        t.record_success("sa");
        assert_eq!(t.failures("sa", t0, Duration::from_secs(100)), 0);
    }
}
