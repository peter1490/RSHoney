//! The caller's side of a connection: telemetry, the services the engines need, and the sink
//! for appended messages.

use std::sync::{Arc, Mutex, PoisonError};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader, TokenExchangeFactory};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::events::MailboxEvent;
use crate::store::MailStore;

/// Everything the engines call back into. [`MailboxServices`] is a ready-made implementation.
pub trait MailboxHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &MailboxEvent);
    /// TLS upgrader for STARTTLS/STLS. `None`: the persona's `unavailable` response.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// Verdict on captured credentials.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// NTLM / GSSAPI exchanges. `None`: those mechanisms are unsupported.
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;
    /// The mailbox backend.
    fn mail_store(&self) -> &dyn MailStore;
    /// Destination of appended messages (streamed as they arrive).
    fn append_sink(&self) -> &dyn AppendSink;
    /// Resolves when the engine should stop: it sends the persona's shutdown response at the
    /// next read. Must be level-triggered (a fresh call after the signal resolves at once).
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}

/// What the client declared about an appended message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendInfo {
    /// Session principal.
    pub principal: String,
    /// Destination mailbox (decoded).
    pub folder: String,
    /// Flags given.
    pub flags: Vec<String>,
    /// Date-time given, as sent.
    pub internal_date: Option<String>,
    /// Literal size.
    pub declared_size: u64,
}

/// How an append ended, handed to [`AppendWriter::finish`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendOutcome {
    /// Bytes received.
    pub received: u64,
    /// SHA-256 of the received bytes, lower-case hex.
    pub sha256: String,
    /// All declared bytes arrived.
    pub complete: bool,
}

/// Failure of the append sink. The append still completes for the client.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("append sink error: {0}")]
pub struct SinkError(pub String);

/// Receives appended messages (quarantine, object store, test double).
pub trait AppendSink: Send + Sync + 'static {
    /// Starts a message, before its first byte is read.
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        info: &'a AppendInfo,
    ) -> BoxFuture<'a, Result<Box<dyn AppendWriter>, SinkError>>;
}

/// One message being written.
pub trait AppendWriter: Send {
    /// Appends raw bytes.
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>>;
    /// Ends the message. Always called once, also for interrupted transfers.
    fn finish(self: Box<Self>, outcome: AppendOutcome) -> BoxFuture<'static, ()>;
}

/// A message kept by [`MemoryAppendSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendedMessage {
    /// Where it came from.
    pub conn: ConnInfo,
    /// What the client declared.
    pub info: AppendInfo,
    /// Bytes kept (at most the sink's budget).
    pub data: Vec<u8>,
    /// How it ended.
    pub outcome: Option<AppendOutcome>,
}

#[derive(Debug, Default)]
struct SinkInner {
    messages: Vec<AppendedMessage>,
    kept: usize,
}

/// A sink that keeps messages in memory up to a byte budget. For tests and small setups.
#[derive(Debug, Clone)]
pub struct MemoryAppendSink {
    inner: Arc<Mutex<SinkInner>>,
    budget: usize,
}

impl MemoryAppendSink {
    /// A sink keeping at most `budget` bytes in total.
    pub fn new(budget: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SinkInner::default())),
            budget,
        }
    }

    /// Messages received so far.
    pub fn messages(&self) -> Vec<AppendedMessage> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .messages
            .clone()
    }
}

struct MemoryWriter {
    inner: Arc<Mutex<SinkInner>>,
    index: usize,
    budget: usize,
}

impl AppendSink for MemoryAppendSink {
    fn open<'a>(
        &'a self,
        conn: &'a ConnInfo,
        info: &'a AppendInfo,
    ) -> BoxFuture<'a, Result<Box<dyn AppendWriter>, SinkError>> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.messages.push(AppendedMessage {
            conn: conn.clone(),
            info: info.clone(),
            data: Vec::new(),
            outcome: None,
        });
        let index = g.messages.len() - 1;
        let w = MemoryWriter {
            inner: self.inner.clone(),
            index,
            budget: self.budget,
        };
        Box::pin(async move { Ok(Box::new(w) as Box<dyn AppendWriter>) })
    }
}

impl AppendWriter for MemoryWriter {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let room = self.budget.saturating_sub(g.kept);
        let take = room.min(chunk.len());
        if let Some(m) = g.messages.get_mut(self.index) {
            m.data.extend_from_slice(chunk.get(..take).unwrap_or(&[]));
        }
        g.kept = g.kept.saturating_add(take);
        Box::pin(async { Ok(()) })
    }

    fn finish(self: Box<Self>, outcome: AppendOutcome) -> BoxFuture<'static, ()> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(m) = g.messages.get_mut(self.index) {
            m.outcome = Some(outcome);
        }
        Box::pin(async {})
    }
}

/// A sink that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullAppendSink;

struct NullWriter;

impl AppendSink for NullAppendSink {
    fn open<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _info: &'a AppendInfo,
    ) -> BoxFuture<'a, Result<Box<dyn AppendWriter>, SinkError>> {
        Box::pin(async { Ok(Box::new(NullWriter) as Box<dyn AppendWriter>) })
    }
}

impl AppendWriter for NullWriter {
    fn write<'a>(&'a mut self, _chunk: &'a [u8]) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
    fn finish(self: Box<Self>, _outcome: AppendOutcome) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

/// Receives events.
pub trait MailboxObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &MailboxEvent);
}

/// An observer that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl MailboxObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &MailboxEvent) {}
}

/// An observer that keeps events in memory, up to `capacity`. For tests.
#[derive(Debug, Clone)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<MailboxEvent>>>,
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
    pub fn events(&self) -> Vec<MailboxEvent> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl MailboxObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &MailboxEvent) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A plain [`MailboxHandler`] assembled from parts.
#[derive(Clone)]
pub struct MailboxServices {
    observer: Arc<dyn MailboxObserver>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    auth: Arc<dyn AuthPolicy>,
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    store: Arc<dyn MailStore>,
    sink: Arc<dyn AppendSink>,
    shutdown: CancellationToken,
}

impl MailboxServices {
    /// Services over `store`, with no TLS, no token exchange, [`RejectAll`] credentials,
    /// [`NullAppendSink`] and no observer.
    pub fn new(store: Arc<dyn MailStore>) -> Self {
        Self {
            observer: Arc::new(NullObserver),
            tls: None,
            auth: Arc::new(RejectAll),
            tokens: None,
            store,
            sink: Arc::new(NullAppendSink),
            shutdown: CancellationToken::new(),
        }
    }

    /// Sets the event observer.
    pub fn with_observer(mut self, o: Arc<dyn MailboxObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the STARTTLS/STLS upgrader.
    pub fn with_tls(mut self, t: Arc<dyn TlsUpgrader>) -> Self {
        self.tls = Some(t);
        self
    }

    /// Sets the credential policy.
    pub fn with_auth_policy(mut self, a: Arc<dyn AuthPolicy>) -> Self {
        self.auth = a;
        self
    }

    /// Sets the NTLM / GSSAPI exchange factory.
    pub fn with_token_exchange(mut self, t: Arc<dyn TokenExchangeFactory>) -> Self {
        self.tokens = Some(t);
        self
    }

    /// Sets the append sink.
    pub fn with_append_sink(mut self, s: Arc<dyn AppendSink>) -> Self {
        self.sink = s;
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl MailboxHandler for MailboxServices {
    fn on_event(&self, conn: &ConnInfo, event: &MailboxEvent) {
        self.observer.on_event(conn, event);
    }
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader> {
        self.tls.as_deref()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.auth.as_ref()
    }
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory> {
        self.tokens.as_deref()
    }
    fn mail_store(&self) -> &dyn MailStore {
        self.store.as_ref()
    }
    fn append_sink(&self) -> &dyn AppendSink {
        self.sink.as_ref()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
}
