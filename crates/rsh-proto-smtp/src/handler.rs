//! The caller's side of a connection: telemetry sink and the services the engine needs.

use std::sync::{Arc, Mutex};

use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, RejectAll, TlsUpgrader, TokenExchangeFactory};
use tokio_util::sync::CancellationToken;

use crate::events::SmtpEvent;
use crate::policy::{PersonaRecipientPolicy, RecipientPolicy};
use crate::sink::MailSink;

/// Everything the engine calls back into. [`SmtpServices`] is a ready-made implementation.
pub trait SmtpHandler: Send + Sync + 'static {
    /// Receives every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &SmtpEvent);
    /// TLS upgrader for STARTTLS. `None`: STARTTLS gets the persona's `unavailable` reply.
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    /// Verdict on captured credentials.
    fn auth_policy(&self) -> &dyn AuthPolicy;
    /// NTLM / GSSAPI exchanges. `None`: those mechanisms get the `unsupported` reply.
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;
    /// Verdict on recipients (RCPT, VRFY, EXPN).
    fn recipient_policy(&self) -> &dyn RecipientPolicy;
    /// Destination of submitted messages.
    fn mail_sink(&self) -> &dyn MailSink;
    /// Resolves when the engine should stop: it sends the persona's shutdown reply and closes
    /// at the next read. Must be level-triggered (a fresh call after the signal resolves at
    /// once); the engine calls it for each wait.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}

/// Receives events.
pub trait SmtpObserver: Send + Sync + 'static {
    /// Called for every event, in order. Must not block.
    fn on_event(&self, conn: &ConnInfo, event: &SmtpEvent);
}

/// An observer that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl SmtpObserver for NullObserver {
    fn on_event(&self, _conn: &ConnInfo, _event: &SmtpEvent) {}
}

/// An observer that keeps events in memory, up to `capacity`. For tests.
#[derive(Debug, Clone)]
pub struct EventLog {
    inner: Arc<Mutex<Vec<SmtpEvent>>>,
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
    pub fn events(&self) -> Vec<SmtpEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl SmtpObserver for EventLog {
    fn on_event(&self, _conn: &ConnInfo, event: &SmtpEvent) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.capacity {
            g.push(event.clone());
        }
    }
}

/// A plain [`SmtpHandler`] assembled from parts.
#[derive(Clone)]
pub struct SmtpServices {
    observer: Arc<dyn SmtpObserver>,
    tls: Option<Arc<dyn TlsUpgrader>>,
    auth: Arc<dyn AuthPolicy>,
    tokens: Option<Arc<dyn TokenExchangeFactory>>,
    recipients: Arc<dyn RecipientPolicy>,
    sink: Arc<dyn MailSink>,
    shutdown: CancellationToken,
}

impl SmtpServices {
    /// Services with the given sink, no TLS, no token exchange, [`RejectAll`] credentials,
    /// [`PersonaRecipientPolicy`] and no observer.
    pub fn new(sink: Arc<dyn MailSink>) -> Self {
        Self {
            observer: Arc::new(NullObserver),
            tls: None,
            auth: Arc::new(RejectAll),
            tokens: None,
            recipients: Arc::new(PersonaRecipientPolicy),
            sink,
            shutdown: CancellationToken::new(),
        }
    }

    /// Sets the event observer.
    pub fn with_observer(mut self, o: Arc<dyn SmtpObserver>) -> Self {
        self.observer = o;
        self
    }

    /// Sets the STARTTLS upgrader.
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

    /// Sets the recipient policy.
    pub fn with_recipient_policy(mut self, r: Arc<dyn RecipientPolicy>) -> Self {
        self.recipients = r;
        self
    }

    /// Uses `token` as the shutdown signal.
    pub fn with_shutdown(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }
}

impl SmtpHandler for SmtpServices {
    fn on_event(&self, conn: &ConnInfo, event: &SmtpEvent) {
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
    fn recipient_policy(&self) -> &dyn RecipientPolicy {
        self.recipients.as_ref()
    }
    fn mail_sink(&self) -> &dyn MailSink {
        self.sink.as_ref()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
}
