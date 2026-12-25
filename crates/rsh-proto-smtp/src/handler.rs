//! The caller's side of a connection: telemetry sink and the services the engine needs.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    /// Counts open connections per client, for `limits.client_connections`. It must be the
    /// same counter for every connection of a listener. `None`: no limit is applied.
    fn connection_counter(&self) -> Option<&Arc<ConnectionCounter>> {
        None
    }
    /// Resolves when the engine should stop: it sends the persona's shutdown reply and closes
    /// at the next read. Must be level-triggered (a fresh call after the signal resolves at
    /// once); the engine calls it for each wait.
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}

/// What `limits.client_rates` counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Rated {
    Connection,
    Auth,
    Mail,
    Recipient,
    TlsSession,
}

/// Most windows of rates kept. When they are all in use, a client that has none is not
/// limited until some have run out.
const MAX_RATE_WINDOWS: usize = 1 << 16;

/// One running window.
#[derive(Debug)]
struct Window {
    /// When its first event was counted, on the sessions' monotonic clock.
    start: Duration,
    length: Duration,
    count: u32,
}

impl Window {
    fn over(&self, now: Duration) -> bool {
        now.saturating_sub(self.start) > self.length
    }
}

#[derive(Debug, Default)]
struct Windows {
    open: HashMap<(Rated, u16, IpAddr), Window>,
    /// When the windows that have run out were last removed.
    swept: Duration,
}

/// Most client addresses whose failures are remembered. When all are in use, a client with
/// none is given no penalty until records have run out.
const MAX_PENALTIES: usize = 1 << 16;

/// What is held against one address for `auth.failure_penalty`.
#[derive(Debug)]
struct Penalty {
    count: u32,
    /// When the count was last raised, on the sessions' monotonic clock.
    raised: Duration,
    /// The record is dropped after this long without a raise.
    kept: Duration,
    /// Digests of the last attempts that raised it, newest last.
    attempts: std::collections::VecDeque<u64>,
}

impl Penalty {
    fn expired(&self, now: Duration) -> bool {
        now.saturating_sub(self.raised) >= self.kept
    }
}

#[derive(Debug, Default)]
struct Penalties {
    of: HashMap<IpAddr, Penalty>,
    swept: Duration,
}

/// The connections open now, per server port and client address, how often each client has
/// done what `limits.client_rates` counts, and the failures `auth.failure_penalty` holds
/// against it. A connection is held only while it lasts.
///
/// The rate windows and the penalties are timed with the sessions'
/// [`rsh_base::Env::monotonic`]: every session that shares a counter must share the clock
/// too.
#[derive(Debug, Default)]
pub struct ConnectionCounter {
    open: Mutex<HashMap<(u16, IpAddr), u32>>,
    rates: Mutex<Windows>,
    penalties: Mutex<Penalties>,
}

impl ConnectionCounter {
    /// Counts one event and returns how many the current window holds, this one included.
    pub(crate) fn record(
        &self,
        what: Rated,
        port: u16,
        client: IpAddr,
        now: Duration,
        length: Duration,
    ) -> u32 {
        let mut rates = self.rates.lock().unwrap_or_else(|e| e.into_inner());
        let key = (what, port, client);
        if rates.open.len() >= MAX_RATE_WINDOWS && !rates.open.contains_key(&key) {
            // At most once a second: a full table must not make every event scan it.
            if now.saturating_sub(rates.swept) >= Duration::from_secs(1) {
                rates.swept = now;
                rates.open.retain(|_, w| !w.over(now));
            }
            if rates.open.len() >= MAX_RATE_WINDOWS {
                return 1;
            }
        }
        let window = rates.open.entry(key).or_insert(Window {
            start: now,
            length,
            count: 0,
        });
        if window.over(now) {
            window.start = now;
            window.count = 0;
        }
        window.length = length;
        window.count = window.count.saturating_add(1);
        window.count
    }

    /// The failures counted against `client`: none once `forget` has passed since the last.
    pub(crate) fn penalty(&self, client: IpAddr, now: Duration, forget: Duration) -> u32 {
        let penalties = self.penalties.lock().unwrap_or_else(|e| e.into_inner());
        penalties
            .of
            .get(&client)
            .filter(|p| !p.expired(now) && now.saturating_sub(p.raised) < forget)
            .map_or(0, |p| p.count)
    }

    /// Counts a failed attempt of `client`, who had `seen` counted against it when it began:
    /// its count becomes `seen + 1`, unless `attempt` has raised it before.
    pub(crate) fn penalise(
        &self,
        client: IpAddr,
        now: Duration,
        seen: u32,
        attempt: Option<u64>,
        remembered: usize,
        kept: Duration,
    ) {
        let mut penalties = self.penalties.lock().unwrap_or_else(|e| e.into_inner());
        if penalties.of.len() >= MAX_PENALTIES && !penalties.of.contains_key(&client) {
            // At most once a second, as for the rates.
            if now.saturating_sub(penalties.swept) >= Duration::from_secs(1) {
                penalties.swept = now;
                penalties.of.retain(|_, p| !p.expired(now));
            }
            if penalties.of.len() >= MAX_PENALTIES {
                return;
            }
        }
        let p = penalties.of.entry(client).or_insert(Penalty {
            count: 0,
            raised: now,
            kept,
            attempts: std::collections::VecDeque::new(),
        });
        if p.expired(now) {
            p.count = 0;
            p.attempts.clear();
        }
        if let Some(a) = attempt {
            if p.attempts.contains(&a) {
                return;
            }
            p.attempts.push_back(a);
            while p.attempts.len() > remembered {
                p.attempts.pop_front();
            }
        }
        p.count = seen.saturating_add(1);
        p.raised = now;
        p.kept = kept;
    }

    /// `client` has authenticated: nothing is held against it.
    pub(crate) fn forgive(&self, client: IpAddr) {
        let mut penalties = self.penalties.lock().unwrap_or_else(|e| e.into_inner());
        penalties.of.remove(&client);
    }

    /// How many events the current window holds; nothing is counted.
    pub(crate) fn rate(&self, what: Rated, port: u16, client: IpAddr, now: Duration) -> u32 {
        let rates = self.rates.lock().unwrap_or_else(|e| e.into_inner());
        rates
            .open
            .get(&(what, port, client))
            .filter(|w| !w.over(now))
            .map_or(0, |w| w.count)
    }

    /// Counts one more connection of `client` to `port` until the slot is dropped.
    pub fn enter(self: &Arc<Self>, port: u16, client: IpAddr) -> ConnectionSlot {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry((port, client)).or_insert(0);
        *n = n.saturating_add(1);
        ConnectionSlot {
            counter: self.clone(),
            key: (port, client),
            count: *n,
        }
    }
}

/// One counted connection.
#[derive(Debug)]
pub struct ConnectionSlot {
    counter: Arc<ConnectionCounter>,
    key: (u16, IpAddr),
    count: u32,
}

impl ConnectionSlot {
    /// How many connections the client had open when this one was counted, itself included.
    pub fn count(&self) -> u32 {
        self.count
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut open = self.counter.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.remove(&self.key);
            }
        }
    }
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
    connections: Arc<ConnectionCounter>,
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
            connections: Arc::default(),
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
    fn connection_counter(&self) -> Option<&Arc<ConnectionCounter>> {
        Some(&self.connections)
    }

    fn mail_sink(&self) -> &dyn MailSink {
        self.sink.as_ref()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shutdown.cancelled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

    #[test]
    fn a_window_starts_with_its_first_event_and_runs_out() {
        let c = ConnectionCounter::default();
        let ten = Duration::from_secs(10);
        let at = Duration::from_secs;
        let count = |now| c.record(Rated::Mail, 25, IP, at(now), ten);
        assert_eq!(count(100), 1);
        assert_eq!(count(107), 2);
        // Ten seconds after the start is still the same window.
        assert_eq!(count(110), 3);
        assert_eq!(c.rate(Rated::Mail, 25, IP, at(110)), 3);
        assert_eq!(c.rate(Rated::Mail, 25, IP, at(111)), 0);
        assert_eq!(count(111), 1);
        // Each thing, port and client has a window of its own.
        assert_eq!(c.record(Rated::Auth, 25, IP, at(111), ten), 1);
        assert_eq!(c.record(Rated::Mail, 587, IP, at(111), ten), 1);
        let other = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 8));
        assert_eq!(c.record(Rated::Mail, 25, other, at(111), ten), 1);
    }

    #[test]
    fn failures_are_counted_per_attempt_and_forgotten() {
        let c = ConnectionCounter::default();
        let at = Duration::from_secs;
        let (forget, kept) = (at(15), at(3600));
        let fail = |now, seen, attempt| c.penalise(IP, at(now), seen, attempt, 2, kept);
        assert_eq!(c.penalty(IP, at(0), forget), 0);
        fail(0, 0, Some(1));
        assert_eq!(c.penalty(IP, at(14), forget), 1);
        assert_eq!(c.penalty(IP, at(15), forget), 0);
        // The same user and password raise nothing, however long ago they did.
        fail(20, 0, Some(1));
        assert_eq!(c.penalty(IP, at(20), forget), 0);
        fail(21, 0, Some(2));
        fail(22, 1, Some(3));
        assert_eq!(c.penalty(IP, at(22), forget), 2);
        // Two are remembered: the first counts again.
        fail(23, 2, Some(1));
        assert_eq!(c.penalty(IP, at(23), forget), 3);
        // A CRAM-MD5 failure has no password to tell it from another.
        fail(24, 3, None);
        fail(25, 4, None);
        assert_eq!(c.penalty(IP, at(25), forget), 5);
        c.forgive(IP);
        assert_eq!(c.penalty(IP, at(25), forget), 0);
        fail(26, 0, Some(3));
        assert_eq!(c.penalty(IP, at(26), forget), 1);
    }

    #[test]
    fn the_table_of_windows_is_bounded() {
        let c = ConnectionCounter::default();
        let ten = Duration::from_secs(10);
        let client = |n: u32| IpAddr::V4(std::net::Ipv4Addr::from(n));
        let rooms = u32::try_from(MAX_RATE_WINDOWS).unwrap();
        for n in 0..rooms {
            c.record(
                Rated::Connection,
                25,
                client(n),
                Duration::from_secs(1),
                ten,
            );
        }
        // No room: a new client is not limited, a known one still is.
        let late = client(rooms);
        for _ in 0..3 {
            assert_eq!(
                c.record(Rated::Connection, 25, late, Duration::from_secs(5), ten),
                1
            );
        }
        assert_eq!(
            c.record(
                Rated::Connection,
                25,
                client(0),
                Duration::from_secs(5),
                ten
            ),
            2
        );
        assert_eq!(c.rates.lock().unwrap().open.len(), MAX_RATE_WINDOWS);
        // Once windows have run out there is room again.
        assert_eq!(
            c.record(Rated::Connection, 25, late, Duration::from_secs(20), ten),
            1
        );
        assert_eq!(
            c.record(Rated::Connection, 25, late, Duration::from_secs(21), ten),
            2
        );
        assert!(c.rates.lock().unwrap().open.len() < 3);
    }
}
