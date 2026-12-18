//! Data listeners: a second connection a session asks the node for, on the decoy's own
//! address (FTP passive mode, and any protocol that tells the client to open a second
//! connection back to the server).
//!
//! Services never bind. A session asks [`SessionCtx::data_listeners`] (a [`DataListeners`])
//! for a [`DataListener`]; the node opens it through the frontend's [`DataBinder`] on the
//! decoy address the session was reached on, with a port from `frontend.data_listeners`
//! (a range of the node configuration, narrowed by the request), and enforces:
//!
//! * **one connection** per listener; the listener closes as soon as it has it;
//! * **peer**: by default only a connection from the control connection's peer address is
//!   handed over; others are closed at once, noted in the recording and counted
//!   (`data_connections_foreign_refused`), and the listener keeps waiting (at most
//!   `max_foreign_per_listener` of them). A request may accept any peer
//!   ([`DataListenRequest::any_peer`]), the connection is then flagged
//!   ([`DataConnection::foreign`]);
//! * **time**: the listener closes at its time limit (the request's, capped by `max_wait_ms`)
//!   whether or not anybody waits on it;
//! * **bounds**: listeners and their connections open at once per session
//!   (`max_open_per_session`) and per node (`max_open_per_node`), listeners over a session's
//!   life (`max_per_session`); refusals are counted (`data_listeners_refused`);
//! * **recording**: the accepted stream is recorded in the session like the session's own
//!   stream (a wire stream of its own, labelled), and ends with the session: once
//!   `ctx.cancel` fires, reads and writes on it fail and pending listeners close.
//!
//! Two traits, so that every frontend offers the same hook: a frontend implements
//! [`DataBinder`] (open a listener on a logical decoy address; [`SocketDataBinder`] for
//! kernel sockets) and returns it from [`super::Frontend::data_binder`]; the node wraps it in
//! a [`DataListenerHub`] that applies the rules above and hands each session a
//! [`DataListeners`]. A test or another frontend may also implement [`DataListeners`]
//! directly.
//!
//! [`SessionCtx::data_listeners`]: crate::services::SessionCtx::data_listeners

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, Transport};
use rsh_recorder::{Initiator, Layer, SessionHandle, StreamId, StreamSpec};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::{Accepted, Endpoint};
use crate::config::FrontendConfig;
use crate::metrics::Metrics;

/// Longest label kept for a recorded data stream.
const MAX_LABEL: usize = 64;
/// Pause after a failed `accept` (out of descriptors and similar), so a listener never spins.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(20);

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// `frontend.data_listeners`: where and how many data listeners the node opens.
///
/// None of these values is visible to an attacker beyond the port chosen, and a service
/// narrows the port range to its persona's (rule R1); they bound what the node spends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DataListenerConfig {
    /// Whether sessions may open data listeners at all.
    pub enabled: bool,
    /// Lowest port of the range data listeners bind on decoy addresses.
    pub port_min: u16,
    /// Highest port of the range.
    pub port_max: u16,
    /// Longest a listener stays open waiting for its connection (a request may ask less).
    pub max_wait_ms: u64,
    /// Listeners and their accepted connections open at once in one session.
    pub max_open_per_session: u32,
    /// Listeners opened over the life of one session.
    pub max_per_session: u32,
    /// Listeners and accepted data connections open at once on the node.
    pub max_open_per_node: u32,
    /// Random ports of the range tried before a request fails (port taken).
    pub bind_attempts: u32,
    /// Connections from other addresses than the control peer one listener refuses before
    /// it closes.
    pub max_foreign_per_listener: u32,
}

impl Default for DataListenerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port_min: 49_152,
            port_max: 65_535,
            max_wait_ms: 120_000,
            max_open_per_session: 4,
            max_per_session: 256,
            max_open_per_node: 1_024,
            bind_attempts: 32,
            max_foreign_per_listener: 64,
        }
    }
}

impl DataListenerConfig {
    /// Refuses settings that cannot work.
    pub fn validate(&self) -> Result<(), String> {
        if self.port_min == 0 || self.port_min > self.port_max {
            return Err(
                "frontend.data_listeners: port_min must be positive and at most port_max".into(),
            );
        }
        if self.max_wait_ms == 0
            || self.max_open_per_session == 0
            || self.max_per_session == 0
            || self.max_open_per_node == 0
            || self.bind_attempts == 0
            || self.max_foreign_per_listener == 0
        {
            return Err("frontend.data_listeners: limits must be positive".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Frontend side
// ---------------------------------------------------------------------------------------------

/// What a frontend provides: stream listeners on decoy addresses. The kernel-socket frontend
/// uses [`SocketDataBinder`]; a userspace stack implements the same trait.
pub trait DataBinder: Send + Sync + 'static {
    /// Opens a listener for the logical address `local`: a decoy address and a port of the
    /// configured range (port 0 when [`Self::chooses_port`]). A taken port fails with
    /// [`io::ErrorKind::AddrInUse`] and the node tries another.
    fn bind(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<Box<dyn DataSocket>>>;

    /// Whether the binder chooses the port itself (tests with ephemeral ports): the node then
    /// calls [`Self::bind`] once, with port 0.
    fn chooses_port(&self) -> bool {
        false
    }
}

/// One listener opened by a [`DataBinder`]. Dropping it stops listening.
pub trait DataSocket: Send + 'static {
    /// The logical address: the decoy address and the port the client must connect to.
    fn logical(&self) -> SocketAddr;
    /// Where it is actually served (equal to [`Self::logical`] unless the frontend maps
    /// addresses, as `frontend.bind_map` does).
    fn bound(&self) -> SocketAddr;
    /// Waits for the next connection. Must be cancel-safe.
    fn accept(&mut self) -> BoxFuture<'_, io::Result<Accepted>>;
}

/// [`DataBinder`] over kernel sockets: binds `frontend.bind_map[decoy address]` (or the
/// decoy address itself) on the chosen port, or on port 0 with `frontend.ephemeral_ports`
/// (tests), in which case the kernel's port is also the announced one.
#[derive(Debug, Clone)]
pub struct SocketDataBinder {
    cfg: FrontendConfig,
}

impl SocketDataBinder {
    /// A binder with the frontend's address mapping.
    pub fn new(cfg: FrontendConfig) -> Self {
        Self { cfg }
    }
}

struct SocketData {
    listener: TcpListener,
    logical: SocketAddr,
    bound: SocketAddr,
}

impl DataBinder for SocketDataBinder {
    fn bind(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<Box<dyn DataSocket>>> {
        Box::pin(async move {
            let ip = self
                .cfg
                .bind_map
                .get(&local.ip())
                .copied()
                .unwrap_or(local.ip());
            let port = if self.cfg.ephemeral_ports {
                0
            } else {
                local.port()
            };
            let listener = TcpListener::bind(SocketAddr::new(ip, port)).await?;
            let bound = listener.local_addr()?;
            Ok(Box::new(SocketData {
                listener,
                logical: SocketAddr::new(local.ip(), bound.port()),
                bound,
            }) as Box<dyn DataSocket>)
        })
    }

    fn chooses_port(&self) -> bool {
        self.cfg.ephemeral_ports
    }
}

impl DataSocket for SocketData {
    fn logical(&self) -> SocketAddr {
        self.logical
    }

    fn bound(&self) -> SocketAddr {
        self.bound
    }

    fn accept(&mut self) -> BoxFuture<'_, io::Result<Accepted>> {
        Box::pin(async move {
            let (stream, peer) = self.listener.accept().await?;
            let _ = stream.set_nodelay(true);
            Ok(Accepted {
                io: Box::new(stream),
                peer,
                endpoint: Endpoint::tcp(self.logical),
                abort: None,
                client_syn: None,
            })
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Session side
// ---------------------------------------------------------------------------------------------

/// What a session asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataListenRequest {
    /// Ports the protocol's product would use (inclusive); the node intersects it with its
    /// own range, and uses its own range when they do not overlap.
    pub ports: Option<(u16, u16)>,
    /// How long the listener may wait for its connection; capped by
    /// `frontend.data_listeners.max_wait_ms` (absent: that maximum).
    pub wait: Option<Duration>,
    /// Hand over a connection from any address, flagged [`DataConnection::foreign`] when it
    /// is not the control peer's (the product's "promiscuous" setting). Default: only the
    /// control connection's peer address.
    pub any_peer: bool,
    /// Label of the recorded stream (`ftp-data`); capped.
    pub label: Option<String>,
}

/// Why a listener could not be opened or produced no connection.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataListenError {
    /// The node does not offer data listeners (disabled, or the frontend cannot).
    #[error("data listeners are not available")]
    Unavailable,
    /// The session reached `max_open_per_session` or `max_per_session`.
    #[error("session bound on data listeners reached")]
    SessionLimit,
    /// The node reached `max_open_per_node`.
    #[error("node bound on data listeners reached")]
    NodeLimit,
    /// No port of the range could be bound.
    #[error("no port available: {0}")]
    NoPort(String),
    /// Nothing connected within the time limit (the listener is closed).
    #[error("no connection within the time limit")]
    TimedOut,
    /// Too many connections from other addresses (the listener is closed).
    #[error("too many connections from other addresses")]
    TooManyForeign,
    /// The session was cancelled.
    #[error("session cancelled")]
    Cancelled,
    /// The listener already produced its connection or was closed.
    #[error("listener closed")]
    Closed,
}

/// The accepted data connection.
pub struct DataConnection {
    /// The stream (recorded; fails once the session is cancelled).
    pub io: BoxedIo,
    /// Remote address.
    pub peer: SocketAddr,
    /// The listener's logical address (decoy address and port).
    pub local: SocketAddr,
    /// The peer address is not the control connection's (only with
    /// [`DataListenRequest::any_peer`]).
    pub foreign: bool,
    /// The recorded stream, when the recorder had room for it.
    pub stream: Option<StreamId>,
}

impl std::fmt::Debug for DataConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataConnection")
            .field("peer", &self.peer)
            .field("local", &self.local)
            .field("foreign", &self.foreign)
            .field("stream", &self.stream)
            .finish_non_exhaustive()
    }
}

type Outcome = Result<DataConnection, DataListenError>;

/// An open data listener. Dropping it closes it.
pub struct DataListener {
    local: SocketAddr,
    bound: SocketAddr,
    rx: Option<oneshot::Receiver<Outcome>>,
}

impl std::fmt::Debug for DataListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataListener")
            .field("local", &self.local)
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}

impl DataListener {
    /// A listener whose outcome is delivered on `rx` (for other [`DataListeners`]
    /// implementations).
    pub fn from_parts(
        local: SocketAddr,
        bound: SocketAddr,
        rx: oneshot::Receiver<Result<DataConnection, DataListenError>>,
    ) -> Self {
        Self {
            local,
            bound,
            rx: Some(rx),
        }
    }

    /// The logical address to announce: the decoy address and the listener's port.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Where the frontend actually listens (tests connect here).
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound
    }

    /// Waits for the connection. Cancel-safe; after it returned once, returns
    /// [`DataListenError::Closed`].
    pub async fn accept(&mut self) -> Result<DataConnection, DataListenError> {
        let Some(rx) = self.rx.as_mut() else {
            return Err(DataListenError::Closed);
        };
        let out = match rx.await {
            Ok(r) => r,
            Err(_) => Err(DataListenError::Closed),
        };
        self.rx = None;
        out
    }
}

/// The hook a session reaches through `SessionCtx::data_listeners`.
pub trait DataListeners: Send + Sync + 'static {
    /// Opens one listener on the decoy address of this session.
    fn listen(
        &self,
        request: DataListenRequest,
    ) -> BoxFuture<'_, Result<DataListener, DataListenError>>;
}

// ---------------------------------------------------------------------------------------------
// The node's implementation
// ---------------------------------------------------------------------------------------------

/// The node's data listeners: one [`DataBinder`], the configured bounds and the node-wide
/// count. [`Self::session`] gives each stream session its [`DataListeners`].
pub struct DataListenerHub {
    binder: Arc<dyn DataBinder>,
    cfg: DataListenerConfig,
    node_slots: Arc<Semaphore>,
    env: Arc<dyn Env>,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for DataListenerHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataListenerHub")
            .field("cfg", &self.cfg)
            .field("open", &self.open())
            .finish_non_exhaustive()
    }
}

impl DataListenerHub {
    /// The hub over `binder`; `None` when `cfg.enabled` is off.
    pub fn new(
        binder: Arc<dyn DataBinder>,
        cfg: DataListenerConfig,
        env: Arc<dyn Env>,
        metrics: Arc<Metrics>,
    ) -> Option<Arc<Self>> {
        if !cfg.enabled {
            return None;
        }
        let slots = usize::try_from(cfg.max_open_per_node)
            .unwrap_or(usize::MAX)
            .min(Semaphore::MAX_PERMITS);
        Some(Arc::new(Self {
            binder,
            node_slots: Arc::new(Semaphore::new(slots)),
            cfg,
            env,
            metrics,
        }))
    }

    /// The hub of `frontend`, when it offers data listeners and `cfg` enables them.
    pub fn for_frontend(
        frontend: &dyn super::Frontend,
        cfg: &DataListenerConfig,
        env: Arc<dyn Env>,
        metrics: Arc<Metrics>,
    ) -> Option<Arc<Self>> {
        Self::new(frontend.data_binder()?, cfg.clone(), env, metrics)
    }

    /// Listeners and data connections open now, node-wide.
    pub fn open(&self) -> usize {
        usize::try_from(self.cfg.max_open_per_node)
            .unwrap_or(usize::MAX)
            .min(Semaphore::MAX_PERMITS)
            .saturating_sub(self.node_slots.available_permits())
    }

    /// The data listeners of one session: `conn` is the control connection (its `local` is
    /// the decoy address listeners open on, its `peer` the only address served by default),
    /// `recorder` its recording, `cancel` its cancellation.
    pub fn session(
        self: &Arc<Self>,
        conn: &ConnInfo,
        recorder: SessionHandle,
        cancel: CancellationToken,
    ) -> Arc<dyn DataListeners> {
        let open = usize::try_from(self.cfg.max_open_per_session)
            .unwrap_or(usize::MAX)
            .min(Semaphore::MAX_PERMITS);
        Arc::new(SessionListeners {
            hub: self.clone(),
            conn: conn.clone(),
            recorder,
            cancel,
            open: Arc::new(Semaphore::new(open)),
            opened: AtomicU32::new(0),
        })
    }

    fn refuse(&self, e: DataListenError) -> DataListenError {
        Metrics::inc(&self.metrics.data_listeners_refused);
        e
    }

    /// The ports to try, from the configured range narrowed by `wanted`.
    fn candidates(&self, wanted: Option<(u16, u16)>) -> Vec<u16> {
        if self.binder.chooses_port() {
            return vec![0];
        }
        let (mut lo, mut hi) = (self.cfg.port_min, self.cfg.port_max);
        if let Some((a, b)) = wanted {
            let (a, b) = (a.min(b), a.max(b));
            let (nlo, nhi) = (lo.max(a), hi.min(b));
            if nlo <= nhi {
                (lo, hi) = (nlo, nhi);
            }
        }
        let span = u32::from(hi)
            .saturating_sub(u32::from(lo))
            .saturating_add(1);
        let tries = self.cfg.bind_attempts.min(span).max(1);
        let mut out = Vec::with_capacity(usize::try_from(tries).unwrap_or(1));
        for _ in 0..tries {
            let r = u32::from_le_bytes(rsh_base::random_array::<4>(self.env.as_ref()));
            let off = r.checked_rem(span).unwrap_or(0);
            let port = u32::from(lo).saturating_add(off);
            out.push(u16::try_from(port).unwrap_or(hi));
        }
        out
    }
}

/// Same address, an IPv4-mapped IPv6 address compared as IPv4.
fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    fn canon(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        }
    }
    canon(a) == canon(b)
}

struct SessionListeners {
    hub: Arc<DataListenerHub>,
    conn: ConnInfo,
    recorder: SessionHandle,
    cancel: CancellationToken,
    open: Arc<Semaphore>,
    opened: AtomicU32,
}

/// Permits a listener holds, then its connection: released when the stream is dropped.
struct Permits {
    _session: OwnedSemaphorePermit,
    _node: OwnedSemaphorePermit,
}

#[derive(Serialize)]
struct ListenNote {
    local: SocketAddr,
    bound: SocketAddr,
    wait_ms: u64,
    any_peer: bool,
}

#[derive(Serialize)]
struct PeerNote {
    local: SocketAddr,
    peer: SocketAddr,
}

impl DataListeners for SessionListeners {
    fn listen(
        &self,
        request: DataListenRequest,
    ) -> BoxFuture<'_, Result<DataListener, DataListenError>> {
        Box::pin(self.open_listener(request))
    }
}

impl SessionListeners {
    async fn open_listener(
        &self,
        request: DataListenRequest,
    ) -> Result<DataListener, DataListenError> {
        let hub = &self.hub;
        if self.cancel.is_cancelled() {
            return Err(DataListenError::Cancelled);
        }
        let session = self
            .open
            .clone()
            .try_acquire_owned()
            .map_err(|_| hub.refuse(DataListenError::SessionLimit))?;
        let node = hub
            .node_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| hub.refuse(DataListenError::NodeLimit))?;
        // Counted over the session's life once a listener is about to be opened (attempts
        // refused by the bounds above do not count).
        let max = hub.cfg.max_per_session;
        if self
            .opened
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n.saturating_add(1))
            })
            .is_err()
        {
            return Err(hub.refuse(DataListenError::SessionLimit));
        }
        let permits = Permits {
            _session: session,
            _node: node,
        };
        let ip = self.conn.local.ip();
        let mut socket = None;
        let mut last = String::from("no port tried");
        for port in hub.candidates(request.ports) {
            match hub.binder.bind(SocketAddr::new(ip, port)).await {
                Ok(s) => {
                    socket = Some(s);
                    break;
                }
                Err(e) => last = e.to_string(),
            }
        }
        let Some(socket) = socket else {
            return Err(hub.refuse(DataListenError::NoPort(last)));
        };
        let max_wait = Duration::from_millis(hub.cfg.max_wait_ms);
        let wait = request.wait.map_or(max_wait, |w| w.min(max_wait));
        let local = socket.logical();
        let bound = socket.bound();
        Metrics::inc(&hub.metrics.data_listeners_opened);
        let _ = self.recorder.note(
            "data_listener",
            None,
            &ListenNote {
                local,
                bound,
                wait_ms: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                any_peer: request.any_peer,
            },
        );
        let (tx, rx) = oneshot::channel();
        let label: String = request
            .label
            .as_deref()
            .unwrap_or("data")
            .chars()
            .take(MAX_LABEL)
            .collect();
        let waiter = Waiter {
            socket,
            tx,
            control: self.conn.clone(),
            recorder: self.recorder.clone(),
            cancel: self.cancel.clone(),
            metrics: hub.metrics.clone(),
            wait,
            any_peer: request.any_peer,
            max_foreign: hub.cfg.max_foreign_per_listener,
            label,
            permits: Some(permits),
        };
        tokio::spawn(waiter.run());
        Ok(DataListener::from_parts(local, bound, rx))
    }
}

/// The task owning one listener until it has its connection, times out, is dropped or the
/// session is cancelled. The socket is dropped (closed) when the task ends.
struct Waiter {
    socket: Box<dyn DataSocket>,
    tx: oneshot::Sender<Outcome>,
    control: ConnInfo,
    recorder: SessionHandle,
    cancel: CancellationToken,
    metrics: Arc<Metrics>,
    wait: Duration,
    any_peer: bool,
    max_foreign: u32,
    label: String,
    permits: Option<Permits>,
}

enum Step {
    Cancelled,
    Abandoned,
    TimedOut,
    Accepted(io::Result<Accepted>),
}

impl Waiter {
    async fn run(mut self) {
        let deadline = tokio::time::sleep(self.wait);
        tokio::pin!(deadline);
        let mut foreign = 0u32;
        loop {
            let step = tokio::select! {
                biased;
                () = self.cancel.cancelled() => Step::Cancelled,
                () = self.tx.closed() => Step::Abandoned,
                () = &mut deadline => Step::TimedOut,
                a = self.socket.accept() => Step::Accepted(a),
            };
            match step {
                Step::Cancelled => {
                    let _ = self.tx.send(Err(DataListenError::Cancelled));
                    return;
                }
                Step::Abandoned => return,
                Step::TimedOut => {
                    Metrics::inc(&self.metrics.data_listener_timeouts);
                    let _ = self.recorder.note(
                        "data_listener_timeout",
                        None,
                        &PeerNote {
                            local: self.socket.logical(),
                            peer: self.control.peer,
                        },
                    );
                    let _ = self.tx.send(Err(DataListenError::TimedOut));
                    return;
                }
                Step::Accepted(Err(e)) => {
                    tracing::debug!(error = %e, "data listener accept failed");
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                }
                Step::Accepted(Ok(acc)) => {
                    let matches = same_ip(acc.peer.ip(), self.control.peer.ip());
                    if !matches && !self.any_peer {
                        Metrics::inc(&self.metrics.data_connections_foreign_refused);
                        let _ = self.recorder.note(
                            "data_listener_refused",
                            None,
                            &PeerNote {
                                local: self.socket.logical(),
                                peer: acc.peer,
                            },
                        );
                        drop(acc);
                        foreign = foreign.saturating_add(1);
                        if foreign >= self.max_foreign {
                            let _ = self.tx.send(Err(DataListenError::TooManyForeign));
                            return;
                        }
                        continue;
                    }
                    Metrics::inc(&self.metrics.data_connections_accepted);
                    let conn = self.connection(acc, !matches);
                    // A receiver dropped meanwhile drops the connection (and its permits).
                    let _ = self.tx.send(Ok(conn));
                    return;
                }
            }
        }
    }

    fn connection(&mut self, acc: Accepted, foreign: bool) -> DataConnection {
        let local = self.socket.logical();
        let conn = ConnInfo {
            peer: acc.peer,
            local,
            transport: Transport::Tcp,
            decoy_id: self.control.decoy_id.clone(),
            session_id: self.control.session_id.clone(),
            tls: None,
        };
        let spec = StreamSpec {
            conn,
            layer: Layer::Wire,
            parent: None,
            initiator: Initiator::Peer,
            label: Some(self.label.clone()),
        };
        let recorded = self.recorder.wrap(acc.io, spec);
        let stream = recorded.stream_id();
        DataConnection {
            io: Box::new(DataIo {
                inner: Box::new(recorded),
                cancelled: Box::pin(self.cancel.clone().cancelled_owned()),
                _permits: self.permits.take(),
            }),
            peer: acc.peer,
            local,
            foreign,
            stream,
        }
    }
}

/// A data stream that fails once the session is cancelled, and holds the listener's permits
/// until it is dropped.
struct DataIo {
    inner: BoxedIo,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    _permits: Option<Permits>,
}

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "session cancelled")
}

impl DataIo {
    fn is_cancelled(&mut self, cx: &mut Context<'_>) -> bool {
        self.cancelled.as_mut().poll(cx).is_ready()
    }
}

impl AsyncRead for DataIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.is_cancelled(cx) {
            return Poll::Ready(Err(cancelled_error()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for DataIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_cancelled(cx) {
            return Poll::Ready(Err(cancelled_error()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_cancelled(cx) {
            return Poll::Ready(Err(cancelled_error()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_bad_ranges_do_not() {
        assert!(DataListenerConfig::default().validate().is_ok());
        let bad = DataListenerConfig {
            port_min: 2000,
            port_max: 1000,
            ..DataListenerConfig::default()
        };
        assert!(bad.validate().is_err());
        let zero = DataListenerConfig {
            max_open_per_node: 0,
            ..DataListenerConfig::default()
        };
        assert!(zero.validate().is_err());
    }

    #[test]
    fn config_parses_with_defaults_and_refuses_unknown_fields() {
        let c: DataListenerConfig =
            serde_yaml_ng::from_str("port_min: 40000\nport_max: 40009\n").unwrap_or_default();
        assert_eq!((c.port_min, c.port_max), (40_000, 40_009));
        assert_eq!(c.max_open_per_session, 4);
        assert!(serde_yaml_ng::from_str::<DataListenerConfig>("ports: 1").is_err());
    }

    #[test]
    fn mapped_addresses_compare_as_v4() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let mapped: IpAddr = "::ffff:192.0.2.7"
            .parse()
            .unwrap_or(IpAddr::from([0, 0, 0, 0]));
        assert!(same_ip(v4, mapped));
        assert!(!same_ip(v4, IpAddr::from([192, 0, 2, 8])));
    }

    struct NoBind;
    impl DataBinder for NoBind {
        fn bind(&self, _local: SocketAddr) -> BoxFuture<'_, io::Result<Box<dyn DataSocket>>> {
            Box::pin(async { Err(io::Error::from(io::ErrorKind::AddrInUse)) })
        }
    }

    #[test]
    fn candidates_stay_in_the_narrowed_range() {
        let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
        let cfg = DataListenerConfig {
            port_min: 50_000,
            port_max: 50_099,
            bind_attempts: 64,
            ..DataListenerConfig::default()
        };
        let Some(hub) =
            DataListenerHub::new(Arc::new(NoBind), cfg, env, Arc::new(Metrics::default()))
        else {
            panic!("enabled");
        };
        for p in hub.candidates(Some((50_010, 50_019))) {
            assert!((50_010..=50_019).contains(&p), "{p}");
        }
        assert!(hub.candidates(Some((50_010, 50_019))).len() <= 10);
        // Disjoint wish: the node's own range.
        for p in hub.candidates(Some((1, 10))) {
            assert!((50_000..=50_099).contains(&p), "{p}");
        }
        // Reversed bounds are accepted.
        for p in hub.candidates(Some((50_019, 50_010))) {
            assert!((50_010..=50_019).contains(&p), "{p}");
        }
    }
}
