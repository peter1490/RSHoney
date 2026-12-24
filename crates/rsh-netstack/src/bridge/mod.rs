//! Async bridge: a task owns a [`Stack`] and a [`PacketIo`] device; applications get
//! [`TcpListener`]s, [`TcpStream`]s (which implement [`rsh_base::Io`]) and [`UdpSocket`]s.
//!
//! ```text
//!  PacketIo ──packets──▶ driver task (owns Stack) ──▶ PacketIo
//!                          ▲   │ events ──▶ NetObserver
//!               kicks/cmds │   ▼ data
//!          TcpStream / TcpListener / UdpSocket (bounded per-connection buffers)
//! ```
//!
//! Each connection has bounded application-side buffers. The driver moves bytes between them
//! and the stack only when there is room, so a slow reader closes the advertised TCP window
//! instead of growing memory.

mod packet_io;
#[cfg(target_os = "linux")]
mod tun;

pub use packet_io::{MemPacketIo, MemPeer, PacketIo};
#[cfg(target_os = "linux")]
pub use tun::TunPacketIo;

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use rsh_base::{ConnInfo, Env, Transport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::events::{ClientSyn, ConnId, NetEvent};
use crate::persona::{CloseAction, NetPersona};
use crate::stack::{Actions, AppEvent, ConnError, Datagram, Stack, StackError, TcpState};
use crate::surface::{HostConfig, PortState, Surface};

/// Receives the stack's telemetry. Called on the driver task: keep it quick (queue, count).
pub trait NetObserver: Send + Sync + 'static {
    /// One event.
    fn on_event(&self, event: &NetEvent);
}

/// An observer that discards everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopObserver;

impl NetObserver for NoopObserver {
    fn on_event(&self, _event: &NetEvent) {}
}

/// An observer that forwards events into a bounded channel, dropping them when it is full.
#[derive(Clone, Debug)]
pub struct ChannelObserver(pub mpsc::Sender<NetEvent>);

impl NetObserver for ChannelObserver {
    fn on_event(&self, event: &NetEvent) {
        let _ = self.0.try_send(event.clone());
    }
}

/// Bridge sizing.
#[derive(Clone, Debug)]
pub struct BridgeConfig {
    /// Application-side receive buffer per connection.
    pub stream_rx_buffer: usize,
    /// Application-side send buffer per connection.
    pub stream_tx_buffer: usize,
    /// Established connections handed to a listener but not yet accepted.
    pub accept_queue: usize,
    /// Datagrams queued per UDP socket.
    pub udp_queue: usize,
    /// Commands queued to the driver.
    pub command_queue: usize,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        BridgeConfig {
            stream_rx_buffer: 64 * 1024,
            stream_tx_buffer: 64 * 1024,
            accept_queue: 16,
            udp_queue: 256,
            command_queue: 64,
        }
    }
}

/// Errors of bridge operations.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// The port is not open in any decoy address's surface.
    #[error("port {0} is not open on any decoy address")]
    PortNotOpen(u16),
    /// Someone already listens on (or bound) the port.
    #[error("port {0} already in use")]
    PortInUse(u16),
    /// The driver task has stopped.
    #[error("network stack stopped")]
    Stopped,
    /// A connection-level error.
    #[error(transparent)]
    Conn(#[from] ConnError),
    /// A stack-level error (live surface or persona change).
    #[error(transparent)]
    Stack(#[from] StackError),
}

enum Command {
    Listen {
        port: u16,
        reply: oneshot::Sender<Result<TcpListener, NetError>>,
    },
    Connect {
        local: SocketAddr,
        remote: SocketAddr,
        reply: oneshot::Sender<Result<TcpStream, NetError>>,
    },
    BindUdp {
        port: u16,
        reply: oneshot::Sender<Result<mpsc::Receiver<Datagram>, NetError>>,
    },
    SendUdp {
        local: SocketAddr,
        remote: SocketAddr,
        payload: Bytes,
    },
    SetSurface {
        addr: IpAddr,
        surface: Surface,
        reply: oneshot::Sender<Result<(), NetError>>,
    },
    SetPersona {
        addr: IpAddr,
        persona: Arc<NetPersona>,
        reply: oneshot::Sender<Result<(), NetError>>,
    },
    AddHost {
        host: Box<HostConfig>,
        reply: oneshot::Sender<Result<(), NetError>>,
    },
    RemoveHost {
        addr: IpAddr,
        reply: oneshot::Sender<Result<bool, NetError>>,
    },
    Shutdown,
}

enum Kick {
    Conn(ConnId),
    Listener(u16),
}

/// Handle to a running bridge. Cheap to clone.
#[derive(Clone)]
pub struct NetStack {
    cmd: mpsc::Sender<Command>,
}

impl NetStack {
    /// Starts the driver task on the current tokio runtime.
    pub fn spawn<D: PacketIo>(
        stack: Stack,
        device: D,
        env: Arc<dyn Env>,
        observer: Arc<dyn NetObserver>,
        config: BridgeConfig,
    ) -> (NetStack, JoinHandle<io::Result<()>>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(config.command_queue.max(1));
        let (kick_tx, kick_rx) = mpsc::unbounded_channel();
        let driver = Driver {
            stack,
            dev: device,
            env,
            observer,
            config,
            cmd_rx,
            cmd_open: true,
            kick_rx,
            kick_tx,
            conns: HashMap::new(),
            listeners: HashMap::new(),
            udp: HashMap::new(),
            connecting: HashMap::new(),
        };
        let task = tokio::spawn(driver.run());
        (NetStack { cmd: cmd_tx }, task)
    }

    async fn call<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T, NetError>>) -> Command,
    ) -> Result<T, NetError> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(make(tx))
            .await
            .map_err(|_| NetError::Stopped)?;
        rx.await.map_err(|_| NetError::Stopped)?
    }

    /// Accepts connections to `port` on every decoy address where the surface opens it.
    pub async fn listen(&self, port: u16) -> Result<TcpListener, NetError> {
        self.call(|reply| Command::Listen { port, reply }).await
    }

    /// Opens a connection from `local` (a decoy address) to `remote`, waiting for the handshake.
    pub async fn connect(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<TcpStream, NetError> {
        self.call(|reply| Command::Connect {
            local,
            remote,
            reply,
        })
        .await
    }

    /// Receives datagrams for an open UDP port.
    pub async fn bind_udp(&self, port: u16) -> Result<UdpSocket, NetError> {
        let rx = self.call(|reply| Command::BindUdp { port, reply }).await?;
        Ok(UdpSocket {
            port,
            rx,
            cmd: self.cmd.clone(),
        })
    }

    /// Replaces the port surface of `addr` while the stack runs. Connections in progress are
    /// kept; new SYNs and datagrams see the new port states. Listeners are not touched: a port
    /// newly opened needs [`NetStack::listen`] (unless already listened on), and a listener on
    /// a port now closed simply receives nothing more.
    pub async fn set_surface(&self, addr: IpAddr, surface: Surface) -> Result<(), NetError> {
        self.call(|reply| Command::SetSurface {
            addr,
            surface,
            reply,
        })
        .await
    }

    /// Replaces the persona of `addr` while the stack runs (see [`Stack::set_persona`]):
    /// connections in progress keep the persona they opened with.
    pub async fn set_persona(
        &self,
        addr: IpAddr,
        persona: Arc<NetPersona>,
    ) -> Result<(), NetError> {
        self.call(|reply| Command::SetPersona {
            addr,
            persona,
            reply,
        })
        .await
    }

    /// Starts serving another decoy address.
    pub async fn add_host(&self, host: HostConfig) -> Result<(), NetError> {
        self.call(|reply| Command::AddHost {
            host: Box::new(host),
            reply,
        })
        .await
    }

    /// Stops serving `addr`; its connections are dropped. Returns false when it was not served.
    pub async fn remove_host(&self, addr: IpAddr) -> Result<bool, NetError> {
        self.call(|reply| Command::RemoveHost { addr, reply }).await
    }

    /// Stops the driver. Open streams report broken pipes afterwards.
    pub async fn shutdown(&self) {
        let _ = self.cmd.send(Command::Shutdown).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct StreamBuf {
    rx: BytesMut,
    rx_eof: bool,
    read_waker: Option<Waker>,
    tx: BytesMut,
    /// Range of `tx` written as urgent data (the urgent pointer marks its last byte).
    urgent: Option<(usize, usize)>,
    write_waker: Option<Waker>,
    shutdown_requested: bool,
    shutdown_sent: bool,
    dropped: bool,
    error: Option<io::ErrorKind>,
    /// Reset now (abort handle).
    abort_requested: bool,
    /// Reset instead of closing when the stream is dropped.
    reset_on_drop: bool,
    /// A Nagle setting to hand to the stack.
    nodelay: Option<bool>,
    /// The urgent byte received out of band.
    oob: Option<u8>,
}

struct StreamShared {
    id: ConnId,
    buf: Mutex<StreamBuf>,
    kicked: AtomicBool,
    kick_tx: mpsc::UnboundedSender<Kick>,
    rx_cap: usize,
    tx_cap: usize,
}

impl StreamShared {
    fn lock(&self) -> MutexGuard<'_, StreamBuf> {
        self.buf.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn kick(&self) {
        if !self.kicked.swap(true, Ordering::AcqRel) {
            let _ = self.kick_tx.send(Kick::Conn(self.id));
        }
    }
}

fn io_kind(e: ConnError) -> io::ErrorKind {
    match e {
        ConnError::Reset => io::ErrorKind::ConnectionReset,
        ConnError::TimedOut => io::ErrorKind::TimedOut,
        ConnError::NotConnected => io::ErrorKind::NotConnected,
        ConnError::AddrUnavailable => io::ErrorKind::AddrNotAvailable,
        ConnError::Closed | ConnError::NotFound => io::ErrorKind::BrokenPipe,
        ConnError::WouldBlock => io::ErrorKind::WouldBlock,
        ConnError::Limit => io::ErrorKind::OutOfMemory,
    }
}

/// A TCP connection of the userspace stack. Implements [`rsh_base::Io`].
pub struct TcpStream {
    shared: Arc<StreamShared>,
    local: SocketAddr,
    peer: SocketAddr,
    client_syn: Option<Arc<ClientSyn>>,
}

impl TcpStream {
    /// Local (decoy) end.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Remote end.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Connection identifier inside the stack.
    pub fn id(&self) -> ConnId {
        self.shared.id
    }

    /// The client's SYN, for passive fingerprinting (passive opens only).
    pub fn client_syn(&self) -> Option<&Arc<ClientSyn>> {
        self.client_syn.as_ref()
    }

    /// A handle that resets this connection through the stack (a real RST to the peer), now
    /// or when the stream is dropped. It can outlive the stream and be used from any task.
    pub fn abort_handle(&self) -> AbortHandle {
        AbortHandle {
            shared: self.shared.clone(),
        }
    }

    /// Turns Nagle's algorithm off (`true`) or back to the persona's setting (`false`), like
    /// `TCP_NODELAY`.
    pub fn set_nodelay(&self, nodelay: bool) {
        self.shared.lock().nodelay = Some(nodelay);
        self.shared.kick();
    }

    /// Takes the urgent byte the peer sent, when the persona keeps urgent data out of band
    /// (like `recv(MSG_OOB)`).
    pub fn take_urgent(&self) -> Option<u8> {
        self.shared.lock().oob.take()
    }

    /// Writes `data` as urgent data (like `send(MSG_OOB)`): after everything written before,
    /// with the urgent pointer at its last byte per the persona's urgent convention. Waits for
    /// room in the send buffer and returns how much was accepted.
    pub async fn send_urgent(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let shared = self.shared.clone();
        poll_fn(move |cx| {
            let mut b = shared.lock();
            if let Some(k) = b.error {
                return Poll::Ready(Err(io::Error::from(k)));
            }
            if b.shutdown_requested {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            let space = shared.tx_cap.saturating_sub(b.tx.len());
            if space == 0 {
                b.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = space.min(data.len());
            let start = b.urgent.map_or(b.tx.len(), |u| u.0);
            b.tx.extend_from_slice(data.get(..n).unwrap_or(&[]));
            b.urgent = Some((start, b.tx.len()));
            drop(b);
            shared.kick();
            Poll::Ready(Ok(n))
        })
        .await
    }

    /// A [`ConnInfo`] for protocol engines.
    pub fn conn_info(&self, decoy_id: &str, session_id: &str) -> ConnInfo {
        ConnInfo {
            peer: self.peer,
            local: self.local,
            transport: Transport::Tcp,
            decoy_id: decoy_id.to_owned(),
            session_id: session_id.to_owned(),
            tls: None,
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = self.shared.clone();
        let mut b = shared.lock();
        if !b.rx.is_empty() {
            let n = b.rx.len().min(out.remaining());
            out.put_slice(b.rx.get(..n).unwrap_or(&[]));
            b.rx.advance(n);
            drop(b);
            shared.kick();
            return Poll::Ready(Ok(()));
        }
        if b.rx_eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(k) = b.error {
            return Poll::Ready(Err(io::Error::from(k)));
        }
        b.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let shared = self.shared.clone();
        let mut b = shared.lock();
        if let Some(k) = b.error {
            return Poll::Ready(Err(io::Error::from(k)));
        }
        if b.shutdown_requested {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let space = shared.tx_cap.saturating_sub(b.tx.len());
        if space == 0 {
            b.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = space.min(data.len());
        b.tx.extend_from_slice(data.get(..n).unwrap_or(&[]));
        drop(b);
        shared.kick();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut b = self.shared.lock();
        if let Some(k) = b.error {
            return Poll::Ready(Err(io::Error::from(k)));
        }
        if b.tx.is_empty() {
            return Poll::Ready(Ok(()));
        }
        b.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shared = self.shared.clone();
        shared.lock().shutdown_requested = true;
        shared.kick();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.shared.lock().dropped = true;
        self.shared.kick();
    }
}

/// Resets one connection of the stack: a RST goes to the peer and the stream's reads and
/// writes fail with `ConnectionReset`. Cheap to clone; does not keep the connection open.
#[derive(Clone)]
pub struct AbortHandle {
    shared: Arc<StreamShared>,
}

impl std::fmt::Debug for AbortHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortHandle")
            .field("conn", &self.shared.id)
            .finish()
    }
}

impl AbortHandle {
    /// Connection identifier inside the stack.
    pub fn id(&self) -> ConnId {
        self.shared.id
    }

    /// Resets the connection now. Data not yet sent is discarded.
    pub fn abort(&self) {
        self.shared.lock().abort_requested = true;
        self.shared.kick();
    }

    /// Resets the connection, instead of closing it gracefully, when the stream is dropped.
    pub fn reset_on_drop(&self) {
        let dropped = {
            let mut b = self.shared.lock();
            b.reset_on_drop = true;
            b.dropped
        };
        if dropped {
            self.shared.kick();
        }
    }

    /// True once [`AbortHandle::abort`] was called.
    pub fn is_aborted(&self) -> bool {
        self.shared.lock().abort_requested
    }
}

// ---------------------------------------------------------------------------------------------
// Listeners and UDP sockets
// ---------------------------------------------------------------------------------------------

struct ListenerShared {
    port: u16,
    kicked: AtomicBool,
    kick_tx: mpsc::UnboundedSender<Kick>,
}

/// Accepts connections on a port of every decoy address that opens it.
pub struct TcpListener {
    port: u16,
    rx: mpsc::Receiver<TcpStream>,
    shared: Arc<ListenerShared>,
}

impl TcpListener {
    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Next established connection.
    pub async fn accept(&mut self) -> io::Result<TcpStream> {
        let s =
            self.rx.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "network stack stopped")
            })?;
        if !self.shared.kicked.swap(true, Ordering::AcqRel) {
            let _ = self.shared.kick_tx.send(Kick::Listener(self.shared.port));
        }
        Ok(s)
    }
}

/// Datagrams of an open UDP port.
pub struct UdpSocket {
    port: u16,
    rx: mpsc::Receiver<Datagram>,
    cmd: mpsc::Sender<Command>,
}

impl UdpSocket {
    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Next datagram (`None` once the stack stopped).
    pub async fn recv(&mut self) -> Option<Datagram> {
        self.rx.recv().await
    }

    /// Sends a datagram from `local` (a decoy address and this port) to `remote`.
    pub async fn send_to(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        payload: Bytes,
    ) -> Result<(), NetError> {
        self.cmd
            .send(Command::SendUdp {
                local,
                remote,
                payload,
            })
            .await
            .map_err(|_| NetError::Stopped)
    }
}

// ---------------------------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------------------------

struct ListenerEntry {
    tx: mpsc::Sender<TcpStream>,
    shared: Arc<ListenerShared>,
}

struct Driver<D: PacketIo> {
    stack: Stack,
    dev: D,
    env: Arc<dyn Env>,
    observer: Arc<dyn NetObserver>,
    config: BridgeConfig,
    cmd_rx: mpsc::Receiver<Command>,
    cmd_open: bool,
    kick_rx: mpsc::UnboundedReceiver<Kick>,
    kick_tx: mpsc::UnboundedSender<Kick>,
    conns: HashMap<ConnId, Arc<StreamShared>>,
    listeners: HashMap<u16, ListenerEntry>,
    udp: HashMap<u16, mpsc::Sender<Datagram>>,
    connecting: HashMap<ConnId, oneshot::Sender<Result<TcpStream, NetError>>>,
}

enum Wake {
    Packet(io::Result<Bytes>),
    Cmd(Option<Command>),
    Kick(Option<Kick>),
    Timer,
}

const IDLE: Duration = Duration::from_secs(3600);

impl<D: PacketIo> Driver<D> {
    async fn run(mut self) -> io::Result<()> {
        let mut sleep = Box::pin(tokio::time::sleep(IDLE));
        let result = loop {
            let now = self.env.monotonic();
            let delay = self
                .stack
                .next_poll()
                .map(|d| d.saturating_sub(now))
                .unwrap_or(IDLE);
            sleep.as_mut().reset(tokio::time::Instant::now() + delay);
            let cmd_open = self.cmd_open;
            let wake = poll_fn(|cx| {
                if let Poll::Ready(r) = self.dev.poll_recv(cx) {
                    return Poll::Ready(Wake::Packet(r));
                }
                if cmd_open && let Poll::Ready(c) = self.cmd_rx.poll_recv(cx) {
                    return Poll::Ready(Wake::Cmd(c));
                }
                if let Poll::Ready(k) = self.kick_rx.poll_recv(cx) {
                    return Poll::Ready(Wake::Kick(k));
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Wake::Timer);
                }
                Poll::Pending
            })
            .await;
            let now = self.env.monotonic();
            // What a command does at once (a reset, a timer) is done at this time.
            self.stack.set_clock(now);
            let step = match wake {
                Wake::Packet(Ok(p)) => {
                    let a = self.stack.handle_packet(now, &p);
                    self.process(a).await
                }
                Wake::Packet(Err(e)) => Err(e),
                Wake::Cmd(None) => {
                    self.cmd_open = false;
                    Ok(true)
                }
                Wake::Cmd(Some(Command::Shutdown)) => Ok(false),
                Wake::Cmd(Some(c)) => {
                    self.command(c, now);
                    let a = self.stack.poll(now);
                    self.process(a).await
                }
                Wake::Kick(Some(k)) => {
                    self.kick(k);
                    while let Ok(k) = self.kick_rx.try_recv() {
                        self.kick(k);
                    }
                    let a = self.stack.poll(now);
                    self.process(a).await
                }
                Wake::Kick(None) => Ok(true),
                Wake::Timer => {
                    let a = self.stack.poll(now);
                    self.process(a).await
                }
            };
            match step {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(e) => break Err(e),
            }
            // Drain timers and pending output that are already due.
            for _ in 0..64 {
                let now = self.env.monotonic();
                match self.stack.next_poll() {
                    Some(d) if d <= now => {
                        let a = self.stack.poll(now);
                        if let Err(e) = self.process(a).await {
                            return self.stop(Err(e));
                        }
                    }
                    _ => break,
                }
            }
        };
        self.stop(result)
    }

    fn stop(&mut self, result: io::Result<()>) -> io::Result<()> {
        for s in self.conns.values() {
            let mut b = s.lock();
            // Reads still drain what arrived (and report EOF if it did); writes fail.
            if b.error.is_none() {
                b.error = Some(io::ErrorKind::BrokenPipe);
            }
            if let Some(w) = b.read_waker.take() {
                w.wake();
            }
            if let Some(w) = b.write_waker.take() {
                w.wake();
            }
        }
        self.conns.clear();
        self.listeners.clear();
        self.udp.clear();
        self.connecting.clear();
        result
    }

    /// Transmits packets, forwards events and serves application notifications.
    async fn process(&mut self, mut actions: Actions) -> io::Result<bool> {
        for _ in 0..8 {
            for p in &actions.transmit {
                poll_fn(|cx| self.dev.poll_send(cx, p)).await?;
            }
            for e in &actions.events {
                self.observer.on_event(e);
            }
            let mut ports = Vec::new();
            for a in std::mem::take(&mut actions.app) {
                match a {
                    AppEvent::Incoming { local } => ports.push(local.port()),
                    AppEvent::Conn(id) => self.sync(id),
                    AppEvent::Datagram(d) => {
                        if let Some(tx) = self.udp.get(&d.local.port()) {
                            let _ = tx.try_send(d);
                        }
                    }
                }
            }
            ports.dedup();
            for port in ports {
                self.fill_listener(port);
            }
            // Output queued by the application calls above (and timers now due).
            actions = self.stack.poll(self.env.monotonic());
            if actions.transmit.is_empty() && actions.events.is_empty() && actions.app.is_empty() {
                break;
            }
        }
        Ok(true)
    }

    fn new_stream(
        &mut self,
        id: ConnId,
        local: SocketAddr,
        peer: SocketAddr,
        syn: Option<Arc<ClientSyn>>,
    ) -> TcpStream {
        let shared = Arc::new(StreamShared {
            id,
            buf: Mutex::new(StreamBuf::default()),
            kicked: AtomicBool::new(false),
            kick_tx: self.kick_tx.clone(),
            rx_cap: self.config.stream_rx_buffer.max(1),
            tx_cap: self.config.stream_tx_buffer.max(1),
        });
        self.conns.insert(id, shared.clone());
        TcpStream {
            shared,
            local,
            peer,
            client_syn: syn,
        }
    }

    fn fill_listener(&mut self, port: u16) {
        loop {
            let Some(entry) = self.listeners.get(&port) else {
                return;
            };
            if entry.tx.is_closed() {
                self.listeners.remove(&port);
                return;
            }
            let Ok(permit) = entry.tx.clone().try_reserve_owned() else {
                return;
            };
            let Some(acc) = self.stack.accept(port) else {
                return;
            };
            let stream = self.new_stream(acc.conn, acc.local, acc.remote, acc.client_syn);
            permit.send(stream);
            self.sync(acc.conn);
        }
    }

    fn command(&mut self, c: Command, now: Duration) {
        match c {
            Command::Listen { port, reply } => {
                let r = self.open_check(Transport::Tcp, port).and_then(|()| {
                    if self.listeners.get(&port).is_some_and(|l| !l.tx.is_closed()) {
                        return Err(NetError::PortInUse(port));
                    }
                    let (tx, rx) = mpsc::channel(self.config.accept_queue.max(1));
                    let shared = Arc::new(ListenerShared {
                        port,
                        kicked: AtomicBool::new(false),
                        kick_tx: self.kick_tx.clone(),
                    });
                    self.listeners.insert(
                        port,
                        ListenerEntry {
                            tx,
                            shared: shared.clone(),
                        },
                    );
                    Ok(TcpListener { port, rx, shared })
                });
                let ok = r.is_ok();
                let _ = reply.send(r);
                if ok {
                    self.fill_listener(port);
                }
            }
            Command::Connect {
                local,
                remote,
                reply,
            } => match self.stack.connect(now, local, remote) {
                Ok(id) => {
                    self.connecting.insert(id, reply);
                }
                Err(e) => {
                    let _ = reply.send(Err(NetError::Conn(e)));
                }
            },
            Command::BindUdp { port, reply } => {
                let r = self.open_check(Transport::Udp, port).and_then(|()| {
                    if self.udp.get(&port).is_some_and(|t| !t.is_closed()) {
                        return Err(NetError::PortInUse(port));
                    }
                    let (tx, rx) = mpsc::channel(self.config.udp_queue.max(1));
                    self.udp.insert(port, tx);
                    Ok(rx)
                });
                let _ = reply.send(r);
            }
            Command::SendUdp {
                local,
                remote,
                payload,
            } => {
                if let Err(e) = self.stack.send_udp(local, remote, &payload) {
                    tracing::debug!(error = %e, "UDP send refused");
                }
            }
            Command::SetSurface {
                addr,
                surface,
                reply,
            } => {
                let r = self
                    .stack
                    .set_surface(addr, surface)
                    .map_err(NetError::from);
                let _ = reply.send(r);
            }
            Command::SetPersona {
                addr,
                persona,
                reply,
            } => {
                let r = self
                    .stack
                    .set_persona(addr, persona)
                    .map_err(NetError::from);
                let _ = reply.send(r);
            }
            Command::AddHost { host, reply } => {
                let r = self.stack.add_host(*host).map_err(NetError::from);
                let _ = reply.send(r);
            }
            Command::RemoveHost { addr, reply } => {
                let gone: Vec<ConnId> = self
                    .conns
                    .iter()
                    .filter(|(id, _)| {
                        self.stack
                            .status(**id)
                            .is_some_and(|st| st.local.ip() == addr)
                    })
                    .map(|(id, _)| *id)
                    .collect();
                let removed = self.stack.remove_host(addr);
                for id in gone {
                    if let Some(s) = self.conns.remove(&id) {
                        let mut b = s.lock();
                        b.error.get_or_insert(io::ErrorKind::ConnectionAborted);
                        if let Some(w) = b.read_waker.take() {
                            w.wake();
                        }
                        if let Some(w) = b.write_waker.take() {
                            w.wake();
                        }
                    }
                }
                let _ = reply.send(Ok(removed));
            }
            Command::Shutdown => {}
        }
    }

    fn open_check(&self, t: Transport, port: u16) -> Result<(), NetError> {
        let open = self
            .stack
            .addresses()
            .into_iter()
            .any(|a| self.stack.port_state(a, t, port) == Some(PortState::Open));
        if open {
            Ok(())
        } else {
            Err(NetError::PortNotOpen(port))
        }
    }

    fn kick(&mut self, k: Kick) {
        match k {
            Kick::Conn(id) => {
                if let Some(s) = self.conns.get(&id) {
                    s.kicked.store(false, Ordering::Release);
                }
                self.sync(id);
            }
            Kick::Listener(port) => {
                if let Some(l) = self.listeners.get(&port) {
                    l.shared.kicked.store(false, Ordering::Release);
                }
                self.fill_listener(port);
            }
        }
    }

    /// Moves data between a connection's application buffers and the stack.
    fn sync(&mut self, id: ConnId) {
        if let Some(reply) = self.connecting.remove(&id) {
            match self.stack.status(id) {
                Some(st) if st.state == TcpState::SynSent => {
                    self.connecting.insert(id, reply);
                    return;
                }
                Some(st) if st.state != TcpState::Closed => {
                    let stream = self.new_stream(id, st.local, st.remote, None);
                    if reply.send(Ok(stream)).is_err() {
                        self.stack.abort(id);
                        self.conns.remove(&id);
                        return;
                    }
                }
                Some(st) => {
                    let e = st.error.unwrap_or(ConnError::Closed);
                    let _ = reply.send(Err(NetError::Conn(e)));
                    self.stack.close(id);
                    return;
                }
                None => {
                    let _ = reply.send(Err(NetError::Conn(ConnError::Closed)));
                    return;
                }
            }
        }
        let Some(shared) = self.conns.get(&id).cloned() else {
            return;
        };
        let mut b = shared.lock();
        let mut wake_writer = false;
        let mut wake_reader = false;
        if b.abort_requested || (b.dropped && b.reset_on_drop) {
            b.tx.clear();
            b.urgent = None;
            b.error.get_or_insert(io::ErrorKind::ConnectionReset);
            if let Some(w) = b.read_waker.take() {
                w.wake();
            }
            if let Some(w) = b.write_waker.take() {
                w.wake();
            }
            drop(b);
            self.conns.remove(&id);
            self.stack.abort(id);
            return;
        }
        if let Some(on) = b.nodelay.take() {
            let _ = self.stack.set_nodelay(id, on);
        }
        // A newer urgent byte replaces one not yet taken, as it does in the stack.
        if let Ok(Some(byte)) = self.stack.recv_urgent(id) {
            b.oob = Some(byte);
        }
        while !b.tx.is_empty() {
            // Ordinary data up to the urgent range goes first, then the urgent range itself.
            let sent = match b.urgent {
                Some((0, end)) => self.stack.send_urgent(id, b.tx.get(..end).unwrap_or(&[])),
                Some((start, _)) => self.stack.send(id, b.tx.get(..start).unwrap_or(&[])),
                None => self.stack.send(id, &b.tx),
            };
            match sent {
                Ok(n) if n > 0 => {
                    b.tx.advance(n);
                    b.urgent = b
                        .urgent
                        .map(|(s, e)| (s.saturating_sub(n), e.saturating_sub(n)))
                        .filter(|u| u.1 > 0);
                    wake_writer = true;
                }
                Ok(_) | Err(ConnError::WouldBlock) | Err(ConnError::NotConnected) => break,
                Err(e) => {
                    b.error.get_or_insert(io_kind(e));
                    b.tx.clear();
                    b.urgent = None;
                    wake_writer = true;
                    wake_reader = true;
                    break;
                }
            }
        }
        if b.dropped {
            // Like closing a socket: what was written still goes out, then FIN; unread data
            // resets instead when the persona says so (RFC 2525 §2.17).
            if !b.tx.is_empty() && b.error.is_none() {
                return;
            }
            let unread = !b.rx.is_empty();
            drop(b);
            self.conns.remove(&id);
            let reset = unread
                && self
                    .stack
                    .conn_persona(id)
                    .is_some_and(|p| p.tcp.connection.close_with_unread_data == CloseAction::Reset);
            if reset {
                self.stack.abort(id);
            } else {
                self.stack.close(id);
            }
            return;
        }
        if b.shutdown_requested && b.tx.is_empty() && !b.shutdown_sent {
            b.shutdown_sent = true;
            let _ = self.stack.shutdown(id);
        }
        let mut chunk = [0u8; 8192];
        while b.rx.len() < shared.rx_cap && !b.rx_eof {
            // What follows an urgent mark waits until the application has read up to it.
            if !b.rx.is_empty() && self.stack.urgent_mark(id) == Some(0) {
                break;
            }
            let room = (shared.rx_cap - b.rx.len()).min(chunk.len());
            match self.stack.recv(id, &mut chunk[..room]) {
                Ok(0) => {
                    b.rx_eof = true;
                    wake_reader = true;
                }
                Ok(n) => {
                    b.rx.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
                    wake_reader = true;
                }
                Err(ConnError::WouldBlock) | Err(ConnError::NotConnected) => break,
                Err(e) => {
                    b.error.get_or_insert(io_kind(e));
                    wake_reader = true;
                    wake_writer = true;
                    break;
                }
            }
        }
        if wake_reader && let Some(w) = b.read_waker.take() {
            w.wake();
        }
        if wake_writer && let Some(w) = b.write_waker.take() {
            w.wake();
        }
    }
}
