//! One rsh-netstack stack per decoy address: the device between it and the hub, and the loops
//! that hand its connections and datagrams to the node.
//!
//! A running stack changes in place: ports opened or closed (`NetStack::set_surface`, its
//! accept and datagram loops started or stopped), its persona replaced
//! (`NetStack::set_persona`: connections in progress keep theirs, generators carry on), data
//! listeners opened on it and closed again. Connections are never cut by a change; only a
//! stopped address ends them.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use rsh_netstack::bridge::PacketIo;
use rsh_netstack::bridge::{
    AbortHandle, BridgeConfig, NetObserver, NetStack, TcpListener, TcpStream, UdpSocket,
};
use rsh_netstack::surface::PortSet;
use rsh_netstack::{HostConfig, NetEvent, NetPersona, Stack, StackConfig, Surface};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::Shared;
use super::events::TunnelMetrics;
use crate::catalog::Catalog;
use crate::frontend::data::DataSocket;
use crate::frontend::{Accepted, ConnAbort, Datagram, DatagramReply, Endpoint, Inbound};

/// What one stack serves.
#[derive(Clone, Debug)]
pub(super) struct StackSpec {
    pub address: IpAddr,
    pub persona_name: String,
    pub persona: Arc<NetPersona>,
    pub uptime: Duration,
    pub tcp: BTreeSet<u16>,
    pub udp: BTreeSet<u16>,
}

/// Where the dispatcher delivers a stack's packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum QueueKey {
    /// Every packet for the address (data listeners included: they are ports of its stack).
    Host(IpAddr),
}

/// A running stack.
pub(super) struct StackRun {
    pub net: NetStack,
    /// Whether its persona draws predictable initial sequence numbers (read by its device;
    /// changes with the persona).
    pub predictable_isn: Arc<AtomicBool>,
}

/// Parses a stack persona document (rsh-netstack `NetPersona` YAML).
pub(super) fn parse_persona(text: &str) -> Result<NetPersona, String> {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .map_err(|e| format!("stack persona: {e}"))
}

/// Uptime of a new address: uniform in `[min, max]` from the node's randomness.
pub(super) fn draw_uptime(env: &dyn Env, min_secs: u64, max_secs: u64) -> Duration {
    let span = max_secs.saturating_sub(min_secs).saturating_add(1);
    let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
    Duration::from_secs(min_secs.saturating_add(r % span.max(1)))
}

/// Catalogue kind under which the boot time of every tunnel address is kept.
const BOOT_KIND: &str = "tunnel-boot";

/// The uptime `address` reports now. Its boot time is drawn once (an uptime uniform in
/// `[min_secs, max_secs]` before the first start) and kept by the catalogue
/// (`state_dir/kept/tunnel-boot/<address>`), so the uptime grows with wall time across stack
/// rebuilds and node restarts. Without a state directory it is kept for the life of the
/// process.
pub(super) fn address_uptime(
    catalog: &Catalog,
    env: &dyn Env,
    address: IpAddr,
    min_secs: u64,
    max_secs: u64,
) -> Duration {
    let now = env
        .now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = address.to_string().replace(':', "-");
    let kept = catalog.persistent(BOOT_KIND, &name, &mut || {
        let up = draw_uptime(env, min_secs, max_secs);
        now.saturating_sub(up.as_secs()).to_be_bytes().to_vec()
    });
    match kept
        .ok()
        .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
    {
        Some(boot) => Duration::from_secs(now.saturating_sub(u64::from_be_bytes(boot))),
        None => draw_uptime(env, min_secs, max_secs),
    }
}

/// The port surface of an address: the configured template with `tcp` and `udp` open.
pub(super) fn surface_of(template: &Surface, tcp: &BTreeSet<u16>, udp: &BTreeSet<u16>) -> Surface {
    let mut surface = template.clone();
    let tcp: Vec<u16> = tcp.iter().copied().collect();
    let udp: Vec<u16> = udp.iter().copied().collect();
    surface.tcp.open = PortSet::of(&tcp);
    surface.udp.open = PortSet::of(&udp);
    surface
}

/// The TCP ports the address's data listeners hold.
pub(super) fn data_ports(shared: &Shared, address: IpAddr) -> BTreeSet<u16> {
    shared
        .data_reserved
        .lock()
        .iter()
        .filter(|(ip, _)| *ip == address)
        .map(|(_, p)| *p)
        .collect()
}

/// Sets the running stack's surface of `address` from its spec and its data listeners.
/// Serialised, so that the address's endpoints and data listeners never undo each other.
pub(super) async fn apply_surface(shared: &Arc<Shared>, address: IpAddr) -> Result<(), String> {
    let _serial = shared.surface_lock.lock().await;
    let (spec, net) = {
        let spec = shared.specs.read().get(&address).cloned();
        let net = shared.nets.read().get(&address).cloned();
        match (spec, net) {
            (Some(s), Some(n)) => (s, n),
            _ => return Err("address not served".into()),
        }
    };
    let mut tcp = spec.tcp.clone();
    tcp.extend(data_ports(shared, address));
    net.set_surface(address, surface_of(&shared.cfg.surface, &tcp, &spec.udp))
        .await
        .map_err(|e| e.to_string())
}

/// Builds and starts the stack of `spec` with its ports open in the surface, and registers
/// its queue. Listening is the caller's ([`HostPorts`]). On error nothing stays registered.
pub(super) async fn start_stack(
    shared: &Arc<Shared>,
    spec: &StackSpec,
) -> Result<StackRun, String> {
    let cfg = &shared.cfg;
    let surface = surface_of(&cfg.surface, &spec.tcp, &spec.udp);
    let stack = Stack::new(
        StackConfig {
            hosts: vec![HostConfig {
                address: spec.address,
                persona: spec.persona.clone(),
                surface,
                uptime_at_origin: spec.uptime,
            }],
            limits: cfg.stack.clone(),
        },
        shared.env.clone(),
    )
    .map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel(cfg.limits.stack_queue.max(1));
    let isn = predictable_isn(spec, cfg.limits.unpredictable_isn_bits);
    warn_predictable(spec, isn.as_deref());
    let flag = Arc::new(AtomicBool::new(isn.is_some()));
    let device = TunnelDevice {
        rx,
        address: spec.address,
        predictable_isn: flag.clone(),
        shared: shared.clone(),
    };
    let bridge = BridgeConfig {
        stream_rx_buffer: cfg.bridge.stream_rx_buffer,
        stream_tx_buffer: cfg.bridge.stream_tx_buffer,
        accept_queue: cfg.bridge.accept_queue,
        udp_queue: cfg.bridge.udp_queue,
        command_queue: cfg.bridge.udp_reply_queue.max(64),
    };
    let observer: Arc<dyn NetObserver> = Arc::new(StackObserver(shared.clone()));
    let (net, _driver) = NetStack::spawn(stack, device, shared.env.clone(), observer, bridge);
    shared
        .queues
        .write()
        .insert(QueueKey::Host(spec.address), tx);
    shared.nets.write().insert(spec.address, net.clone());
    Ok(StackRun {
        net,
        predictable_isn: flag,
    })
}

/// Replaces the persona of a running stack: new connections and replies use it, connections
/// in progress keep theirs, generators whose specification is unchanged carry on (uptime, IP
/// ID and ISN sequences).
pub(super) async fn change_persona(
    net: &NetStack,
    spec: &StackSpec,
    flag: &AtomicBool,
    min_isn_bits: u32,
) -> Result<(), String> {
    net.set_persona(spec.address, spec.persona.clone())
        .await
        .map_err(|e| e.to_string())?;
    let isn = predictable_isn(spec, min_isn_bits);
    warn_predictable(spec, isn.as_deref());
    flag.store(isn.is_some(), Ordering::Relaxed);
    Ok(())
}

fn warn_predictable(spec: &StackSpec, reason: Option<&str>) {
    if let Some(reason) = reason {
        tracing::warn!(
            target: "rsh_farm::tunnel",
            address = %spec.address,
            persona = %spec.persona_name,
            isn = %reason,
            "stack persona has predictable initial sequence numbers: every reply on this address stays inside the amplification budget"
        );
    }
}

/// The accept and datagram loops of one address, one per open port, each with its own
/// cancellation (closing a port drops its listener or socket).
pub(super) struct HostPorts {
    pub tcp: HashMap<u16, CancellationToken>,
    pub udp: HashMap<u16, CancellationToken>,
}

/// Where a host's loops hand their work.
pub(super) struct LoopTargets {
    pub tx: mpsc::Sender<Inbound>,
    pub dtx: mpsc::Sender<Inbound>,
    pub max_datagram: usize,
}

impl HostPorts {
    pub fn new() -> Self {
        Self {
            tcp: HashMap::new(),
            udp: HashMap::new(),
        }
    }

    /// Listens on TCP `port` and starts its accept loop under `parent`.
    pub async fn open_tcp(
        &mut self,
        net: &NetStack,
        address: IpAddr,
        port: u16,
        parent: &CancellationToken,
        to: &LoopTargets,
        shared: &Arc<Shared>,
    ) -> Result<(), String> {
        if self.tcp.contains_key(&port) {
            return Ok(());
        }
        let listener = net
            .listen(port)
            .await
            .map_err(|e| format!("listen tcp/{port}: {e}"))?;
        let cancel = parent.child_token();
        tokio::spawn(accept_loop(
            listener,
            Endpoint::tcp(SocketAddr::new(address, port)),
            to.tx.clone(),
            cancel.clone(),
            shared.clone(),
        ));
        self.tcp.insert(port, cancel);
        Ok(())
    }

    /// Binds UDP `port` and starts its datagram loop under `parent`.
    pub async fn open_udp(
        &mut self,
        net: &NetStack,
        address: IpAddr,
        port: u16,
        parent: &CancellationToken,
        to: &LoopTargets,
        shared: &Arc<Shared>,
    ) -> Result<(), String> {
        if self.udp.contains_key(&port) {
            return Ok(());
        }
        let socket = net
            .bind_udp(port)
            .await
            .map_err(|e| format!("bind udp/{port}: {e}"))?;
        let cancel = parent.child_token();
        tokio::spawn(udp_loop(
            socket,
            Endpoint::udp(SocketAddr::new(address, port)),
            to.dtx.clone(),
            cancel.clone(),
            shared.clone(),
            to.max_datagram,
        ));
        self.udp.insert(port, cancel);
        Ok(())
    }

    /// Stops the loop of TCP `port` (its listener is dropped; connections stay).
    pub fn close_tcp(&mut self, port: u16) {
        if let Some(c) = self.tcp.remove(&port) {
            c.cancel();
        }
    }

    /// Stops the loop of UDP `port`.
    pub fn close_udp(&mut self, port: u16) {
        if let Some(c) = self.udp.remove(&port) {
            c.cancel();
        }
    }
}

/// Why the initial sequence numbers of `spec`'s persona are predictable (see
/// [`super::flows::predictable_isn`]), or `None`.
pub(super) fn predictable_isn(spec: &StackSpec, min_bits: u32) -> Option<String> {
    super::flows::predictable_isn(&spec.persona.tcp.isn, min_bits)
}

struct StackObserver(Arc<Shared>);

impl NetObserver for StackObserver {
    fn on_event(&self, event: &NetEvent) {
        self.0.metrics.count_net_event(event);
        if let NetEvent::ClientSyn(syn) = event
            && syn.port_state == rsh_netstack::PortState::Open
        {
            self.0.keep_syn(syn);
        }
    }
}

/// The stack's device: packets from the dispatcher in, packets to the egress guard out.
struct TunnelDevice {
    rx: mpsc::Receiver<Bytes>,
    address: IpAddr,
    /// The persona's initial sequence numbers are predictable: every packet is budgeted.
    predictable_isn: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

impl PacketIo for TunnelDevice {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(p)) => Poll::Ready(Ok(p)),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "decoy address no longer served",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, _cx: &mut Context<'_>, packet: &Bytes) -> Poll<io::Result<()>> {
        // Never blocks: what the guard or the hub refuses is dropped and counted, as a
        // network interface drops on a full queue.
        self.shared.egress(
            self.address,
            packet,
            self.predictable_isn.load(Ordering::Relaxed),
        );
        Poll::Ready(Ok(()))
    }
}

/// Hands established connections of `port` to the node, waiting for room in its queue first
/// (a saturated node stops accepting; the stack's backlog absorbs, then refuses).
pub(super) async fn accept_loop(
    mut listener: TcpListener,
    endpoint: Endpoint,
    tx: mpsc::Sender<Inbound>,
    cancel: CancellationToken,
    shared: Arc<Shared>,
) {
    loop {
        let permit = tokio::select! {
            () = cancel.cancelled() => return,
            p = tx.reserve() => match p {
                Ok(p) => p,
                Err(_) => return,
            },
        };
        let stream = tokio::select! {
            () = cancel.cancelled() => return,
            s = listener.accept() => match s {
                Ok(s) => s,
                Err(_) => return,
            },
        };
        TunnelMetrics::inc(&shared.metrics.streams_accepted);
        shared.counters.accepted.fetch_add(1, Ordering::Relaxed);
        let peer = stream.peer_addr();
        let client_syn = shared.take_syn(peer, endpoint.addr);
        let abort: Arc<dyn ConnAbort> = Arc::new(StackAbort(stream.abort_handle()));
        permit.send(Inbound::Stream(Accepted {
            io: Box::new(stream),
            peer,
            endpoint,
            abort: Some(abort),
            client_syn,
        }));
    }
}

/// A userspace connection's reset: the stack sends a real RST (with the persona's fields)
/// when the session drops the stream.
struct StackAbort(AbortHandle);

impl ConnAbort for StackAbort {
    fn reset(&self) {
        self.0.reset_on_drop();
    }
}

/// Reply path of a tunnel UDP port: queued to the port's loop, never waits.
struct TunnelUdpReply {
    tx: mpsc::Sender<(SocketAddr, Bytes)>,
    shared: Arc<Shared>,
}

impl DatagramReply for TunnelUdpReply {
    fn send(&self, peer: SocketAddr, payload: Bytes) -> BoxFuture<'_, io::Result<()>> {
        let r = match self.tx.try_send((peer, payload)) {
            Ok(()) => Ok(()),
            Err(_) => {
                TunnelMetrics::inc(&self.shared.metrics.datagram_replies_dropped);
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "tunnel reply queue full",
                ))
            }
        };
        Box::pin(async move { r })
    }
}

/// Hands datagrams of `port` to the node and sends its replies.
pub(super) async fn udp_loop(
    mut socket: UdpSocket,
    endpoint: Endpoint,
    tx: mpsc::Sender<Inbound>,
    cancel: CancellationToken,
    shared: Arc<Shared>,
    max_datagram: usize,
) {
    let (reply_tx, mut reply_rx) = mpsc::channel(shared.cfg.bridge.udp_reply_queue.max(1));
    let reply: Arc<dyn DatagramReply> = Arc::new(TunnelUdpReply {
        tx: reply_tx,
        shared: shared.clone(),
    });
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            d = socket.recv() => {
                let Some(d) = d else { return };
                TunnelMetrics::inc(&shared.metrics.datagrams_received);
                shared.counters.datagrams.fetch_add(1, Ordering::Relaxed);
                let mut payload = d.payload;
                payload.truncate(max_datagram);
                let item = Inbound::Datagram(Datagram {
                    endpoint,
                    peer: d.remote,
                    payload,
                    reply: reply.clone(),
                });
                if tx.try_send(item).is_err() {
                    TunnelMetrics::inc(&shared.metrics.datagrams_dropped);
                    shared.counters.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            r = reply_rx.recv() => {
                let Some((peer, payload)) = r else { return };
                if socket.send_to(endpoint.addr, peer, payload).await.is_err() {
                    return;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Data listeners
// ---------------------------------------------------------------------------------------------

/// How long a data port stays open after its listener and last stream are gone (closing
/// handshakes).
const DATA_LINGER: Duration = Duration::from_secs(10);

/// Keeps a data port of an address open (in its stack's surface) while its listener or a
/// stream accepted from it lives; closes it a little after.
pub(super) struct DataGuard {
    pub address: IpAddr,
    pub port: u16,
    pub shared: Arc<Shared>,
}

impl Drop for DataGuard {
    fn drop(&mut self) {
        let shared = self.shared.clone();
        let (address, port) = (self.address, self.port);
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move {
                    tokio::time::sleep(DATA_LINGER).await;
                    release(&shared, address, port).await;
                });
            }
            Err(_) => {
                shared.data_reserved.lock().remove(&(address, port));
                shared.data_open.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Frees a data port and closes it in the address's surface (if the address still runs).
pub(super) async fn release(shared: &Arc<Shared>, address: IpAddr, port: u16) {
    shared.data_reserved.lock().remove(&(address, port));
    shared.data_open.fetch_sub(1, Ordering::Relaxed);
    if let Err(e) = apply_surface(shared, address).await {
        tracing::debug!(target: "rsh_farm::tunnel", %address, port, error = %e, "data port not closed in the surface");
    }
}

/// A data listener on a tunnel address: a TCP port of the address's own stack, so its
/// connections share the address's persona, uptime, IP ID and ISN sequences.
pub(super) struct TunnelDataSocket {
    pub logical: SocketAddr,
    pub listener: TcpListener,
    pub guard: Arc<DataGuard>,
}

impl DataSocket for TunnelDataSocket {
    fn logical(&self) -> SocketAddr {
        self.logical
    }

    fn bound(&self) -> SocketAddr {
        self.logical
    }

    fn accept(&mut self) -> BoxFuture<'_, io::Result<Accepted>> {
        Box::pin(async move {
            let stream = self.listener.accept().await?;
            let peer = stream.peer_addr();
            let client_syn = self.guard.shared.take_syn(peer, self.logical);
            let abort: Arc<dyn ConnAbort> = Arc::new(StackAbort(stream.abort_handle()));
            Ok(Accepted {
                io: Box::new(GuardedStream {
                    inner: stream,
                    _guard: self.guard.clone(),
                }),
                peer,
                client_syn,
                endpoint: Endpoint::tcp(self.logical),
                abort: Some(abort),
            })
        })
    }
}

/// A stream that keeps its data port open.
struct GuardedStream {
    inner: TcpStream,
    _guard: Arc<DataGuard>,
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CatalogConfig;

    fn catalog(dir: &std::path::Path, env: Arc<dyn Env>) -> Catalog {
        Catalog::new(CatalogConfig::default(), Some(dir.to_path_buf()), env)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn an_address_keeps_its_boot_time_across_rebuilds_and_restarts() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let test_env = Arc::new(rsh_base::TestEnv::new(1_800_000_000, 7));
        let env: Arc<dyn Env> = test_env.clone();
        let a: IpAddr = "192.0.2.10".parse().unwrap_or_else(|e| panic!("{e}"));
        let b: IpAddr = "192.0.2.11".parse().unwrap_or_else(|e| panic!("{e}"));
        let cat = catalog(dir.path(), env.clone());
        let first = address_uptime(&cat, env.as_ref(), a, 3_600, 86_400);
        assert!((3_600..=86_400).contains(&first.as_secs()), "{first:?}");
        // A rebuild later: the uptime grew with the clock.
        test_env.advance(Duration::from_secs(100));
        assert_eq!(
            address_uptime(&cat, env.as_ref(), a, 3_600, 86_400),
            first + Duration::from_secs(100)
        );
        // A restart: a new catalogue over the same state directory.
        test_env.advance(Duration::from_secs(50));
        let restarted = catalog(dir.path(), env.clone());
        assert_eq!(
            address_uptime(&restarted, env.as_ref(), a, 3_600, 86_400),
            first + Duration::from_secs(150)
        );
        // Another address draws its own.
        let other = address_uptime(&restarted, env.as_ref(), b, 3_600, 86_400);
        assert!((3_600..=86_400).contains(&other.as_secs()));
    }
}
