//! One rsh-netstack stack per decoy address: the device between it and the hub, and the loops
//! that hand its connections and datagrams to the node.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use rsh_netstack::bridge::PacketIo;
use rsh_netstack::bridge::{
    BridgeConfig, NetObserver, NetStack, TcpListener, TcpStream, UdpSocket,
};
use rsh_netstack::surface::PortSet;
use rsh_netstack::{HostConfig, NetEvent, NetPersona, Stack, StackConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::Shared;
use super::events::TunnelMetrics;
use crate::catalog::Catalog;
use crate::frontend::data::DataSocket;
use crate::frontend::{Accepted, Datagram, DatagramReply, Endpoint, Inbound};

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
    /// Every packet for the address (except data-listener ports).
    Host(IpAddr),
    /// TCP packets for one data-listener port of the address.
    Data(IpAddr, u16),
}

/// A running stack.
pub(super) struct StackRun {
    pub net: NetStack,
    pub listeners: Vec<(u16, TcpListener)>,
    pub sockets: Vec<(u16, UdpSocket)>,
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

/// Builds and starts the stack of `spec`, registers its queue under `key`, listens on its
/// ports. On error nothing stays registered.
pub(super) async fn start_stack(
    shared: &Arc<Shared>,
    spec: &StackSpec,
    key: QueueKey,
) -> Result<StackRun, String> {
    let cfg = &shared.cfg;
    let mut surface = cfg.surface.clone();
    let tcp: Vec<u16> = spec.tcp.iter().copied().collect();
    let udp: Vec<u16> = spec.udp.iter().copied().collect();
    surface.tcp.open = PortSet::of(&tcp);
    surface.udp.open = PortSet::of(&udp);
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
    let predictable_isn = predictable_isn(spec, cfg.limits.unpredictable_isn_bits);
    let device = TunnelDevice {
        rx,
        address: spec.address,
        predictable_isn: predictable_isn.is_some(),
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
    let mut run = StackRun {
        net: net.clone(),
        listeners: Vec::new(),
        sockets: Vec::new(),
    };
    for p in &tcp {
        match net.listen(*p).await {
            Ok(l) => run.listeners.push((*p, l)),
            Err(e) => {
                net.shutdown().await;
                return Err(format!("listen tcp/{p}: {e}"));
            }
        }
    }
    for p in &udp {
        match net.bind_udp(*p).await {
            Ok(s) => run.sockets.push((*p, s)),
            Err(e) => {
                net.shutdown().await;
                return Err(format!("bind udp/{p}: {e}"));
            }
        }
    }
    shared.queues.write().insert(key, tx);
    if let (Some(reason), QueueKey::Host(_)) = (&predictable_isn, key) {
        tracing::warn!(
            target: "rsh_farm::tunnel",
            address = %spec.address,
            persona = %spec.persona_name,
            isn = %reason,
            "stack persona has predictable initial sequence numbers: every reply on this address stays inside the amplification budget"
        );
    }
    Ok(run)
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
    }
}

/// The stack's device: packets from the dispatcher in, packets to the egress guard out.
struct TunnelDevice {
    rx: mpsc::Receiver<Bytes>,
    address: IpAddr,
    /// The persona's initial sequence numbers are predictable: every packet is budgeted.
    predictable_isn: bool,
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
        self.shared
            .egress(self.address, packet, self.predictable_isn);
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
        permit.send(Inbound::Stream(Accepted {
            io: Box::new(stream),
            peer,
            endpoint,
            abort: None,
        }));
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

/// How long a data-listener stack outlives its last stream (closing handshakes).
const DATA_LINGER: Duration = Duration::from_secs(10);

/// Keeps a data-listener stack registered while its listener or a stream accepted from it
/// lives.
pub(super) struct DataGuard {
    pub key: QueueKey,
    pub shared: Arc<Shared>,
    pub net: NetStack,
}

impl Drop for DataGuard {
    fn drop(&mut self) {
        let shared = self.shared.clone();
        let key = self.key;
        let net = self.net.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move {
                    tokio::time::sleep(DATA_LINGER).await;
                    release(&shared, key);
                    net.shutdown().await;
                });
            }
            Err(_) => release(&shared, key),
        }
    }
}

fn release(shared: &Shared, key: QueueKey) {
    shared.queues.write().remove(&key);
    if let QueueKey::Data(ip, port) = key {
        shared.data_reserved.lock().remove(&(ip, port));
    }
    shared.data_open.fetch_sub(1, Ordering::Relaxed);
}

/// A data listener on a tunnel address: a stack of its own (same persona and uptime as the
/// address's) that serves one TCP port.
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
            Ok(Accepted {
                io: Box::new(GuardedStream {
                    inner: stream,
                    _guard: self.guard.clone(),
                }),
                peer,
                endpoint: Endpoint::tcp(self.logical),
                abort: None,
            })
        })
    }
}

/// A stream that keeps its data-listener stack alive.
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
