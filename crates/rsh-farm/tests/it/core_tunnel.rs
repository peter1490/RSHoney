//! The tunnel frontend end to end: a sensor (rsh-edge's sans-IO `SensorCore`, driven in this
//! process over loopback UDP on ephemeral ports) forwards captured packets to the node's hub;
//! the node's userspace stack answers as the decoy and the replies come back through the hub
//! to the sensor. Covers TCP to the HTTP surface and UDP to a datagram service with the true
//! peer address, unknown or mis-keyed sensors, revocation at reconcile, bounded floods, the
//! reflection guard, key canaries and arbitrary bytes at both layers.

use crate::common;
use crate::kill_switches::{Feed, apply_list, entry};

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use parking_lot::Mutex;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_base::{BoxFuture, BoxedIo, Env, SystemEnv, Transport};
use rsh_core::fleet::kill::KillScope;
use rsh_core::fleet::{Decoy, DesiredState, NodeState, Surface};
use rsh_edge::SensorConfig;
use rsh_edge::keys::{PrivateKey, PublicKey};
use rsh_edge::packet::PacketInfo;
use rsh_edge::path::DfMode;
use rsh_edge::sensor::{CaptureOutcome, IoFailure, SensorCore, SensorIo};
use rsh_edge::tunnel::TunnelState;
use rsh_farm::NodeConfig;
use rsh_farm::config::FrontendKind;
use rsh_farm::frontend::tunnel::{TunnelConfig, TunnelEvent, TunnelFrontend};
use rsh_farm::kill_list::KillListSource;
use rsh_farm::services::{
    DatagramIn, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
};
use rsh_netstack::wire::{ipv4, tcp, udp};
use tokio::net::UdpSocket;

const ATTACKER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
const DECOY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const ECHO_PORT: u16 = 9999;

// ---------------------------------------------------------------------------------------------
// A datagram service that answers `pong:<payload>` and remembers who asked
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct EchoService {
    seen: Arc<Mutex<Vec<(SocketAddr, SocketAddr)>>>,
    factor: usize,
}

struct EchoInstance {
    seen: Arc<Mutex<Vec<(SocketAddr, SocketAddr)>>>,
    factor: usize,
}

impl Service for EchoService {
    fn name(&self) -> &'static str {
        "tunnel-echo"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["tunnel-echo"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Udp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(EchoInstance {
            seen: self.seen.clone(),
            factor: self.factor.max(1),
        }))
    }
}

impl ServiceInstance for EchoInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, _io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async { SessionEnd::reason("unsupported") })
    }
    fn datagram(self: Arc<Self>, d: DatagramIn, ctx: SessionCtx) -> BoxFuture<'static, Vec<Bytes>> {
        self.seen.lock().push((ctx.conn.peer, ctx.conn.local));
        let mut out = b"pong:".to_vec();
        out.extend_from_slice(&d.payload.repeat(self.factor));
        Box::pin(async move { vec![Bytes::from(out)] })
    }
}

fn echo_surface() -> Surface {
    Surface {
        port: ECHO_PORT,
        transport: Transport::Udp,
        protocol: "tunnel-echo".into(),
        tls: None,
    }
}

const DL_PORT: u16 = 2121;

/// A stream service that opens one data listener, says `PORT <n>`, and reports what arrives.
struct DlService;
struct DlInstance;

impl Service for DlService {
    fn name(&self) -> &'static str {
        "tunnel-dl"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["tunnel-dl"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(DlInstance))
    }
}

impl ServiceInstance for DlInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        Box::pin(async move {
            let (_r, mut w) = tokio::io::split(io);
            let Some(dl) = ctx.data_listeners.clone() else {
                let _ = w.write_all(b"NONE\n").await;
                return SessionEnd::reason("done");
            };
            let request = rsh_farm::frontend::data::DataListenRequest {
                label: Some("tunnel-data".into()),
                ..Default::default()
            };
            let mut l = match dl.listen(request).await {
                Ok(l) => l,
                Err(e) => {
                    let _ = w.write_all(format!("ERR {e}\n").as_bytes()).await;
                    return SessionEnd::reason("done");
                }
            };
            let _ = w
                .write_all(format!("PORT {}\n", l.local_addr().port()).as_bytes())
                .await;
            let accepted = tokio::select! {
                r = l.accept() => r,
                () = ctx.cancel.cancelled() => return SessionEnd::reason("cancelled"),
            };
            match accepted {
                Ok(mut c) => {
                    let mut data = Vec::new();
                    let _ = (&mut c.io).take(64).read_to_end(&mut data).await;
                    let line = format!("GOT {} from {}\n", String::from_utf8_lossy(&data), c.peer);
                    let _ = w.write_all(line.as_bytes()).await;
                }
                Err(e) => {
                    let _ = w.write_all(format!("ERR {e}\n").as_bytes()).await;
                }
            }
            let _ = w.shutdown().await;
            SessionEnd::reason("done")
        })
    }
}

fn dl_surface() -> Surface {
    Surface {
        port: DL_PORT,
        transport: Transport::Tcp,
        protocol: "tunnel-dl".into(),
        tls: None,
    }
}

const BLOB_PORT: u16 = 7070;
/// What the bulk service writes as soon as a connection is accepted.
const BLOB_SIZE: usize = 64 * 1024;

/// A stream service that writes [`BLOB_SIZE`] bytes as soon as it accepts, then waits for
/// the client to close: the largest reply a blind spoofer could ask for.
struct BlobService;
struct BlobInstance;

impl Service for BlobService {
    fn name(&self) -> &'static str {
        "tunnel-blob"
    }
    fn protocols(&self) -> &'static [&'static str] {
        &["tunnel-blob"]
    }
    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }
    fn build(&self, _ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        Ok(Arc::new(BlobInstance))
    }
}

impl ServiceInstance for BlobInstance {
    fn profile(&self) -> Option<String> {
        None
    }
    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        Box::pin(async move {
            let (mut r, mut w) = tokio::io::split(io);
            let blob: Vec<u8> = (0..BLOB_SIZE).map(|i| (i % 251) as u8).collect();
            tokio::select! {
                _ = w.write_all(&blob) => {}
                () = ctx.cancel.cancelled() => return SessionEnd::reason("cancelled"),
            }
            let mut sink = [0u8; 256];
            loop {
                tokio::select! {
                    n = r.read(&mut sink) => match n {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    },
                    () = ctx.cancel.cancelled() => break,
                }
            }
            SessionEnd::reason("done")
        })
    }
}

fn blob_surface() -> Surface {
    Surface {
        port: BLOB_PORT,
        transport: Transport::Tcp,
        protocol: "tunnel-blob".into(),
        tls: None,
    }
}

// ---------------------------------------------------------------------------------------------
// Packets
// ---------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let seg = tcp::build(
        &tcp::TcpOut {
            src_port: src.1,
            dst_port: dst.1,
            seq,
            ack,
            x2: 0,
            flags: tcp::TcpFlags(flags),
            window: 64_240,
            urgent: 0,
            options,
            payload,
        },
        IpAddr::V4(src.0),
        IpAddr::V4(dst.0),
    );
    ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 0x2222,
            df: true,
            ttl: 52,
            protocol: ipv4::proto::TCP,
            src: src.0,
            dst: dst.0,
        },
        &seg,
    )
}

fn syn(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), seq: u32) -> Vec<u8> {
    // MSS 1460, SACK permitted, window scale 7.
    let opts = [2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7];
    tcp_packet(src, dst, seq, 0, tcp::TcpFlags::SYN, &opts, &[])
}

fn udp_packet(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let d = udp::build(src.1, dst.1, payload, IpAddr::V4(src.0), IpAddr::V4(dst.0));
    ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 0x3333,
            df: false,
            ttl: 52,
            protocol: ipv4::proto::UDP,
            src: src.0,
            dst: dst.0,
        },
        &d,
    )
}

#[derive(Clone, Debug)]
struct Seg {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn parse_tcp(p: &[u8]) -> Option<Seg> {
    let ip = ipv4::parse(p).ok()?;
    if ip.header.protocol != ipv4::proto::TCP {
        return None;
    }
    let s = tcp::parse(ip.payload).ok()?;
    Some(Seg {
        src: SocketAddr::new(IpAddr::V4(ip.header.src), s.header.src_port),
        dst: SocketAddr::new(IpAddr::V4(ip.header.dst), s.header.dst_port),
        seq: s.header.seq,
        ack: s.header.ack,
        flags: s.header.flags.0,
        payload: s.payload.to_vec(),
    })
}

fn parse_udp(p: &[u8]) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
    let ip = ipv4::parse(p).ok()?;
    if ip.header.protocol != ipv4::proto::UDP {
        return None;
    }
    let d = udp::parse(ip.payload).ok()?;
    Some((
        SocketAddr::new(IpAddr::V4(ip.header.src), d.src_port),
        SocketAddr::new(IpAddr::V4(ip.header.dst), d.dst_port),
        d.payload.to_vec(),
    ))
}

fn ip_dst(p: &[u8]) -> Option<IpAddr> {
    ipv4::parse(p).ok().map(|ip| IpAddr::V4(ip.header.dst))
}

// ---------------------------------------------------------------------------------------------
// The sensor
// ---------------------------------------------------------------------------------------------

struct UdpIo<'a> {
    socket: &'a UdpSocket,
    injected: &'a mut Vec<Vec<u8>>,
}

impl SensorIo for UdpIo<'_> {
    fn send_datagram(
        &mut self,
        _n: usize,
        to: SocketAddr,
        d: &[u8],
        _df: Option<DfMode>,
    ) -> Result<(), IoFailure> {
        self.socket
            .try_send_to(d, to)
            .map(|_| ())
            .map_err(|_| IoFailure::WouldBlock)
    }
    fn inject(&mut self, p: &[u8], _i: &PacketInfo) -> Result<(), IoFailure> {
        self.injected.push(p.to_vec());
        Ok(())
    }
}

/// A sensor carrying `decoys`, pinned to the hub at `hub` with key `hub_key`.
struct TestSensor {
    core: SensorCore,
    socket: UdpSocket,
    /// Packets the sensor would inject towards attackers (the node's replies).
    injected: Vec<Vec<u8>>,
}

impl TestSensor {
    async fn new(hub: SocketAddr, hub_key: PublicKey, key: PrivateKey, decoys: &[&str]) -> Self {
        let decoys: Vec<String> = decoys.iter().map(|d| format!("\"{d}\"")).collect();
        let yaml = format!(
            "sensor_id: edge-test\nprivate_key_file: /dev/null\ndecoys: [{}]\nfarm_nodes:\n  - name: farm-a\n    endpoint: \"{hub}\"\n    public_key: \"{}\"\ncapture:\n  link_min_payload: 46\n",
            decoys.join(", "),
            hub_key.to_base64()
        );
        let cfg: SensorConfig = serde_yaml_ng::from_str(&yaml).unwrap_or_else(|e| panic!("{e}"));
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let core = SensorCore::new(
            cfg,
            key,
            env,
            Arc::new(rsh_edge::event::CollectingObserver::new(256)),
        )
        .unwrap_or_else(|e| panic!("sensor: {e:?}"));
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        socket.writable().await.unwrap_or_else(|e| panic!("{e}"));
        let mut s = Self {
            core,
            socket,
            injected: Vec::new(),
        };
        s.core.start(&mut UdpIo {
            socket: &s.socket,
            injected: &mut s.injected,
        });
        s
    }

    fn is_up(&self) -> bool {
        self.core.nodes()[0].state == TunnelState::Up && self.core.nodes()[0].path.is_some()
    }

    /// Drives the sensor until `done` holds (true) or `limit` passes (false).
    async fn pump(&mut self, limit: Duration, mut done: impl FnMut(&Self) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        let mut buf = vec![0u8; 65_536];
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            if done(self) {
                return true;
            }
            if tokio::time::Instant::now() > deadline {
                return false;
            }
            tokio::select! {
                r = self.socket.recv_from(&mut buf) => {
                    if let Ok((n, from)) = r {
                        let mut io = UdpIo { socket: &self.socket, injected: &mut self.injected };
                        self.core.on_datagram(0, from, &buf[..n], &mut io);
                    }
                }
                _ = tick.tick() => {
                    let mut io = UdpIo { socket: &self.socket, injected: &mut self.injected };
                    let _ = self.core.on_tick(&mut io);
                }
            }
        }
    }

    async fn up(&mut self) {
        let up = self.pump(Duration::from_secs(10), |s| s.is_up()).await;
        assert!(up, "tunnel up: {:?}", self.core.nodes());
    }

    fn capture(&mut self, packet: &[u8]) -> CaptureOutcome {
        self.core.on_capture(
            packet,
            &mut UdpIo {
                socket: &self.socket,
                injected: &mut self.injected,
            },
        )
    }

    /// Captures `packet`, then pumps until an injected packet satisfies `pred`.
    async fn exchange(
        &mut self,
        packet: &[u8],
        limit: Duration,
        pred: impl Fn(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        let from = self.injected.len();
        let r = self.capture(packet);
        assert!(
            matches!(r, CaptureOutcome::Forwarded { .. }),
            "capture: {r:?}"
        );
        let found = self
            .pump(limit, |s| s.injected[from..].iter().any(|p| pred(p)))
            .await;
        if !found {
            return None;
        }
        self.injected[from..].iter().find(|p| pred(p)).cloned()
    }
}

// ---------------------------------------------------------------------------------------------
// The farm
// ---------------------------------------------------------------------------------------------

/// Writes the hub key and turns the node's frontend into a tunnel with the illustrative stack
/// persona of rsh-netstack's tests.
fn tunnel_config(
    c: &mut NodeConfig,
    dir: &Path,
    hub_key: &PrivateKey,
    tweak: impl FnOnce(&mut TunnelConfig),
) {
    let key_path = dir.join("hub.key");
    rsh_edge::keys::write_private_key(&key_path, hub_key).unwrap_or_else(|e| panic!("{e}"));
    let mut t = TunnelConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), key_path);
    t.stack_personas.default = Some("illustrative-alpha".into());
    tweak(&mut t);
    c.catalog
        .descriptors
        .entry("netstack".into())
        .or_default()
        .insert(
            "illustrative-alpha".into(),
            crate_dir().join("../rsh-netstack/tests/fixtures/illustrative-alpha.yaml"),
        );
    c.frontend.kind = FrontendKind::Tunnel;
    c.frontend.tunnel = Some(t);
}

struct TunnelFarm {
    farm: Farm,
    sensor_key: PrivateKey,
    seen: Arc<Mutex<Vec<(SocketAddr, SocketAddr)>>>,
}

impl TunnelFarm {
    async fn start(tweak: impl FnOnce(&mut TunnelConfig) + 'static) -> TunnelFarm {
        Self::start_with(tweak, 1, |_| {}).await
    }

    async fn start_with(
        tweak: impl FnOnce(&mut TunnelConfig) + 'static,
        factor: usize,
        node: impl FnOnce(&mut NodeConfig) + 'static,
    ) -> TunnelFarm {
        Self::start_fed(tweak, factor, node, None).await
    }

    async fn start_fed(
        tweak: impl FnOnce(&mut TunnelConfig) + 'static,
        factor: usize,
        node: impl FnOnce(&mut NodeConfig) + 'static,
        kill_source: Option<Arc<dyn KillListSource>>,
    ) -> TunnelFarm {
        let env = SystemEnv::new();
        let hub_key = PrivateKey::generate(&env);
        let sensor_key = PrivateKey::generate(&env);
        let echo = EchoService {
            factor,
            ..EchoService::default()
        };
        let seen = echo.seen.clone();
        let farm = Farm::start(FarmOpts {
            kill_source,
            write_state: false,
            services: vec![Arc::new(echo), Arc::new(DlService), Arc::new(BlobService)],
            configure: Some(Box::new(move |c: &mut NodeConfig, dir: &Path| {
                tunnel_config(c, dir, &hub_key, tweak);
                node(c);
            })),
            ..FarmOpts::default()
        })
        .await;
        let mut tf = TunnelFarm {
            farm,
            sensor_key,
            seen,
        };
        let report = tf.apply(|_| {}).await;
        assert!(report.failed.is_empty(), "{report:?}");
        tf
    }

    fn decoys(&self) -> Vec<Decoy> {
        let f = &self.farm.fleet;
        vec![f.decoy_with(
            &f.decoy,
            DECOY_IP,
            vec![
                Fleet::surface_http(),
                echo_surface(),
                dl_surface(),
                blob_surface(),
            ],
        )]
    }

    /// Writes and applies the next desired state: the test decoy, the test sensor carrying
    /// it (with the test sensor key), edited by `edit`.
    async fn apply(
        &mut self,
        edit: impl FnOnce(&mut DesiredState),
    ) -> rsh_farm::reconcile::ReconcileReport {
        self.farm.generation += 1;
        let mut state = self.farm.fleet.state(self.farm.generation, self.decoys());
        state.sensors[0].tunnel_public_key = self.sensor_key.public_key().to_base64();
        edit(&mut state);
        self.farm.fleet.write(&self.farm.state_file, &state);
        match self.farm.node().poll_now().await {
            Ok(Some(r)) => r,
            other => panic!("apply: {other:?}"),
        }
    }

    fn tunnel(&self) -> &Arc<TunnelFrontend> {
        self.farm
            .node()
            .tunnel()
            .unwrap_or_else(|| panic!("no tunnel frontend"))
    }

    fn sensor_id(&self) -> String {
        self.farm.fleet.sensor.to_string()
    }

    async fn sensor(&self) -> TestSensor {
        let t = self.tunnel();
        let mut s = TestSensor::new(
            t.local_addr(),
            t.public_key(),
            self.sensor_key.clone(),
            &["192.0.2.10/32", "192.0.2.11/32", "192.0.2.99/32"],
        )
        .await;
        s.up().await;
        s
    }

    fn metric(&self, name: &str) -> u64 {
        metric_value(&self.farm.node().metrics_text(), name)
    }
}

fn seq_len(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(0)
}

/// A TCP connection from an attacker address through the sensor.
struct TcpFlow {
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    snd_next: u32,
    rcv_next: u32,
    /// Bytes received in order.
    got: Vec<u8>,
    /// The decoy closed its side.
    fin: bool,
    cursor: usize,
}

impl TcpFlow {
    fn me(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.src.0), self.src.1)
    }

    fn decoy(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.dst.0), self.dst.1)
    }

    /// Three-way handshake through the sensor.
    async fn open(sensor: &mut TestSensor, src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16)) -> TcpFlow {
        let decoy = SocketAddr::new(IpAddr::V4(dst.0), dst.1);
        let me = SocketAddr::new(IpAddr::V4(src.0), src.1);
        let synack = sensor
            .exchange(&syn(src, dst, 1000), Duration::from_secs(5), |p| {
                parse_tcp(p).is_some_and(|s| {
                    s.src == decoy && s.dst == me && s.flags & tcp::TcpFlags::SYN != 0
                })
            })
            .await
            .unwrap_or_else(|| {
                panic!(
                    "no SYN-ACK from {decoy}; injected {}",
                    sensor.injected.len()
                )
            });
        let sa = parse_tcp(&synack).unwrap_or_else(|| panic!("parse"));
        assert_eq!(sa.ack, 1001);
        let flow = TcpFlow {
            src,
            dst,
            snd_next: 1001,
            rcv_next: sa.seq.wrapping_add(1),
            got: Vec::new(),
            fin: false,
            cursor: sensor.injected.len(),
        };
        let ack = tcp_packet(
            src,
            dst,
            flow.snd_next,
            flow.rcv_next,
            tcp::TcpFlags::ACK,
            &[],
            &[],
        );
        assert!(matches!(
            sensor.capture(&ack),
            CaptureOutcome::Forwarded { .. }
        ));
        flow
    }

    fn send(&mut self, sensor: &mut TestSensor, data: &[u8]) {
        let p = tcp_packet(
            self.src,
            self.dst,
            self.snd_next,
            self.rcv_next,
            tcp::TcpFlags::ACK | tcp::TcpFlags::PSH,
            &[],
            data,
        );
        self.snd_next = self.snd_next.wrapping_add(seq_len(data.len()));
        assert!(matches!(
            sensor.capture(&p),
            CaptureOutcome::Forwarded { .. }
        ));
    }

    fn close(&mut self, sensor: &mut TestSensor) {
        let p = tcp_packet(
            self.src,
            self.dst,
            self.snd_next,
            self.rcv_next,
            tcp::TcpFlags::ACK | tcp::TcpFlags::FIN,
            &[],
            &[],
        );
        self.snd_next = self.snd_next.wrapping_add(1);
        let _ = sensor.capture(&p);
    }

    /// Takes in-order data and FIN from what the sensor injected since the last call, and
    /// acknowledges.
    fn absorb(&mut self, sensor: &mut TestSensor) {
        let fresh: Vec<Vec<u8>> = sensor.injected[self.cursor..].to_vec();
        self.cursor = sensor.injected.len();
        let (me, decoy) = (self.me(), self.decoy());
        let mut advanced = false;
        for p in fresh {
            let Some(s) = parse_tcp(&p) else { continue };
            if s.src != decoy || s.dst != me {
                continue;
            }
            if s.seq == self.rcv_next && !s.payload.is_empty() {
                self.got.extend_from_slice(&s.payload);
                self.rcv_next = self.rcv_next.wrapping_add(seq_len(s.payload.len()));
                advanced = true;
            }
            if s.flags & tcp::TcpFlags::FIN != 0
                && s.seq.wrapping_add(seq_len(s.payload.len())) == self.rcv_next
            {
                self.rcv_next = self.rcv_next.wrapping_add(1);
                self.fin = true;
                advanced = true;
            }
        }
        if advanced {
            let ack = tcp_packet(
                self.src,
                self.dst,
                self.snd_next,
                self.rcv_next,
                tcp::TcpFlags::ACK,
                &[],
                &[],
            );
            let _ = sensor.capture(&ack);
        }
    }

    /// Reads until `done` holds for the bytes received, the decoy closes, or `limit` passes.
    async fn read_until(
        &mut self,
        sensor: &mut TestSensor,
        limit: Duration,
        done: impl Fn(&[u8]) -> bool,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            self.absorb(sensor);
            if done(&self.got) {
                return true;
            }
            if self.fin || tokio::time::Instant::now() >= deadline {
                return false;
            }
            let seen = sensor.injected.len();
            sensor
                .pump(Duration::from_millis(200), |s| s.injected.len() > seen)
                .await;
        }
    }
}

/// Opens a TCP connection through the sensor, sends `request`, and reads the response until
/// the decoy closes or `complete` holds. Returns the bytes received.
async fn tcp_exchange(
    sensor: &mut TestSensor,
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    request: &[u8],
    complete: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let mut flow = TcpFlow::open(sensor, src, dst).await;
    flow.send(sensor, request);
    flow.read_until(sensor, Duration::from_secs(10), complete)
        .await;
    flow.close(sensor);
    sensor.pump(Duration::from_millis(200), |_| false).await;
    flow.got
}

fn http_complete(b: &[u8]) -> bool {
    let Some(end) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&b[..end]).to_ascii_lowercase();
    let len = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    b.len() >= end + 4 + len
}

fn has_event(events: &[TunnelEvent], pred: impl Fn(&TunnelEvent) -> bool) -> bool {
    events.iter().any(pred)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_and_udp_reach_the_decoy_through_the_tunnel_with_the_true_peer() {
    let mut tf = TunnelFarm::start(|_| {}).await;
    let mut sensor = tf.sensor().await;

    // TCP: the HTTP surface answers through the userspace stack.
    let response = tcp_exchange(
        &mut sensor,
        (ATTACKER, 40_001),
        (DECOY, 80),
        &get_request("/"),
        http_complete,
    )
    .await;
    assert!(
        response.starts_with(b"HTTP/1."),
        "response: {:?}",
        String::from_utf8_lossy(&response)
    );
    let events = tf
        .farm
        .wait_for("an event from the attacker's true address", |v| {
            v.iter().any(|e| {
                e.pointer("/source/ip").and_then(|x| x.as_str()) == Some("203.0.113.5")
                    && e.pointer("/source/port").and_then(|x| x.as_u64()) == Some(40_001)
            })
        })
        .await;
    assert!(
        events.iter().any(|e| {
            e.pointer("/destination/ip").and_then(|x| x.as_str()) == Some("192.0.2.10")
        }),
        "the original destination is the decoy address"
    );

    // UDP: a datagram service answers to the true peer.
    let peer = (Ipv4Addr::new(203, 0, 113, 6), 5353);
    let reply = sensor
        .exchange(
            &udp_packet(peer, (DECOY, ECHO_PORT), b"ping"),
            Duration::from_secs(5),
            |p| parse_udp(p).is_some_and(|(s, _, _)| s.port() == ECHO_PORT),
        )
        .await
        .unwrap_or_else(|| panic!("no UDP reply"));
    let (src, dst, payload) = parse_udp(&reply).unwrap_or_else(|| panic!("parse"));
    assert_eq!(src, SocketAddr::from((DECOY, ECHO_PORT)));
    assert_eq!(dst, SocketAddr::from(peer));
    assert_eq!(payload, b"pong:ping");
    assert_eq!(
        tf.seen.lock().first().copied(),
        Some((SocketAddr::from(peer), SocketAddr::from((DECOY, ECHO_PORT))))
    );

    // Typed events and counters.
    let events = tf.tunnel().events();
    let id = tf.sensor_id();
    assert!(has_event(
        &events,
        |e| matches!(e, TunnelEvent::SensorAuthorised { sensor, .. } if *sensor == id)
    ));
    assert!(has_event(
        &events,
        |e| matches!(e, TunnelEvent::SensorUp { sensor, .. } if *sensor == id)
    ));
    assert!(has_event(
        &events,
        |e| matches!(e, TunnelEvent::HostStarted { address, tcp, udp, .. }
        if *address == IpAddr::V4(DECOY) && tcp == &vec![80, DL_PORT, BLOB_PORT] && udp == &vec![ECHO_PORT])
    ));
    let text = tf.farm.node().metrics_text();
    assert!(
        metric_value(&text, "tunnel_streams_accepted") >= 1,
        "{text}"
    );
    assert!(metric_value(&text, "tunnel_datagrams_received") >= 1);
    assert!(metric_value(&text, "tunnel_packets_out") >= 2);
    assert_eq!(metric_value(&text, "tunnel_egress_no_flow"), 0);
    let status = tf.tunnel().status().await;
    assert_eq!(status.sensors.len(), 1);
    assert!(status.sensors[0].alive);
    assert_eq!(
        status.hosts,
        vec![(IpAddr::V4(DECOY), "illustrative-alpha".to_string())]
    );

    // A packet for an address the sensor captures but does not carry in the desired state is
    // dropped, counted and reported (rate-limited).
    let r = sensor.capture(&syn(
        (ATTACKER, 40_002),
        (Ipv4Addr::new(192, 0, 2, 99), 80),
        5,
    ));
    assert!(matches!(r, CaptureOutcome::Forwarded { .. }));
    sensor.pump(Duration::from_millis(300), |_| false).await;
    eventually("not-owned drop counted", || {
        tf.metric("tunnel_dropped_not_owned") >= 1
    })
    .await;
    assert!(has_event(&tf.tunnel().events(), |e| matches!(
        e,
        TunnelEvent::AddressNotOwned { .. }
    )));

    tf.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_or_mis_keyed_sensors_are_dropped_and_counted() {
    let tf = TunnelFarm::start(|_| {}).await;
    let t = tf.tunnel().clone();
    let env = SystemEnv::new();

    // A sensor whose key is not authorised.
    let mut stranger = TestSensor::new(
        t.local_addr(),
        t.public_key(),
        PrivateKey::generate(&env),
        &["192.0.2.10/32"],
    )
    .await;
    assert!(
        !stranger
            .pump(Duration::from_millis(1500), |s| s.is_up())
            .await
    );
    // The authorised key, but pinning the wrong hub key: its handshakes cannot be answered.
    let mut mis_keyed = TestSensor::new(
        t.local_addr(),
        PrivateKey::generate(&env).public_key(),
        tf.sensor_key.clone(),
        &["192.0.2.10/32"],
    )
    .await;
    assert!(
        !mis_keyed
            .pump(Duration::from_millis(1500), |s| s.is_up())
            .await
    );
    // Garbage on the hub socket.
    let raw = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..5 {
        let _ = raw.send_to(b"not wireguard at all", t.local_addr()).await;
    }

    eventually("hub counters snapshot", || {
        tf.metric("tunnel_hub_unknown_keys") >= 1
    })
    .await;
    eventually("refused handshakes counted", || {
        tf.metric("tunnel_hub_handshakes_refused") + tf.metric("tunnel_hub_garbage") >= 1
    })
    .await;
    let status = t.status().await;
    assert!(
        status.sensors.iter().all(|s| !s.alive),
        "{:?}",
        status.sensors
    );
    assert_eq!(
        tf.metric("tunnel_packets_in"),
        0,
        "nothing reached the stacks"
    );
    assert!(!has_event(&t.events(), |e| matches!(
        e,
        TunnelEvent::SensorUp { .. }
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sensor_removed_from_the_desired_state_is_cut_at_the_next_reconcile() {
    let mut tf = TunnelFarm::start(|_| {}).await;
    let mut sensor = tf.sensor().await;
    let peer = (Ipv4Addr::new(203, 0, 113, 7), 6000);
    assert!(
        sensor
            .exchange(
                &udp_packet(peer, (DECOY, ECHO_PORT), b"one"),
                Duration::from_secs(5),
                |p| parse_udp(p).is_some()
            )
            .await
            .is_some(),
        "answered while authorised"
    );

    // Retired in the desired state: revoked at once, its addresses no longer served.
    let report = tf.apply(|s| s.sensors[0].state = NodeState::Retired).await;
    let id = tf.sensor_id();
    assert!(has_event(&tf.tunnel().events(), |e| matches!(e,
        TunnelEvent::SensorRevoked { sensor, .. } if *sensor == id)));
    assert!(
        report
            .unbound
            .iter()
            .any(|(ep, _)| ep.contains("192.0.2.10")),
        "endpoints of its addresses are unbound: {report:?}"
    );
    let status = tf.tunnel().status().await;
    assert!(status.sensors.is_empty(), "{:?}", status.sensors);
    assert!(status.hosts.is_empty());
    assert_eq!(status.flows.sources, 0, "its flows are forgotten");

    let before = sensor.injected.len();
    let _ = sensor.capture(&udp_packet(peer, (DECOY, ECHO_PORT), b"two"));
    let _ = sensor.capture(&syn((ATTACKER, 40_010), (DECOY, 80), 77));
    sensor.pump(Duration::from_millis(800), |_| false).await;
    assert_eq!(
        sensor.injected.len(),
        before,
        "nothing answered after the cut"
    );
    assert!(!sensor.is_up() || tf.metric("tunnel_packets_to_stack") <= 3);

    // Authorised again in the desired state: the revocation is lifted on the running hub (no
    // refusal, no hub restart) and the sensor's addresses are served again.
    drop(sensor);
    let authorised = |tf: &TunnelFarm| {
        tf.tunnel()
            .events()
            .iter()
            .filter(|e| matches!(e, TunnelEvent::SensorAuthorised { sensor, .. } if *sensor == id))
            .count()
    };
    assert_eq!(authorised(&tf), 1);
    let report = tf.apply(|_| {}).await;
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(authorised(&tf), 2, "the key is authorised again");
    let events = tf.tunnel().events();
    assert!(!has_event(&events, |e| matches!(e,
        TunnelEvent::SensorRefused { sensor, .. } if *sensor == id)));
    assert!(!has_event(&events, |e| matches!(
        e,
        TunnelEvent::HubRestarted { .. }
    )));
    let status = tf.tunnel().status().await;
    assert_eq!(status.sensors.len(), 1, "{:?}", status.sensors);
    assert_eq!(
        status.hosts,
        vec![(IpAddr::V4(DECOY), "illustrative-alpha".to_string())]
    );
    let mut sensor = tf.sensor().await;
    assert!(
        sensor
            .exchange(
                &udp_packet(peer, (DECOY, ECHO_PORT), b"three"),
                Duration::from_secs(5),
                |p| parse_udp(p).is_some()
            )
            .await
            .is_some(),
        "answered once authorised again"
    );
    tf.farm.stop().await;
}

/// Down means unreachable and keeps the sensor's key; a kill switch on the sensor, from the
/// signed list or the desired state's `killed`, takes it away and ends the live sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_sensor_loses_its_key_and_an_unreachable_one_keeps_it() {
    let feed = Arc::new(Feed::default());
    let mut tf = TunnelFarm::start_fed(|_| {}, 1, |_| {}, Some(feed.clone())).await;
    let id = tf.sensor_id();
    let peer = (Ipv4Addr::new(203, 0, 113, 7), 6000);
    async fn answered(sensor: &mut TestSensor, peer: (Ipv4Addr, u16)) -> bool {
        sensor
            .exchange(
                &udp_packet(peer, (DECOY, ECHO_PORT), b"ping"),
                Duration::from_secs(2),
                |p| parse_udp(p).is_some(),
            )
            .await
            .is_some()
    }
    let revocations = |tf: &TunnelFarm| {
        tf.tunnel()
            .events()
            .iter()
            .filter(|e| matches!(e, TunnelEvent::SensorRevoked { sensor, .. } if *sensor == id))
            .count()
    };

    let report = tf.apply(|s| s.sensors[0].state = NodeState::Down).await;
    assert!(report.failed.is_empty(), "{report:?}");
    let mut sensor = tf.sensor().await;
    assert!(answered(&mut sensor, peer).await, "down is not revoked");
    assert_eq!(revocations(&tf), 0);

    // A live session through the sensor, then the switch.
    let mut flow = TcpFlow::open(&mut sensor, (ATTACKER, 40_020), (DECOY, 80)).await;
    flow.send(&mut sensor, &get_request("/favicon.ico"));
    assert!(
        flow.read_until(&mut sensor, Duration::from_secs(10), http_complete)
            .await
    );
    assert_eq!(tf.farm.node().active_sessions(), 1);
    apply_list(&tf.farm, &feed, vec![entry(KillScope::Sensor, Some(&id))]).await;
    let node = tf.farm.node();
    eventually("the session ends", || node.active_sessions() == 0).await;
    assert_eq!(revocations(&tf), 1);
    assert!(tf.tunnel().status().await.sensors.is_empty());
    assert!(
        !answered(&mut sensor, peer).await,
        "a killed sensor answered"
    );

    // A new desired state does not bring it back while the switch is engaged.
    let report = tf.apply(|_| {}).await;
    assert!(!report.unbound.is_empty(), "{report:?}");
    assert!(tf.tunnel().status().await.sensors.is_empty());

    apply_list(&tf.farm, &feed, Vec::new()).await;
    drop(sensor);
    let mut sensor = tf.sensor().await;
    assert!(
        answered(&mut sensor, peer).await,
        "release restores the key"
    );

    tf.apply(|s| {
        s.sensors[0].state = NodeState::Down;
        s.sensors[0].killed = true;
    })
    .await;
    assert_eq!(revocations(&tf), 2);
    assert!(!answered(&mut sensor, peer).await);
    tf.apply(|_| {}).await;
    drop(sensor);
    let mut sensor = tf.sensor().await;
    assert!(answered(&mut sensor, peer).await);
    tf.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_stays_inside_the_bounds_and_replies_only_go_to_senders() {
    let mut tf = TunnelFarm::start(|t| {
        t.limits.max_flows = 64;
        t.limits.per_sensor_pps = 400;
        t.limits.per_sensor_burst = 400;
        t.limits.stack_queue = 128;
        t.limits.flow_idle_ms = 500;
        t.stack.max_half_open = 32;
        t.stack.max_half_open_per_source = 4;
    })
    .await;
    let mut sensor = tf.sensor().await;
    let mut senders: HashSet<IpAddr> = HashSet::new();
    let mut bytes_in: HashMap<IpAddr, u64> = HashMap::new();
    let from = sensor.injected.len();
    for i in 0..1500u32 {
        let src = Ipv4Addr::from(0xc633_6400u32 + (i % 250) + 1); // 198.51.100.x
        let src = if i % 2 == 0 {
            src
        } else {
            Ipv4Addr::from(0xcb00_7100u32 + (i % 250) + 1)
        };
        senders.insert(IpAddr::V4(src));
        let p = if i % 3 == 0 {
            udp_packet((src, 1024 + (i % 1000) as u16), (DECOY, ECHO_PORT), b"x")
        } else {
            syn((src, 1024 + (i % 1000) as u16), (DECOY, 80), i)
        };
        *bytes_in.entry(IpAddr::V4(src)).or_default() += p.len() as u64;
        let _ = sensor.capture(&p);
        if i % 100 == 0 {
            sensor.pump(Duration::from_millis(5), |_| false).await;
        }
    }
    sensor.pump(Duration::from_millis(1500), |_| false).await;

    let text = tf.farm.node().metrics_text();
    let refused = metric_value(&text, "tunnel_dropped_sensor_rate")
        + metric_value(&text, "tunnel_dropped_flow_table_full")
        + metric_value(&text, "tunnel_dropped_stack_queue");
    assert!(refused > 0, "{text}");
    assert!(metric_value(&text, "tunnel_flow_sources") <= 64, "{text}");
    let status = tf.tunnel().status().await;
    assert!(status.flows.sources <= 64);

    // Every packet that left went to an address that sent through the sensor, within the
    // amplification budget.
    let cfg = tf.tunnel().config().limits.clone();
    let mut out: HashMap<IpAddr, u64> = HashMap::new();
    for p in &sensor.injected[from..] {
        let dst = ip_dst(p).unwrap_or_else(|| panic!("unparsable reply"));
        assert!(senders.contains(&dst), "reply to {dst}, which never sent");
        *out.entry(dst).or_default() += p.len() as u64;
    }
    for (dst, n) in out {
        let budget = cfg.amplification_allowance_bytes
            + cfg.amplification_ratio * bytes_in.get(&dst).copied().unwrap_or(0);
        assert!(n <= budget, "{dst}: {n} bytes out for budget {budget}");
    }

    // Idle flood sources are forgotten and a fresh client is answered again. (Its TCP
    // half-open table may still be full of flood SYNs: the stack's own bound, by design.)
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let fresh = (Ipv4Addr::new(203, 0, 113, 50), 41_000);
    let reply = sensor
        .exchange(
            &udp_packet(fresh, (DECOY, ECHO_PORT), b"after"),
            Duration::from_secs(5),
            |p| parse_udp(p).is_some_and(|(_, d, _)| d == SocketAddr::from(fresh)),
        )
        .await;
    assert!(
        reply.is_some(),
        "a fresh client is answered after the flood"
    );
    tf.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_beyond_the_amplification_budget_are_refused() {
    // The echo answers 50 times what it receives; the tunnel allows twice the bytes in.
    let mut tf = TunnelFarm::start_with(
        |t| {
            t.limits.amplification_ratio = 2;
            t.limits.amplification_allowance_bytes = 0;
        },
        50,
        // The node's own datagram guard lets it through: the tunnel's must refuse it.
        |c| {
            c.limits.datagram.amplification_ratio = 1000.0;
            c.limits.datagram.amplification_allowance_bytes = 1 << 20;
        },
    )
    .await;
    let mut sensor = tf.sensor().await;
    let before = sensor.injected.len();
    let r = sensor.capture(&udp_packet(
        (Ipv4Addr::new(203, 0, 113, 9), 7000),
        (DECOY, ECHO_PORT),
        b"0123456789",
    ));
    assert!(matches!(r, CaptureOutcome::Forwarded { .. }));
    sensor.pump(Duration::from_millis(800), |_| false).await;
    assert_eq!(sensor.injected.len(), before, "no reply beyond the budget");
    eventually("refusal counted", || {
        tf.metric("tunnel_egress_amplification") >= 1
    })
    .await;
    assert_eq!(tf.metric("tunnel_packets_out"), 0);
    tf.farm.stop().await;
}

/// Bytes of the packets in `packets` that go to `dst`.
fn bytes_to(packets: &[Vec<u8>], dst: IpAddr) -> u64 {
    packets
        .iter()
        .filter(|p| ip_dst(p) == Some(dst))
        .map(|p| p.len() as u64)
        .sum()
}

/// A stack persona document edited in place (same name) is read again at the next
/// reconciliation and applied to the running address (`NetStack::set_persona`): the address is
/// not restarted, and the next replies carry the edited values. An unchanged document changes
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edited_stack_persona_reaches_its_running_address() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let persona = dir.path().join("alpha-copy.yaml");
    std::fs::copy(
        crate_dir().join("../rsh-netstack/tests/fixtures/illustrative-alpha.yaml"),
        &persona,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let registered = persona.clone();
    let mut tf = TunnelFarm::start_with(
        |_| {},
        1,
        move |c| {
            c.catalog
                .descriptors
                .entry("netstack".into())
                .or_default()
                .insert("illustrative-alpha".into(), registered);
        },
    )
    .await;
    let starts = |tf: &TunnelFarm| {
        tf.tunnel()
            .events()
            .iter()
            .filter(|e| {
                matches!(e, TunnelEvent::HostStarted { address, .. } if *address == IpAddr::V4(DECOY))
            })
            .count()
    };
    let stopped = |tf: &TunnelFarm| {
        has_event(
            &tf.tunnel().events(),
            |e| matches!(e, TunnelEvent::HostStopped { address, .. } if *address == IpAddr::V4(DECOY)),
        )
    };
    assert_eq!(starts(&tf), 1);
    let mut sensor = tf.sensor().await;
    let peer = (Ipv4Addr::new(203, 0, 113, 8), 6001);
    assert_eq!(echo_reply_ttl(&mut sensor, peer, b"before").await, 128);
    // A connection that stays open across both reconciliations.
    let mut flow = TcpFlow::open(&mut sensor, (ATTACKER, 40_020), (DECOY, 80)).await;
    // Unchanged: nothing restarts, nothing changes.
    let report = tf.apply(|_| {}).await;
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(starts(&tf), 1);
    assert_eq!(echo_reply_ttl(&mut sensor, peer, b"same").await, 128);
    // Edited without a name change: the running address takes the new document.
    let text = std::fs::read_to_string(&persona).unwrap_or_else(|e| panic!("{e}"));
    assert!(text.contains("ttl: 128"), "the fixture changed");
    std::fs::write(&persona, text.replacen("ttl: 128", "ttl: 64", 1))
        .unwrap_or_else(|e| panic!("{e}"));
    let report = tf.apply(|_| {}).await;
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(
        echo_reply_ttl(&mut sensor, peer, b"after").await,
        64,
        "the edited persona was not read again"
    );
    assert_eq!(starts(&tf), 1, "the address was restarted");
    assert!(!stopped(&tf), "the address was stopped");
    // The connection opened under the old document is still served.
    flow.send(&mut sensor, &get_request("/"));
    assert!(
        flow.read_until(&mut sensor, Duration::from_secs(10), http_complete)
            .await,
        "the open connection did not survive the change: {:?}",
        String::from_utf8_lossy(&flow.got)
    );
    flow.close(&mut sensor);
    tf.farm.stop().await;
}

/// TTL of the decoy's echo reply to `payload` sent from `peer` through the sensor.
async fn echo_reply_ttl(sensor: &mut TestSensor, peer: (Ipv4Addr, u16), payload: &[u8]) -> u8 {
    let reply = sensor
        .exchange(
            &udp_packet(peer, (DECOY, ECHO_PORT), payload),
            Duration::from_secs(5),
            |p| {
                parse_udp(p).is_some_and(|(s, d, body)| {
                    s == SocketAddr::from((DECOY, ECHO_PORT))
                        && d == SocketAddr::from(peer)
                        && body.ends_with(payload)
                })
            },
        )
        .await
        .unwrap_or_else(|| panic!("no echo reply to {payload:?}"));
    // IPv4 header: the TTL is byte 8.
    reply
        .get(8)
        .copied()
        .unwrap_or_else(|| panic!("short reply"))
}

/// The persona of this test counts its initial sequence numbers (illustrative-alpha: a counter
/// advanced by a fixed step). An attacker samples two numbers from connections of their own,
/// predicts the next one, and completes a handshake from a spoofed address without ever
/// seeing the SYN-ACK. The bulk service then has 64 KiB to send to the spoofed address.
///
/// Measured: every byte the node sent to the spoofed address (the packets the sensor would
/// inject towards it) against `allowance + ratio × bytes received from it`, while the spoofer
/// acknowledges everything that reaches it (the strongest blind spoofer: one that also
/// predicts the server's output). Before the fix, the established segments were not budgeted
/// and the whole 64 KiB left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blind_handshake_on_a_predictable_persona_stays_inside_the_budget() {
    const RATIO: u64 = 2;
    const ALLOWANCE: u64 = 1500;
    let mut tf = TunnelFarm::start(|t| {
        t.limits.amplification_ratio = RATIO;
        t.limits.amplification_allowance_bytes = ALLOWANCE;
    })
    .await;
    let mut sensor = tf.sensor().await;

    // 1. Sample: two connections from the attacker's own address to the HTTP port (which
    //    sends nothing until asked).
    let mut isns = Vec::new();
    for port in [41_001u16, 41_002] {
        let mut f = TcpFlow::open(&mut sensor, (ATTACKER, port), (DECOY, 80)).await;
        isns.push(f.rcv_next.wrapping_sub(1));
        f.close(&mut sensor);
    }
    sensor.pump(Duration::from_millis(200), |_| false).await;
    let step = isns[1].wrapping_sub(isns[0]);
    let predicted = isns[1].wrapping_add(step);

    // 2. Blind handshake from a spoofed address: SYN, then (without reading anything) the ACK
    //    of the predicted number.
    let spoofed = Ipv4Addr::new(198, 51, 100, 77);
    let src = (spoofed, 40_500);
    let dst = (DECOY, BLOB_PORT);
    let from = sensor.injected.len();
    let mut bytes_in = 0u64;
    let syn_p = syn(src, dst, 5000);
    bytes_in += syn_p.len() as u64;
    assert!(matches!(
        sensor.capture(&syn_p),
        CaptureOutcome::Forwarded { .. }
    ));
    sensor.pump(Duration::from_millis(300), |_| false).await;
    let ack = tcp_packet(
        src,
        dst,
        5001,
        predicted.wrapping_add(1),
        tcp::TcpFlags::ACK,
        &[],
        &[],
    );
    bytes_in += ack.len() as u64;
    assert!(matches!(
        sensor.capture(&ack),
        CaptureOutcome::Forwarded { .. }
    ));

    // 3. Keep the connection going: acknowledge in-order data as it arrives.
    let me = SocketAddr::new(IpAddr::V4(spoofed), src.1);
    let mut rcv_next = predicted.wrapping_add(1);
    let mut cursor = sensor.injected.len();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        sensor.pump(Duration::from_millis(150), |_| false).await;
        let fresh: Vec<Vec<u8>> = sensor.injected[cursor..].to_vec();
        cursor = sensor.injected.len();
        let mut advanced = false;
        for p in fresh {
            let Some(seg) = parse_tcp(&p) else { continue };
            if seg.dst == me && seg.seq == rcv_next && !seg.payload.is_empty() {
                rcv_next = rcv_next.wrapping_add(seq_len(seg.payload.len()));
                advanced = true;
            }
        }
        if advanced {
            let a = tcp_packet(src, dst, 5001, rcv_next, tcp::TcpFlags::ACK, &[], &[]);
            bytes_in += a.len() as u64;
            let _ = sensor.capture(&a);
        }
    }

    // The prediction was right (checked after the fact: the spoofer never used this) and the
    // decoy accepted the connection.
    let synack = sensor.injected[from..]
        .iter()
        .filter_map(|p| parse_tcp(p))
        .find(|s| s.dst == me && s.flags & tcp::TcpFlags::SYN != 0)
        .unwrap_or_else(|| panic!("no SYN-ACK to the spoofed address"));
    assert_eq!(synack.seq, predicted, "the counter persona was predicted");
    tf.farm
        .wait_for("a session from the spoofed address", |v| {
            v.iter()
                .any(|e| e.pointer("/source/ip").and_then(|x| x.as_str()) == Some("198.51.100.77"))
        })
        .await;
    let data: usize = sensor.injected[from..]
        .iter()
        .filter_map(|p| parse_tcp(p))
        .filter(|s| s.dst == me)
        .map(|s| s.payload.len())
        .sum();
    assert!(data > 0, "the blind handshake completed: data was sent");

    // Everything sent to the spoofed address stayed inside its budget, far below the 64 KiB
    // the service wrote.
    let out = bytes_to(&sensor.injected[from..], IpAddr::V4(spoofed));
    let budget = ALLOWANCE + RATIO * bytes_in;
    assert!(
        out <= budget,
        "{out} bytes to the spoofed address for a budget of {budget} ({bytes_in} bytes in)"
    );
    assert!((out as usize) < BLOB_SIZE / 4, "{out} bytes left");
    eventually("established segments refused", || {
        tf.metric("tunnel_egress_predictable_isn") >= 1
    })
    .await;
    tf.farm.stop().await;
}

/// The same bulk transfer and the same tight budget against a persona whose initial sequence
/// numbers are a keyed hash of the connection (illustrative-beta): an honest client gets the
/// whole 64 KiB, far beyond the budget, without a single segment refused, and `--check` has
/// no warning about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpredictable_persona_still_serves_a_bulk_session_at_full_speed() {
    const RATIO: u64 = 2;
    const ALLOWANCE: u64 = 1500;
    let slot = Arc::new(Mutex::new(None::<NodeConfig>));
    let seen = slot.clone();
    let mut tf = TunnelFarm::start_with(
        |t| {
            t.limits.amplification_ratio = RATIO;
            t.limits.amplification_allowance_bytes = ALLOWANCE;
            t.stack_personas.default = Some("illustrative-beta".into());
        },
        1,
        move |c| {
            c.catalog
                .descriptors
                .entry("netstack".into())
                .or_default()
                .insert(
                    "illustrative-beta".into(),
                    crate_dir().join("../rsh-netstack/tests/fixtures/illustrative-beta.yaml"),
                );
            *seen.lock() = Some(c.clone());
        },
    )
    .await;
    let mut sensor = tf.sensor().await;
    let client = (Ipv4Addr::new(203, 0, 113, 31), 42_000);
    let from = sensor.injected.len();
    let started = tokio::time::Instant::now();
    let mut flow = TcpFlow::open(&mut sensor, client, (DECOY, BLOB_PORT)).await;
    let complete = flow
        .read_until(&mut sensor, Duration::from_secs(10), |b| {
            b.len() >= BLOB_SIZE
        })
        .await;
    let elapsed = started.elapsed();
    assert!(complete, "received {} of {BLOB_SIZE}", flow.got.len());
    assert_eq!(flow.got.len(), BLOB_SIZE);
    assert!(
        flow.got
            .iter()
            .enumerate()
            .all(|(i, b)| *b == (i % 251) as u8),
        "bytes in order"
    );
    flow.close(&mut sensor);
    sensor.pump(Duration::from_millis(200), |_| false).await;
    let out = bytes_to(&sensor.injected[from..], IpAddr::V4(client.0));
    assert!(
        out > ALLOWANCE + RATIO * 4096,
        "the transfer went far beyond the budget a spoofable reply gets ({out} bytes)"
    );
    assert_eq!(tf.metric("tunnel_egress_amplification"), 0);
    assert_eq!(tf.metric("tunnel_egress_predictable_isn"), 0);
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");

    let config = slot.lock().clone().unwrap_or_else(|| panic!("config"));
    let check = rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await;
    let tunnel_check = check.tunnel.unwrap_or_else(|| panic!("tunnel check"));
    assert!(
        !tunnel_check
            .warnings
            .iter()
            .any(|w| w.contains("predictable initial sequence numbers")),
        "{:?}",
        tunnel_check.warnings
    );
    tf.farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_listeners_open_on_tunnel_addresses() {
    let mut tf = TunnelFarm::start(|_| {}).await;
    let mut sensor = tf.sensor().await;
    let attacker = (Ipv4Addr::new(203, 0, 113, 21), 40_100);
    let mut ctl = TcpFlow::open(&mut sensor, attacker, (DECOY, DL_PORT)).await;
    assert!(
        ctl.read_until(&mut sensor, Duration::from_secs(5), |b| b.ends_with(b"\n"))
            .await,
        "{:?}",
        String::from_utf8_lossy(&ctl.got)
    );
    let line = String::from_utf8_lossy(&ctl.got).to_string();
    let port: u16 = line
        .trim()
        .strip_prefix("PORT ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("announcement: {line:?}"));
    assert!(port >= 49_152, "{line}");
    eventually("data listener counted", || {
        tf.metric("tunnel_data_listeners_open") == 1
    })
    .await;

    // The data connection: same attacker address, the announced port of the decoy address.
    let mut data = TcpFlow::open(&mut sensor, (attacker.0, 40_101), (DECOY, port)).await;
    data.send(&mut sensor, b"hello-data");
    data.close(&mut sensor);
    assert!(
        ctl.read_until(&mut sensor, Duration::from_secs(5), |b| {
            String::from_utf8_lossy(b).contains("GOT ")
        })
        .await,
        "{:?}",
        String::from_utf8_lossy(&ctl.got)
    );
    let text = String::from_utf8_lossy(&ctl.got).to_string();
    assert!(
        text.contains("GOT hello-data from 203.0.113.21:40101"),
        "{text}"
    );
    data.read_until(&mut sensor, Duration::from_secs(2), |_| false)
        .await;
    ctl.close(&mut sensor);
    sensor.pump(Duration::from_millis(200), |_| false).await;
    assert_eq!(tf.metric("tunnel_egress_no_flow"), 0);
    assert!(tf.metric("tunnel_data_listeners_opened") >= 1);
    tf.farm.stop().await;
}

#[test]
fn key_material_never_leaks() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = {
        let logs = logs.clone();
        move || LogWriter(logs.clone())
    };
    let subscriber = rsh_farm::logging::subscriber(Some("trace"), writer);
    keep_tracing_general();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Callsites other tests registered before this subscriber existed cached "never":
    // recompute their interest with it.
    tracing::callsite::rebuild_interest_cache();

    let env = SystemEnv::new();
    let hub_key = PrivateKey::generate(&env);
    let hub_secret = hub_key.to_base64().to_string();
    let psk_raw: [u8; 32] = rsh_base::random_array::<32>(&env);
    let psk_b64 = base64_std(&psk_raw);
    let token = "rsh-node-token-CANARY-5f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let canaries = [
        hub_secret.clone(),
        hex::encode(base64_decode(&hub_secret)),
        psk_b64.clone(),
        hex::encode(psk_raw),
        token.to_string(),
    ];

    rt.block_on(async {
        let psk_b64_c = psk_b64.clone();
        let hub_key_c = hub_key.clone();
        let mut config_seen: Option<NodeConfig> = None;
        let seen_slot = Arc::new(Mutex::new(None::<NodeConfig>));
        let slot = seen_slot.clone();
        let mut tf = {
            let sensor_key = PrivateKey::generate(&env);
            let sensor_pub = sensor_key.public_key();
            let farm = Farm::start(FarmOpts {
                write_state: false,
                services: vec![Arc::new(EchoService::default())],
                configure: Some(Box::new(move |c: &mut NodeConfig, dir: &Path| {
                    let psk = dir.join("edge.psk");
                    write_secret(&psk, &psk_b64_c);
                    let tok = dir.join("node.token");
                    write_secret(&tok, token);
                    c.desired_state.token_file = Some(tok);
                    tunnel_config(c, dir, &hub_key_c, |t| {
                        t.sensors_from = rsh_farm::frontend::tunnel::config::SensorSource::Both;
                        t.sensors
                            .push(rsh_farm::frontend::tunnel::config::ConfigSensor {
                                id: "edge-config".into(),
                                public_key: sensor_pub,
                                addresses: vec![IpAddr::from([192, 0, 2, 11])],
                                preshared_key_file: Some(psk.clone()),
                            });
                    });
                    *slot.lock() = Some(c.clone());
                })),
                ..FarmOpts::default()
            })
            .await;
            TunnelFarm {
                farm,
                sensor_key,
                seen: Arc::new(Mutex::new(Vec::new())),
            }
        };
        tf.apply(|_| {}).await;
        config_seen = seen_slot.lock().take().or(config_seen);
        let config = config_seen.unwrap_or_else(|| panic!("config"));

        let mut corpus = String::new();
        corpus.push_str(&tf.farm.node().metrics_text());
        for e in tf.tunnel().events() {
            corpus.push_str(&serde_json::to_string(&e).unwrap_or_default());
        }
        for e in tf.farm.event_values() {
            corpus.push_str(&e.to_string());
        }
        corpus.push_str(&format!("{:?}", tf.tunnel()));
        corpus.push_str(&format!("{:?}", tf.tunnel().config()));
        corpus.push_str(&format!("{config:?}"));
        corpus.push_str(&format!("{:?}", tf.tunnel().status().await));
        corpus.push_str(&format!("{hub_key:?}"));
        let check = rsh_farm::check::check(&config, Arc::new(SystemEnv::new())).await;
        let check_json = serde_json::to_string(&check).unwrap_or_default();
        assert!(check_json.contains("\"tunnel\""), "{check_json}");
        assert!(
            check_json.contains(&hub_key.public_key().to_base64()),
            "--check shows the hub's public key: {check_json}"
        );
        // The illustrative persona counts its initial sequence numbers: --check says so for
        // the addresses it answers for.
        let tunnel_check = check
            .tunnel
            .as_ref()
            .unwrap_or_else(|| panic!("tunnel check"));
        assert!(
            tunnel_check
                .warnings
                .iter()
                .any(|w| w.contains("stack persona illustrative-alpha")
                    && w.contains("192.0.2.10")
                    && w.contains("predictable initial sequence numbers")),
            "{:?}",
            tunnel_check.warnings
        );
        corpus.push_str(&check_json);
        tf.farm.stop().await;
        corpus.push_str(&String::from_utf8_lossy(&logs.lock()));
        let log_text = String::from_utf8_lossy(&logs.lock()).to_string();
        assert!(
            log_text.contains("rsh_farm"),
            "logs captured ({} bytes)",
            log_text.len()
        );
        for c in &canaries {
            assert!(!corpus.contains(c.as_str()), "secret found in output");
        }
    });
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn write_secret(path: &Path, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap_or_else(|e| panic!("{e}"));
    std::io::Write::write_all(&mut f, text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn arbitrary_bytes_never_break_the_tunnel() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let (mut tf, sensor) = rt.block_on(async {
        let tf = TunnelFarm::start(|_| {}).await;
        let s = tf.sensor().await;
        (tf, s)
    });
    let raw = rt
        .block_on(UdpSocket::bind("127.0.0.1:0"))
        .unwrap_or_else(|e| panic!("{e}"));
    let shared_sensor = tokio::sync::Mutex::new(sensor);
    let hub = tf.tunnel().local_addr();
    // Outer: arbitrary datagrams on the hub socket. Inner: an IPv4 header to a decoy address
    // (so the sensor forwards it) followed by arbitrary bytes, plus fully arbitrary packets.
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..1600),
        proptest::collection::vec(any::<u8>(), 0..1600),
        any::<u8>(),
        any::<bool>(),
    );
    let mut runner = TestRunner::new(Config {
        cases: 128,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&strategy, |(outer, tail, proto, headed)| {
        rt.block_on(async {
            let mut sensor = shared_sensor.lock().await;
            let _ = raw.send_to(&outer, hub).await;
            let inner = if headed {
                let mut p = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0];
                p.extend_from_slice(&[198, 51, 100, 3]);
                p.extend_from_slice(&DECOY.octets());
                let total = u16::try_from(20 + tail.len()).unwrap_or(u16::MAX);
                p[2..4].copy_from_slice(&total.to_be_bytes());
                p.extend_from_slice(&tail);
                p
            } else {
                tail.clone()
            };
            let _ = sensor.capture(&inner);
            sensor.pump(Duration::from_millis(2), |_| false).await;
            Ok(())
        })
    });
    assert!(result.is_ok(), "{result:?}");
    let mut sensor = shared_sensor.into_inner();
    rt.block_on(async {
        sensor.pump(Duration::from_millis(300), |_| false).await;
        // Still serving: a real exchange works after the noise.
        let r = tcp_exchange(
            &mut sensor,
            (Ipv4Addr::new(203, 0, 113, 77), 42_000),
            (DECOY, 80),
            &get_request("/"),
            http_complete,
        )
        .await;
        assert!(
            r.starts_with(b"HTTP/1."),
            "{:?}",
            String::from_utf8_lossy(&r)
        );
        assert!(tf.metric("tunnel_packets_in") >= 1);
        tf.farm.stop().await;
    });
}

/// The routes of a desired state (unit-level check of the planning helpers through the public
/// API).
#[test]
fn address_conflicts_are_reported_and_owned_by_nobody() {
    use rsh_farm::frontend::tunnel::sensors::{Owner, routes};
    let a = IpAddr::from([192, 0, 2, 10]);
    let one = [a];
    let r = routes([("s1", &one[..]), ("s2", &one[..])].into_iter());
    assert!(matches!(r.get(&a), Some(Owner::Conflict(ids)) if ids.len() == 2));
}
