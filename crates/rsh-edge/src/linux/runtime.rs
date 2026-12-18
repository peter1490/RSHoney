//! The sensor process: sockets, nftables, claims, privileges and the event loop around the
//! sans-IO [`SensorCore`].
//!
//! One thread, one tokio current-thread runtime. Every captured packet is classified,
//! encrypted and handed to the kernel inside the same wake-up that received it: no timer and
//! no queue sits on the packet path (the per-node pending queue holds packets only while a
//! tunnel connects).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{debug, error, info, warn};

use super::nft::{Nft, NftError};
use super::privileges::{self, PrivError};
use super::sys::{self, ETH_P_ALL, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, PacketType, RecvMeta};
use crate::claim::{ClaimFrame, Claims};
use crate::config::{ClaimConfig, SensorConfig};
use crate::event::{ConfigSource, EdgeEvent, EdgeObserver, TracingObserver};
use crate::keys::{KeyError, PrivateKey, load_private_key};
use crate::packet::{IpVersion, PacketInfo};
use crate::path::DfMode;
use crate::sensor::{CaptureOutcome, IoFailure, SensorCore, SensorIo};
use rsh_base::{Env, SystemEnv};

/// Largest frame read from the capture socket. An IP packet cannot exceed 65 535 bytes; a
/// larger frame is a coalesced receive-offload super-packet and is never forwarded.
const CAPTURE_BUF: usize = 65_536 + 1;
/// Frames handled per wake-up before other sources get a turn.
const CAPTURE_BATCH: usize = 64;
/// Bounded next-hop table (learned from captured frames).
const MAC_TABLE: usize = 65_536;
const TICK: Duration = Duration::from_millis(100);

/// Why the sensor could not start or stopped abnormally.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("configuration: {0}")]
    Config(String),
    #[error("private key: {0}")]
    Key(#[from] KeyError),
    #[error("interface {iface}: {message}")]
    Interface { iface: String, message: String },
    #[error("refusing to start: {0}")]
    Refused(String),
    #[error("{what}: {source}")]
    Io {
        what: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("nftables: {0}")]
    Nft(#[from] NftError),
    #[error("privileges: {0}")]
    Privileges(#[from] PrivError),
}

fn io_err(what: &'static str) -> impl FnOnce(io::Error) -> RuntimeError {
    move |source| RuntimeError::Io { what, source }
}

/// Facts about the capture interface.
#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub index: i32,
    pub mac: [u8; 6],
    pub mtu: usize,
}

fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// Parses `aa:bb:cc:dd:ee:ff`.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for b in &mut mac {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// Reads index, MAC and MTU of `name` (sysfs, no ioctl).
pub fn interface(name: &str) -> Result<Interface, RuntimeError> {
    let fail = |message: String| RuntimeError::Interface {
        iface: name.to_owned(),
        message,
    };
    if !valid_ifname(name) {
        return Err(fail("invalid interface name".into()));
    }
    let index = nix::net::if_::if_nametoindex(name).map_err(|e| fail(e.to_string()))?;
    let index = i32::try_from(index).map_err(|_| fail("interface index out of range".into()))?;
    let base = Path::new("/sys/class/net").join(name);
    let mac = std::fs::read_to_string(base.join("address"))
        .ok()
        .and_then(|t| parse_mac(&t))
        .ok_or_else(|| fail("no Ethernet address".into()))?;
    let mtu = std::fs::read_to_string(base.join("mtu"))
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .ok_or_else(|| fail("unreadable MTU".into()))?;
    Ok(Interface {
        name: name.to_owned(),
        index,
        mac,
        mtu,
    })
}

/// Families for which the kernel would forward packets arriving on `name`.
pub fn forwarding_enabled(name: &str) -> Vec<&'static str> {
    let mut on = Vec::new();
    for (family, path) in [
        ("ipv4", format!("/proc/sys/net/ipv4/conf/{name}/forwarding")),
        ("ipv6", format!("/proc/sys/net/ipv6/conf/{name}/forwarding")),
    ] {
        if std::fs::read_to_string(&path).is_ok_and(|v| v.trim() != "0") {
            on.push(family);
        }
    }
    on
}

/// Next-hop hardware addresses learned from forwarded captures: the source MAC of the frame
/// that carried a packet from `ip` is where replies to `ip` go (the attacker itself on-link,
/// otherwise the router that delivered the packet).
#[derive(Debug, Default)]
struct MacTable {
    map: HashMap<IpAddr, [u8; 6]>,
    last: Option<[u8; 6]>,
}

impl MacTable {
    fn learn(&mut self, ip: IpAddr, mac: [u8; 6]) {
        if self.map.len() >= MAC_TABLE && !self.map.contains_key(&ip) {
            // Bounded: start over rather than grow (replies fall back to the last router).
            self.map.clear();
        }
        self.map.insert(ip, mac);
        self.last = Some(mac);
    }

    fn lookup(&self, ip: IpAddr) -> Option<[u8; 6]> {
        self.map.get(&ip).copied().or(self.last)
    }
}

fn source_of(packet: &[u8]) -> Option<IpAddr> {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            let a: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        Some(6) => {
            let a: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

/// Counters of the runtime itself (the core counts packets).
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct RuntimeCounters {
    pub frames: u64,
    pub skipped_outgoing: u64,
    pub oversize_frames: u64,
    pub claim_frames_sent: u64,
    pub claim_send_failed: u64,
    pub unknown_tunnel_source: u64,
    pub inject_no_mac: u64,
}

/// Sockets and per-node state the core's I/O requests act on.
struct Links {
    tun4: Option<UdpSocket>,
    tun6: Option<UdpSocket>,
    mode4: libc::c_int,
    mode6: libc::c_int,
    steady: HashMap<SocketAddr, DfMode>,
    default_df: DfMode,
    nodes: Vec<SocketAddr>,
    by_endpoint: HashMap<SocketAddr, usize>,
    inject: OwnedFd,
    ifindex: i32,
    macs: MacTable,
    counters: RuntimeCounters,
}

fn map_send_err(e: &io::Error) -> IoFailure {
    match e.raw_os_error() {
        Some(libc::EAGAIN | libc::ENOBUFS) => IoFailure::WouldBlock,
        Some(libc::EMSGSIZE) => IoFailure::TooLarge,
        _ if e.kind() == io::ErrorKind::WouldBlock => IoFailure::WouldBlock,
        _ => IoFailure::Other,
    }
}

impl SensorIo for Links {
    fn send_datagram(
        &mut self,
        _node: usize,
        endpoint: SocketAddr,
        datagram: &[u8],
        df: Option<DfMode>,
    ) -> Result<(), IoFailure> {
        let v6 = endpoint.is_ipv6();
        let want = match df {
            // Probes: DF set regardless of the cached path MTU, or explicitly clear.
            Some(DfMode::Set) => sys::PMTUDISC_PROBE,
            Some(DfMode::Clear) => sys::PMTUDISC_DONT,
            None => match self
                .steady
                .get(&endpoint)
                .copied()
                .unwrap_or(self.default_df)
            {
                DfMode::Set => sys::PMTUDISC_DO,
                DfMode::Clear => sys::PMTUDISC_DONT,
            },
        };
        let (sock, cur) = if v6 {
            (self.tun6.as_ref(), &mut self.mode6)
        } else {
            (self.tun4.as_ref(), &mut self.mode4)
        };
        let sock = sock.ok_or(IoFailure::Other)?;
        if *cur != want {
            sys::set_pmtu_discover(sock, v6, want).map_err(|_| IoFailure::Other)?;
            *cur = want;
        }
        sock.try_send_to(datagram, endpoint)
            .map(|_| ())
            .map_err(|e| map_send_err(&e))
    }

    fn inject(&mut self, packet: &[u8], info: &PacketInfo) -> Result<(), IoFailure> {
        let proto = match info.version {
            IpVersion::V4 => ETH_P_IP,
            IpVersion::V6 => ETH_P_IPV6,
        };
        let Some(mac) = self.macs.lookup(info.dst) else {
            self.counters.inject_no_mac += 1;
            return Err(IoFailure::Other);
        };
        sys::send_packet(&self.inject, self.ifindex, proto, mac, packet)
            .map(|_| ())
            .map_err(|e| map_send_err(&e))
    }

    fn set_steady_df(&mut self, node: usize, mode: DfMode) {
        if let Some(ep) = self.nodes.get(node) {
            self.steady.insert(*ep, mode);
        }
    }
}

impl Links {
    /// Mirrors the core's node list (after start, apply or rollback).
    fn set_nodes(&mut self, core: &SensorCore) {
        self.nodes = core.nodes().iter().map(|n| n.endpoint).collect();
        self.by_endpoint = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, e)| (*e, i))
            .collect();
        let current = &self.by_endpoint;
        self.steady.retain(|ep, _| current.contains_key(ep));
    }
}

async fn tunnel_socket(bind: SocketAddr, cfg: &SensorConfig) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(bind).await?;
    if cfg.tunnel.send_buffer_bytes > 0 {
        sys::set_send_buffer(&s, cfg.tunnel.send_buffer_bytes)?;
    }
    if cfg.tunnel.recv_buffer_bytes > 0 {
        sys::set_recv_buffer(&s, cfg.tunnel.recv_buffer_bytes)?;
    }
    // tokio's try_send_* need the reactor to have seen the socket writable once.
    s.writable().await?;
    Ok(s)
}

async fn ensure_tunnel_sockets(links: &mut Links, cfg: &SensorConfig) -> Result<(), RuntimeError> {
    let want4 = cfg.farm_nodes.iter().any(|n| n.endpoint.is_ipv4());
    let want6 = cfg.farm_nodes.iter().any(|n| n.endpoint.is_ipv6());
    let bind = cfg.tunnel.bind;
    if want4 && links.tun4.is_none() {
        let addr = bind
            .filter(SocketAddr::is_ipv4)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        links.tun4 = Some(
            tunnel_socket(addr, cfg)
                .await
                .map_err(io_err("tunnel socket (IPv4)"))?,
        );
        links.mode4 = -1;
    }
    if want6 && links.tun6.is_none() {
        let addr = bind
            .filter(SocketAddr::is_ipv6)
            .unwrap_or_else(|| SocketAddr::from(([0u16; 8], 0)));
        links.tun6 = Some(
            tunnel_socket(addr, cfg)
                .await
                .map_err(io_err("tunnel socket (IPv6)"))?,
        );
        links.mode6 = -1;
    }
    Ok(())
}

async fn recv_opt(s: Option<&UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match s {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// Everything the loop owns.
struct Sensor {
    cfg_file: SensorConfig,
    core: SensorCore,
    links: Links,
    iface: Interface,
    claims: Option<Claims>,
    claim_cfg: Option<ClaimConfig>,
    nft: Option<Nft>,
    env: Arc<dyn Env>,
    observer: Arc<dyn EdgeObserver>,
    frames: Vec<ClaimFrame>,
    events: Vec<EdgeEvent>,
    /// The capture socket carries a BPF filter that must follow the decoy set.
    socket_filter: bool,
    /// A decoy set whose filter the event loop must attach to the capture socket.
    pending_filter: Option<Vec<ipnet::IpNet>>,
}

/// Attaches the capture filter for `decoys`. On failure the socket keeps its previous filter
/// (or none) and the user-space checks still apply.
fn attach_capture_filter(fd: &impl std::os::fd::AsRawFd, decoys: &[ipnet::IpNet]) -> bool {
    match crate::bpf::capture_filter(decoys) {
        Ok(prog) => match sys::attach_filter(fd, &prog) {
            Ok(()) => {
                debug!(instructions = prog.len(), "capture socket filter attached");
                true
            }
            Err(e) => {
                warn!(error = %e, "capture socket filter refused; capturing unfiltered");
                false
            }
        },
        Err(e) => {
            warn!(error = %e, "capture socket filter not built; capturing unfiltered");
            false
        }
    }
}

impl Sensor {
    fn emit_claim_output(&mut self) {
        for f in self.frames.drain(..) {
            let r = match &f {
                ClaimFrame::Arp { dest_mac, payload } => sys::send_packet(
                    &self.links.inject,
                    self.iface.index,
                    ETH_P_ARP,
                    *dest_mac,
                    payload,
                ),
                ClaimFrame::Ipv6 { dest_mac, packet } => sys::send_packet(
                    &self.links.inject,
                    self.iface.index,
                    ETH_P_IPV6,
                    *dest_mac,
                    packet,
                ),
            };
            match r {
                Ok(_) => self.links.counters.claim_frames_sent += 1,
                Err(_) => self.links.counters.claim_send_failed += 1,
            }
        }
        for e in self.events.drain(..) {
            self.observer.on_event(&e);
        }
    }

    fn on_frame(&mut self, meta: RecvMeta, data: &[u8]) {
        self.links.counters.frames += 1;
        if matches!(meta.pkttype, PacketType::Outgoing | PacketType::OtherHost) {
            self.links.counters.skipped_outgoing += 1;
            return;
        }
        if meta.full_len > meta.len {
            self.links.counters.oversize_frames += 1;
            return;
        }
        let now = self.env.monotonic();
        match meta.protocol {
            ETH_P_ARP => {
                if let (Some(c), Some(mac)) = (self.claims.as_mut(), meta.src_mac) {
                    c.on_arp(now, mac, data, &mut self.frames, &mut self.events);
                    self.emit_claim_output();
                }
                return;
            }
            ETH_P_IPV6 => {
                if let (Some(c), Some(mac)) = (self.claims.as_mut(), meta.src_mac) {
                    let consumed = c.on_ipv6(now, mac, data, &mut self.frames, &mut self.events);
                    self.emit_claim_output();
                    if consumed {
                        return;
                    }
                }
            }
            ETH_P_IP => {}
            _ => return,
        }
        let outcome = self.core.on_capture(data, &mut self.links);
        if matches!(
            outcome,
            CaptureOutcome::Forwarded { .. } | CaptureOutcome::Queued { .. }
        ) && let (Some(src), Some(mac)) = (source_of(data), meta.src_mac)
        {
            self.links.macs.learn(src, mac);
        }
    }

    fn on_tunnel(&mut self, from: SocketAddr, data: &[u8]) {
        // Unconnected sockets: anything not from a configured node is dropped unanswered.
        let from = match from {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::from((v4, v6.port())),
                None => from,
            },
            v4 => v4,
        };
        let Some(&node) = self.links.by_endpoint.get(&from) else {
            self.links.counters.unknown_tunnel_source += 1;
            return;
        };
        self.core.on_datagram(node, from, data, &mut self.links);
    }

    fn set_claims(&mut self, cfg: Option<ClaimConfig>) {
        if cfg == self.claim_cfg {
            return;
        }
        let now = self.env.monotonic();
        self.claims = cfg.clone().map(|c| Claims::new(c, self.iface.mac, now));
        if let Some(c) = &self.claims {
            for group in c.multicast_groups() {
                // Memberships act on the interface filter, from any packet socket.
                if let Err(e) = sys::add_multicast(&self.links.inject, self.iface.index, group) {
                    warn!(error = %e, "cannot join an IPv6 solicited-node group");
                }
            }
        }
        self.claim_cfg = cfg;
    }

    fn set_kernel_decoys(&mut self, decoys: &[ipnet::IpNet]) -> Result<(), String> {
        if self.socket_filter {
            self.pending_filter = Some(decoys.to_vec());
        }
        let Some(nft) = self.nft.as_mut() else {
            return Ok(());
        };
        match privileges::with_net_admin(|| nft.replace(decoys)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Mirrors a configuration now in force in the kernel and the runtime tables.
    async fn mirror(&mut self) {
        let cfg = self.core.config().clone();
        if let Err(e) = ensure_tunnel_sockets(&mut self.links, &cfg).await {
            error!(error = %e, "tunnel socket for the new configuration");
        }
        self.links.set_nodes(&self.core);
        self.set_claims(cfg.claim.clone());
    }

    async fn on_tick(&mut self) {
        if let Some(rb) = self.core.on_tick(&mut self.links) {
            if let Err(e) = self.set_kernel_decoys(&rb.restored.decoys) {
                error!(error = %e, "rollback: nftables rules could not be restored");
            }
            self.mirror().await;
        }
        let now = self.env.monotonic();
        if let Some(c) = self.claims.as_mut() {
            c.tick(now, &mut self.frames, &mut self.events);
        }
        self.emit_claim_output();
    }

    #[cfg_attr(not(feature = "control-pull"), allow(dead_code))]
    async fn on_document(
        &mut self,
        bytes: &[u8],
        key: &ed25519_dalek::VerifyingKey,
        max: usize,
        grace: u32,
    ) {
        let state = match crate::control::verify_document(
            bytes,
            key,
            max,
            &self.cfg_file.sensor_id,
            self.core.config_version(),
            self.env.now(),
        ) {
            Ok(s) => s,
            Err(crate::control::ControlError::Stale { .. }) => return,
            Err(e) => {
                self.observer.on_event(&EdgeEvent::ConfigRejected {
                    version: 0,
                    source: ConfigSource::ControlPlane,
                    reasons: vec![e.to_string()],
                });
                return;
            }
        };
        let candidate = state.apply_to(&self.cfg_file);
        if let Err(reasons) = self.core.check(&candidate) {
            self.observer.on_event(&EdgeEvent::ConfigRejected {
                version: state.version,
                source: ConfigSource::ControlPlane,
                reasons,
            });
            return;
        }
        let previous = self.core.config().decoys.clone();
        if let Err(e) = self.set_kernel_decoys(&candidate.decoys) {
            self.observer.on_event(&EdgeEvent::ConfigRejected {
                version: state.version,
                source: ConfigSource::ControlPlane,
                reasons: vec![format!("nftables: {e}")],
            });
            return;
        }
        let grace = Some(Duration::from_secs(u64::from(grace)));
        if self
            .core
            .apply(candidate, state.version, ConfigSource::ControlPlane, grace)
            .is_err()
        {
            if let Err(e) = self.set_kernel_decoys(&previous) {
                error!(error = %e, "nftables rules could not be reverted after a refused apply");
            }
            return;
        }
        self.mirror().await;
    }

    fn stop(&mut self) -> bool {
        match self.nft.as_mut() {
            None => true,
            Some(nft) => match privileges::with_net_admin(|| nft.remove()) {
                Ok(Ok(())) => true,
                Ok(Err(e)) => {
                    error!(error = %e, owner = nft.owner, "nftables table not removed");
                    // With the owner flag the kernel removes it when the socket closes anyway.
                    nft.owner
                }
                Err(e) => {
                    error!(error = %e, owner = nft.owner, "cannot raise CAP_NET_ADMIN to clean up");
                    nft.owner
                }
            },
        }
    }
}

/// Loads the configuration and key, then runs the sensor until SIGTERM or SIGINT.
pub fn run_sensor(path: &Path) -> Result<(), RuntimeError> {
    let cfg = SensorConfig::load(path).map_err(|e| RuntimeError::Config(e.to_string()))?;
    let key = load_private_key(&cfg.private_key_file)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(io_err("tokio runtime"))?;
    rt.block_on(run(cfg, key))
}

/// Runs a sensor with an already loaded configuration and key.
pub async fn run(cfg: SensorConfig, key: PrivateKey) -> Result<(), RuntimeError> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let observer: Arc<dyn EdgeObserver> = Arc::new(TracingObserver);

    let iface = interface(&cfg.capture.interface)?;
    if cfg.capture.require_forwarding_disabled {
        let on = forwarding_enabled(&iface.name);
        if !on.is_empty() {
            return Err(RuntimeError::Refused(format!(
                "forwarding is enabled on {} ({}): the kernel could route decoy traffic",
                iface.name,
                on.join(", ")
            )));
        }
    }
    if iface.mtu > cfg.max_inner() {
        warn!(
            iface = %iface.name,
            mtu = iface.mtu,
            max_inner = cfg.max_inner(),
            "interface MTU above the carried size: larger packets will be dropped as oversize"
        );
    }
    privileges::check_startup()?;

    // Privileged set-up: packet sockets (CAP_NET_RAW) and nftables (CAP_NET_ADMIN).
    let capture_fd = sys::packet_socket(ETH_P_ALL).map_err(io_err("capture socket"))?;
    if cfg.capture.recv_buffer_bytes > 0 {
        sys::set_recv_buffer(&capture_fd, cfg.capture.recv_buffer_bytes)
            .map_err(io_err("capture buffer"))?;
    }
    if cfg.capture.socket_filter {
        // Before the bind, so that no unfiltered frame is queued.
        attach_capture_filter(&capture_fd, &cfg.decoys);
    }
    sys::bind_packet(&capture_fd, iface.index, ETH_P_ALL).map_err(io_err("capture bind"))?;
    let inject_fd = sys::packet_socket(0).map_err(io_err("injection socket"))?;
    sys::set_qdisc_bypass(&inject_fd).map_err(io_err("PACKET_QDISC_BYPASS"))?;

    let nft = if cfg.capture.kernel_drop {
        let mut nft = Nft::open()?;
        nft.install(&iface.name, &cfg.decoys)?;
        info!(
            table = crate::nftables::TABLE_NAME,
            owner = nft.owner,
            "decoy traffic diverted from the kernel"
        );
        Some(nft)
    } else {
        warn!("capture.kernel_drop is off: the kernel also sees decoy packets");
        None
    };

    // The core reads pre-shared key files: before the identity switch.
    let core = SensorCore::new(cfg.clone(), key, env.clone(), observer.clone())
        .map_err(|e| RuntimeError::Config(e.to_string()))?;

    let report = privileges::drop_privileges(cfg.privileges.uid, cfg.privileges.gid)?;
    info!(report = ?report, "privileges dropped");

    let default_df = if cfg.path.allow_outer_fragmentation {
        DfMode::Clear
    } else {
        DfMode::Set
    };
    let mut links = Links {
        tun4: None,
        tun6: None,
        mode4: -1,
        mode6: -1,
        steady: HashMap::new(),
        default_df,
        nodes: Vec::new(),
        by_endpoint: HashMap::new(),
        inject: inject_fd,
        ifindex: iface.index,
        macs: MacTable::default(),
        counters: RuntimeCounters::default(),
    };
    ensure_tunnel_sockets(&mut links, &cfg).await?;
    let capture = sys::async_fd(capture_fd).map_err(io_err("capture registration"))?;

    let mut sensor = Sensor {
        cfg_file: cfg.clone(),
        core,
        links,
        iface,
        claims: None,
        claim_cfg: None,
        nft,
        env,
        observer,
        frames: Vec::new(),
        events: Vec::new(),
        socket_filter: cfg.capture.socket_filter,
        pending_filter: None,
    };
    sensor.links.set_nodes(&sensor.core);
    sensor.set_claims(cfg.claim.clone());
    sensor.core.start(&mut sensor.links);

    #[cfg(feature = "control-pull")]
    let (mut docs, control) = control_task(&cfg)?;
    #[cfg(not(feature = "control-pull"))]
    let (mut docs, control) = {
        if cfg.control.is_some() {
            warn!("control-plane pull configured but this build lacks the control-pull feature");
        }
        let (_tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        (rx, None::<ControlParams>)
    };

    let mut sigterm = signal(SignalKind::terminate()).map_err(io_err("SIGTERM handler"))?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(io_err("SIGINT handler"))?;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cap_buf = vec![0u8; CAPTURE_BUF];
    let mut buf4 = vec![0u8; 65_536];
    let mut buf6 = vec![0u8; 65_536];
    let result: Result<(), RuntimeError> = loop {
        tokio::select! {
            biased;
            _ = sigterm.recv() => break Ok(()),
            _ = sigint.recv() => break Ok(()),
            g = capture.readable() => {
                let mut guard = match g {
                    Ok(g) => g,
                    Err(e) => break Err(RuntimeError::Io { what: "capture", source: e }),
                };
                for _ in 0..CAPTURE_BATCH {
                    match sys::recv_packet(guard.get_inner(), &mut cap_buf) {
                        Ok(meta) => {
                            let data = cap_buf.get(..meta.len).unwrap_or_default();
                            sensor.on_frame(meta, data);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => {
                            warn!(error = %e, "capture receive");
                            guard.clear_ready();
                            break;
                        }
                    }
                }
            }
            r = recv_opt(sensor.links.tun4.as_ref(), &mut buf4) => {
                if let Ok((n, from)) = r {
                    sensor.on_tunnel(from, buf4.get(..n).unwrap_or_default());
                }
            }
            r = recv_opt(sensor.links.tun6.as_ref(), &mut buf6) => {
                if let Ok((n, from)) = r {
                    sensor.on_tunnel(from, buf6.get(..n).unwrap_or_default());
                }
            }
            _ = tick.tick() => sensor.on_tick().await,
            Some(doc) = docs.recv() => {
                if let Some(p) = &control {
                    #[cfg(feature = "control-pull")]
                    sensor.on_document(&doc, &p.key, p.max, p.grace).await;
                    #[cfg(not(feature = "control-pull"))]
                    let _ = (p, doc);
                }
            }
        }
        if let Some(decoys) = sensor.pending_filter.take() {
            attach_capture_filter(capture.get_ref(), &decoys);
        }
    };
    let clean = sensor.stop();
    sensor.observer.on_event(&EdgeEvent::SensorStopped {
        sensor_id: sensor.cfg_file.sensor_id.clone(),
        clean,
    });
    info!(counters = ?sensor.core.counters(), runtime = ?sensor.links.counters, "sensor stopped");
    debug!(macs = sensor.links.macs.map.len(), "next-hop table at stop");
    result
}

#[cfg_attr(not(feature = "control-pull"), allow(dead_code))]
struct ControlParams {
    key: ed25519_dalek::VerifyingKey,
    max: usize,
    grace: u32,
}

/// Starts the periodic pull (never pushed: the sensor initiates every fetch).
#[cfg(feature = "control-pull")]
fn control_task(
    cfg: &SensorConfig,
) -> Result<(tokio::sync::mpsc::Receiver<Vec<u8>>, Option<ControlParams>), RuntimeError> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let Some(c) = cfg.control.clone() else {
        return Ok((rx, None));
    };
    let key = crate::control::parse_verifying_key(&c.signing_key)
        .map_err(|e| RuntimeError::Config(format!("control.signing_key: {e}")))?;
    let fetcher = crate::control::fetch::Fetcher::new(&c)
        .map_err(|e| RuntimeError::Config(format!("control: {e}")))?;
    let interval = Duration::from_secs(u64::from(c.interval_secs.max(1)));
    tokio::spawn(async move {
        let mut t = tokio::time::interval(interval);
        loop {
            t.tick().await;
            match fetcher.fetch().await {
                Ok(doc) => {
                    if tx.send(doc).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    warn!(error = %e, "control-plane fetch failed; keeping the running configuration")
                }
            }
        }
    });
    Ok((
        rx,
        Some(ControlParams {
            key,
            max: usize::try_from(c.max_document_bytes).unwrap_or(usize::MAX),
            grace: c.apply_grace_secs,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parsing() {
        assert_eq!(
            parse_mac("02:42:ac:11:00:02\n"),
            Some([2, 0x42, 0xac, 0x11, 0, 2])
        );
        assert_eq!(parse_mac("02:42:ac:11:00"), None);
        assert_eq!(parse_mac("02:42:ac:11:00:02:03"), None);
        assert_eq!(parse_mac("zz:42:ac:11:00:02"), None);
    }

    #[test]
    fn interface_names_are_sanitised() {
        assert!(valid_ifname("eth0"));
        assert!(valid_ifname("veth1@if2"));
        assert!(!valid_ifname("../etc"));
        assert!(!valid_ifname(".."));
        assert!(!valid_ifname("a-very-long-interface-name"));
        assert!(!valid_ifname(""));
    }

    #[test]
    fn mac_table_is_bounded_and_falls_back() {
        let mut t = MacTable::default();
        assert_eq!(t.lookup(IpAddr::from([1, 2, 3, 4])), None);
        t.learn(IpAddr::from([1, 2, 3, 4]), [1; 6]);
        t.learn(IpAddr::from([5, 6, 7, 8]), [2; 6]);
        assert_eq!(t.lookup(IpAddr::from([1, 2, 3, 4])), Some([1; 6]));
        assert_eq!(t.lookup(IpAddr::from([9, 9, 9, 9])), Some([2; 6]));
        for i in 0..(MAC_TABLE as u32 + 10) {
            t.learn(IpAddr::from(i.to_be_bytes()), [3; 6]);
        }
        assert!(t.map.len() <= MAC_TABLE);
    }

    #[test]
    fn source_extraction() {
        let mut v4 = vec![0x45u8; 20];
        v4[12..16].copy_from_slice(&[10, 0, 0, 1]);
        assert_eq!(source_of(&v4), Some(IpAddr::from([10, 0, 0, 1])));
        assert_eq!(source_of(&[0x45, 0]), None);
        assert_eq!(source_of(&[]), None);
    }
}
