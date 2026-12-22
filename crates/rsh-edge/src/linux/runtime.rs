//! The sensor process: sockets, nftables, claims, privileges and the event loop around the
//! sans-IO [`SensorCore`].
//!
//! One thread, one tokio current-thread runtime. Every captured packet is classified,
//! encrypted and handed to the kernel inside the same wake-up that received it: no timer and
//! no queue sits on the packet path (the per-node pending queue holds packets only while a
//! tunnel connects).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use super::nft::{Nft, NftError};
use super::privileges::{self, PrivError};
use super::sys::{self, ETH_P_ALL, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, PacketType, RecvMeta};
use crate::claim::{ClaimFrame, Claims};
use crate::config::{ClaimConfig, SensorConfig};
use crate::control::{Change, ControlError, Controller, Initial};
use crate::event::{ConfigSource, EdgeEvent, EdgeObserver, SensorProblem, TracingObserver};
use crate::keys::{KeyError, PrivateKey, load_private_key};
use crate::kill::{Identity, KillStatus, KillSwitches};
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
/// Between tries to write state that could not be written.
const SAVE_RETRY: Duration = Duration::from_secs(5);
/// Longest wait for the control plane's address.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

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
    /// Verifies control-plane documents, when `control` is configured.
    controller: Option<Controller>,
    /// The kill switches, when `control` is configured.
    kill: Option<KillSwitches>,
    /// The document last applied, and the one rolled back that is to be tried again.
    last_document: Option<Vec<u8>>,
    held_document: Option<Vec<u8>>,
    /// The warning that no current kill list arrives has been logged.
    kill_overdue: bool,
    /// Generation and status of the kill list, for the pull to report.
    report: tokio::sync::watch::Sender<(u64, KillStatus)>,
    /// Who the applied desired state says this sensor and its decoys are.
    identity: Identity,
    /// The identity before the change on trial.
    identity_before: Identity,
    /// The control plane's addresses, as last resolved.
    control_plane: Vec<IpAddr>,
    next_save: Duration,
    apply_grace_secs: u32,
    /// Every decoy address owned since the start (the kernel drop set).
    owned: std::collections::BTreeSet<ipnet::IpNet>,
}

/// The addresses of this host's network that no document may capture.
fn host_addresses(control_plane: &[IpAddr]) -> BTreeSet<IpAddr> {
    let mut out: BTreeSet<IpAddr> = control_plane.iter().copied().collect();
    match nix::ifaddrs::getifaddrs() {
        Ok(interfaces) => {
            for address in interfaces.filter_map(|i| i.address) {
                if let Some(v4) = address.as_sockaddr_in() {
                    out.insert(IpAddr::from(v4.ip()));
                } else if let Some(v6) = address.as_sockaddr_in6() {
                    out.insert(IpAddr::from(v6.ip()));
                }
            }
        }
        Err(e) => warn!(error = %e, "cannot list the host's addresses"),
    }
    let read = |path: &str| std::fs::read_to_string(path);
    // Absent under a unit with `ProcSubset=pid`: say so, the gateways are then unprotected.
    let route4 = read("/proc/net/route").unwrap_or_else(|e| {
        warn!(error = %e, "no route table: a document could make the gateway a decoy");
        String::new()
    });
    out.extend(crate::host::route4_gateways(&route4));
    // Absent without IPv6, and without systemd-resolved (whose resolv.conf names the stub).
    let optional = |path: &str| read(path).unwrap_or_default();
    out.extend(crate::host::route6_gateways(&optional(
        "/proc/net/ipv6_route",
    )));
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        out.extend(crate::host::resolvers(&optional(path)));
    }
    out
}

/// The addresses the control plane's URLs lead to (empty when they cannot be resolved).
async fn control_plane_addresses(urls: &[String]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for url in urls {
        let Some((host, port)) = crate::host::https_endpoint(url) else {
            continue;
        };
        let lookup = tokio::net::lookup_host((host, port));
        if let Ok(Ok(found)) = tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await {
            out.extend(found.map(|a| a.ip()));
        }
    }
    out
}

/// What the loop turns to next.
enum Wake<C> {
    Stop,
    Kill(Result<Vec<u8>, ControlError>),
    Desired(Result<Vec<u8>, ControlError>, Vec<IpAddr>),
    Tick,
    Tunnel(bool, io::Result<(usize, SocketAddr)>),
    Capture(C),
}

/// The first of the sources that is ready, in this order: control, the clock, the tunnel,
/// capture. A flood of captured frames keeps capture ready all the time; it must not delay a
/// withdrawal or a kill.
async fn first_of<T>(
    control: impl Future<Output = T>,
    clock: impl Future<Output = T>,
    tunnel: impl Future<Output = T>,
    capture: impl Future<Output = T>,
) -> T {
    tokio::select! {
        biased;
        x = control => x,
        x = clock => x,
        x = tunnel => x,
        x = capture => x,
    }
}

/// Attaches the capture socket's filter: the one for `decoys`, or the guard alone when
/// `decoys` is `None`. A decoy filter that cannot be built or is refused is replaced by the
/// guard, so no decoy is hidden by the filter of an earlier decoy set; the user-space checks
/// still apply. Fails only when even the guard is refused.
fn attach_capture_filter(
    fd: &impl std::os::fd::AsRawFd,
    decoys: Option<&[ipnet::IpNet]>,
) -> io::Result<()> {
    if let Some(decoys) = decoys {
        match crate::bpf::capture_filter(decoys) {
            Ok(prog) => match sys::attach_filter(fd, &prog) {
                Ok(()) => {
                    debug!(instructions = prog.len(), "capture socket filter attached");
                    return Ok(());
                }
                Err(e) => warn!(error = %e, "capture socket filter refused; not filtering"),
            },
            Err(e) => warn!(error = %e, "capture socket filter not built; not filtering"),
        }
    }
    sys::attach_filter(fd, &crate::bpf::guard_filter())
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

    /// The capture filter follows `decoys`. The kernel keeps dropping every address this
    /// sensor has owned since it started: one that is withdrawn goes silent, it is not handed
    /// to the sensor's own network stack.
    fn set_kernel_decoys(&mut self, decoys: &[ipnet::IpNet]) -> Result<(), String> {
        let Some(nft) = self.nft.as_mut() else {
            return Ok(());
        };
        let mut dropped = self.owned.clone();
        dropped.extend(decoys.iter().copied());
        let dropped: Vec<ipnet::IpNet> = dropped.into_iter().collect();
        match privileges::with_net_admin(|| nft.replace(&dropped)) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Mirrors what is now in force in the runtime tables, the claims and the capture filter.
    async fn mirror(&mut self) {
        let cfg = self.core.config().clone();
        if let Err(e) = ensure_tunnel_sockets(&mut self.links, &cfg).await {
            error!(error = %e, "tunnel socket for the new configuration");
        }
        self.links.set_nodes(&self.core);
        let capturing = self.core.capturing();
        let claim = cfg.claim.clone().and_then(|mut claim| {
            claim
                .addresses
                .retain(|a| capturing.iter().any(|d| d.contains(a)));
            (!claim.addresses.is_empty()).then_some(claim)
        });
        self.set_claims(claim);
        if self.socket_filter {
            self.pending_filter = Some(capturing);
        }
    }

    /// Puts the kill switches into force and brings the health report up to date.
    async fn enforce(&mut self) {
        let monotonic = self.env.monotonic();
        let Some(kill) = &mut self.kill else {
            return;
        };
        if monotonic >= self.next_save {
            self.next_save = monotonic.saturating_add(SAVE_RETRY);
            if let Err(e) = kill.save_due(monotonic) {
                error!(error = %e, "the kill list could not be written");
            }
            if let Some(c) = &self.controller
                && let Err(e) = c.retry_save()
            {
                error!(error = %e, "the applied document could not be written");
            }
        }
        let withheld = kill.withheld(&self.identity, monotonic);
        let state_unsaved = self.controller.as_ref().is_some_and(Controller::unsaved);
        let mut problems = kill.problems(&withheld, state_unsaved, monotonic);
        if self.core.rolled_back().is_some() {
            problems.push(SensorProblem::ConfigRolledBack);
        }
        if let Some(reason) = &withheld.dark
            && self.core.withheld().dark.is_none()
        {
            warn!(reason, "capturing nothing");
        }
        let overdue = kill.overdue(monotonic) && withheld.dark.is_none();
        if overdue && !self.kill_overdue {
            warn!("no current kill list: capture goes on under the last one until it is too old");
        }
        self.kill_overdue = overdue;
        if self.core.withhold(withheld) {
            self.mirror().await;
        }
        self.core.set_problems(problems);
    }

    async fn on_tick(&mut self) {
        if let Some(rb) = self.core.on_tick(&mut self.links) {
            if let Err(e) = self.set_kernel_decoys(&rb.restored.decoys) {
                error!(error = %e, "rollback: nftables rules could not be restored");
            }
            self.identity.merge(&self.identity_before);
            self.mirror().await;
            self.held_document = self.last_document.take();
        }
        self.retry_held().await;
        self.enforce().await;
        let now = self.env.monotonic();
        if let Some(c) = self.claims.as_mut() {
            c.tick(now, &mut self.frames, &mut self.events);
        }
        self.emit_claim_output();
    }

    /// Tries the rolled-back document again when its wait is over, without waiting for the
    /// next pull, which may not get through.
    async fn retry_held(&mut self) {
        let Some(version) = self.core.rolled_back() else {
            self.held_document = None;
            return;
        };
        if !self.core.holds_back(version)
            && let Some(document) = self.held_document.take()
        {
            self.on_document(&document).await;
        }
    }

    /// What the desired-state pull brought.
    async fn on_desired(
        &mut self,
        pulled: Result<Vec<u8>, ControlError>,
        control_plane: Vec<IpAddr>,
    ) {
        if !control_plane.is_empty() {
            self.control_plane = control_plane;
        }
        match pulled {
            Ok(bytes) => self.on_document(&bytes).await,
            Err(e) => {
                warn!(error = %e, "control-plane fetch failed; keeping the running configuration");
            }
        }
        self.enforce().await;
    }

    /// What the kill-list pull brought.
    async fn on_kill_list(&mut self, pulled: Result<Vec<u8>, ControlError>) {
        let (now, monotonic) = (self.env.now(), self.env.monotonic());
        let Some(kill) = &mut self.kill else {
            return;
        };
        match pulled {
            Ok(bytes) => match kill.accept(&bytes, now, monotonic) {
                Err(e @ ControlError::TooLarge(_)) => {
                    error!(error = %e, "the kill list cannot be read: no kill in it is applied");
                }
                Err(e) => warn!(error = %e, "kill list not taken as current"),
                Ok(()) => {}
            },
            Err(e) => {
                kill.fetch_failed(&e);
                if matches!(e, ControlError::TooLarge(_)) {
                    error!(error = %e, "the kill list cannot be read: no kill in it is applied");
                } else {
                    warn!(error = %e, "kill-list fetch failed");
                }
            }
        }
        self.enforce().await;
    }

    /// A pulled document: refused, already applied, or a change to make.
    async fn on_document(&mut self, bytes: &[u8]) {
        let host = host_addresses(&self.control_plane);
        let Some(controller) = &mut self.controller else {
            return;
        };
        controller.set_host_addresses(host);
        let change = match controller.accept(
            bytes,
            self.core.config(),
            self.core.config_version(),
            self.env.now(),
        ) {
            Ok(Some(c)) => c,
            Ok(None) => return,
            Err(e) => {
                self.rejected(0, vec![e.to_string()]);
                return;
            }
        };
        let generation = change.generation;
        // It was rolled back a short while ago. It only adds: what it withdraws stayed
        // withdrawn through the rollback.
        if change.widens && self.core.holds_back(generation) {
            self.held_document = Some(bytes.to_vec());
            return;
        }
        if !self.apply_change(change).await {
            return;
        }
        self.last_document = Some(bytes.to_vec());
        if let Some(controller) = &mut self.controller
            && let Err(e) = controller.applied(generation, bytes)
        {
            error!(error = %e, "the applied document could not be kept for the next start");
        }
    }

    fn rejected(&self, version: u64, reasons: Vec<String>) {
        self.observer.on_event(&EdgeEvent::ConfigRejected {
            version,
            source: ConfigSource::ControlPlane,
            reasons,
        });
    }

    /// Puts a control-plane change into force; false when it was refused.
    async fn apply_change(&mut self, change: Change) -> bool {
        let Change {
            candidate,
            generation,
            widens,
            notes,
            identity,
        } = change;
        for note in notes {
            warn!(generation, note, "control document");
        }
        if let Err(reasons) = self.core.check_change(&candidate) {
            self.rejected(generation, reasons);
            return false;
        }
        let previous = self.core.config().decoys.clone();
        if let Err(e) = self.set_kernel_decoys(&candidate.decoys) {
            if widens {
                self.rejected(generation, vec![format!("nftables: {e}")]);
                return false;
            }
            // The rules in place still drop all of it: a withdrawal does not wait for them.
            error!(error = %e, generation, "nftables rules not renewed for a withdrawal");
        }
        let grace = widens.then(|| Duration::from_secs(u64::from(self.apply_grace_secs)));
        let decoys = candidate.decoys.clone();
        if self
            .core
            .apply_change(candidate, generation, grace)
            .is_err()
        {
            if let Err(e) = self.set_kernel_decoys(&previous) {
                error!(error = %e, "nftables rules could not be reverted after a refused apply");
            }
            return false;
        }
        self.owned.extend(decoys);
        self.identity_before = std::mem::replace(&mut self.identity, identity);
        // Kill switches apply to the new decoys before anything is read or claimed.
        self.enforce().await;
        self.mirror().await;
        true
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
    let controller = match &cfg.control {
        Some(c) => Some(
            Controller::new(c, cfg.clone(), key.public_key())
                .map_err(|e| RuntimeError::Config(format!("control: {e}")))?,
        ),
        None => None,
    };

    // Privileged set-up: packet sockets (CAP_NET_RAW) and nftables (CAP_NET_ADMIN).
    // Protocol 0: the socket receives nothing until it is bound, filtered, to the interface.
    let capture_fd = sys::packet_socket(0).map_err(io_err("capture socket"))?;
    if cfg.capture.recv_buffer_bytes > 0 {
        sys::set_recv_buffer(&capture_fd, cfg.capture.recv_buffer_bytes)
            .map_err(io_err("capture buffer"))?;
    }
    // Before the bind, so that no unfiltered frame is queued.
    attach_capture_filter(
        &capture_fd,
        cfg.capture.socket_filter.then_some(cfg.decoys.as_slice()),
    )
    .map_err(io_err("capture filter"))?;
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

    let kill = match &cfg.control {
        Some(c) => {
            Some(KillSwitches::new(c).map_err(|e| RuntimeError::Config(format!("control: {e}")))?)
        }
        None => None,
    };
    let urls: Vec<String> = cfg
        .control
        .iter()
        .flat_map(|c| [c.url.clone(), c.kill_url()])
        .collect();
    let control_plane = control_plane_addresses(&urls).await;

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
        controller,
        kill,
        kill_overdue: false,
        last_document: None,
        held_document: None,
        report: tokio::sync::watch::Sender::new((0, KillStatus::Missing)),
        identity: Identity {
            local_id: cfg.sensor_id.clone(),
            ..Identity::default()
        },
        identity_before: Identity::default(),
        control_plane,
        next_save: Duration::ZERO,
        apply_grace_secs: cfg.control.as_ref().map_or(0, |c| c.apply_grace_secs),
        owned: cfg.decoys.iter().copied().collect(),
    };
    sensor.links.set_nodes(&sensor.core);
    sensor.set_claims(cfg.claim.clone());
    sensor.core.start(&mut sensor.links);
    // Before the first frame is read: the stored kill list, then what was last accepted,
    // never the local file alone.
    let (now, monotonic) = (sensor.env.now(), sensor.env.monotonic());
    if let Some(kill) = &mut sensor.kill
        && let Err(e) = kill.restore(now, monotonic)
    {
        error!(error = %e, "the stored kill list cannot be used");
    }
    sensor.enforce().await;
    let host = host_addresses(&sensor.control_plane);
    let initial = sensor.controller.as_mut().map(|c| {
        c.set_host_addresses(host);
        c.initial(now)
    });
    let applied = match initial {
        None => true,
        Some(Initial::Waiting(change)) => sensor.apply_change(*change).await,
        Some(Initial::Restored(change, document)) => {
            let applied = sensor.apply_change(*change).await;
            sensor.last_document = applied.then_some(document);
            applied
        }
        Some(Initial::Withdrawn(change, error)) => {
            sensor.rejected(
                0,
                vec![format!(
                    "{error}: capturing nothing until a document arrives"
                )],
            );
            sensor.apply_change(*change).await
        }
    };
    if !applied {
        // Never the local decoys instead: nothing, until a document can be applied.
        let mut nothing = sensor.core.config().clone();
        nothing.decoys.clear();
        nothing.claim = None;
        if let Err(reasons) = sensor.core.apply_change(nothing, 0, None) {
            return Err(RuntimeError::Refused(reasons.join("; ")));
        }
        sensor.mirror().await;
    }

    #[cfg(feature = "control-pull")]
    let (mut docs, mut kills) = control_tasks(&cfg, &sensor)?;
    #[cfg(not(feature = "control-pull"))]
    let (mut docs, mut kills) = {
        if cfg.control.is_some() {
            warn!("control-plane pull configured but this build lacks the control-pull feature");
        }
        (
            mpsc::channel::<(Result<Vec<u8>, ControlError>, Vec<IpAddr>)>(1).1,
            mpsc::channel::<Result<Vec<u8>, ControlError>>(1).1,
        )
    };
    // What the kill-list pull tells the control plane.
    let report = sensor.report.clone();

    let mut sigterm = signal(SignalKind::terminate()).map_err(io_err("SIGTERM handler"))?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(io_err("SIGINT handler"))?;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cap_buf = vec![0u8; CAPTURE_BUF];
    let mut buf4 = vec![0u8; 65_536];
    let mut buf6 = vec![0u8; 65_536];
    let result: Result<(), RuntimeError> = loop {
        let wake = first_of(
            async {
                tokio::select! {
                    _ = sigterm.recv() => Wake::Stop,
                    _ = sigint.recv() => Wake::Stop,
                    Some(list) = kills.recv() => Wake::Kill(list),
                    Some((doc, control_plane)) = docs.recv() => {
                        Wake::Desired(doc, control_plane)
                    }
                }
            },
            async {
                tick.tick().await;
                Wake::Tick
            },
            async {
                tokio::select! {
                    r = recv_opt(sensor.links.tun4.as_ref(), &mut buf4) => Wake::Tunnel(false, r),
                    r = recv_opt(sensor.links.tun6.as_ref(), &mut buf6) => Wake::Tunnel(true, r),
                }
            },
            async { Wake::Capture(capture.readable().await) },
        )
        .await;
        match wake {
            Wake::Stop => break Ok(()),
            Wake::Kill(list) => sensor.on_kill_list(list).await,
            Wake::Desired(doc, control_plane) => sensor.on_desired(doc, control_plane).await,
            Wake::Tick => sensor.on_tick().await,
            Wake::Tunnel(v6, r) => {
                if let Ok((n, from)) = r {
                    let buf = if v6 { &buf6 } else { &buf4 };
                    sensor.on_tunnel(from, buf.get(..n).unwrap_or_default());
                }
            }
            Wake::Capture(g) => {
                let mut guard = match g {
                    Ok(g) => g,
                    Err(e) => {
                        break Err(RuntimeError::Io {
                            what: "capture",
                            source: e,
                        });
                    }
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
                drop(guard);
                // `AsyncFd::readable` has no part in tokio's cooperative budget: under a flood
                // this loop would never return to the runtime, and the pulls, the timers and
                // the signals would wait for its end.
                tokio::task::yield_now().await;
            }
        }
        if let Some(kill) = &sensor.kill {
            let now = (kill.generation(), kill.status(sensor.env.monotonic()));
            report.send_if_modified(|r| std::mem::replace(r, now) != now);
        }
        if let Some(decoys) = sensor.pending_filter.take()
            && let Err(e) = attach_capture_filter(capture.get_ref(), Some(&decoys))
        {
            warn!(error = %e, "capture socket filter refused; keeping the previous one");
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

/// Starts the two periodic pulls (never pushed: the sensor initiates every fetch), each on
/// its own loop: the kill list arrives when the desired state cannot.
#[cfg(feature = "control-pull")]
#[allow(clippy::type_complexity)]
fn control_tasks(
    cfg: &SensorConfig,
    sensor: &Sensor,
) -> Result<
    (
        mpsc::Receiver<(Result<Vec<u8>, ControlError>, Vec<IpAddr>)>,
        mpsc::Receiver<Result<Vec<u8>, ControlError>>,
    ),
    RuntimeError,
> {
    use crate::control::fetch::Fetcher;
    use crate::kill::{GENERATION_HEADER, STATUS_HEADER};

    let (doc_tx, docs) = mpsc::channel(1);
    let (kill_tx, kills) = mpsc::channel(1);
    let Some(c) = cfg.control.clone() else {
        return Ok((docs, kills));
    };
    let config = |e: ControlError| RuntimeError::Config(format!("control: {e}"));
    let desired = Fetcher::new(&c).map_err(config)?;
    let kill_list = Fetcher::kill_list(&c).map_err(config)?;
    let interval = Duration::from_secs(u64::from(c.interval_secs.max(1)));
    let urls = [c.url.clone(), c.kill_url()];
    tokio::spawn(async move {
        let mut t = tokio::time::interval(interval);
        loop {
            t.tick().await;
            let control_plane = control_plane_addresses(&urls).await;
            let doc = desired.fetch().await;
            if doc_tx.send((doc, control_plane)).await.is_err() {
                return;
            }
        }
    });
    let interval = Duration::from_secs(u64::from(c.kill_interval_secs.max(1)));
    let report = sensor.report.subscribe();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(interval);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            let (generation, status) = *report.borrow();
            let list = kill_list
                .fetch_with(&[
                    (GENERATION_HEADER, generation.to_string()),
                    (STATUS_HEADER, status.as_str().to_owned()),
                ])
                .await;
            if kill_tx.send(list).await.is_err() {
                return;
            }
        }
    });
    Ok((docs, kills))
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

    #[tokio::test]
    async fn control_is_served_before_a_capture_that_is_always_ready() {
        use std::future::{pending, ready};
        // A flood keeps capture ready: whatever else is ready still goes first.
        for _ in 0..1000 {
            let first = first_of(
                ready("control"),
                ready("clock"),
                ready("tunnel"),
                ready("capture"),
            );
            assert_eq!(first.await, "control");
            let next = first_of(pending(), ready("clock"), ready("tunnel"), ready("capture"));
            assert_eq!(next.await, "clock");
            let next = first_of(pending(), pending(), ready("tunnel"), ready("capture"));
            assert_eq!(next.await, "tunnel");
            let last = first_of(pending(), pending(), pending(), ready("capture"));
            assert_eq!(last.await, "capture");
        }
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
