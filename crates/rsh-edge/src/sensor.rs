//! The sensor, sans-IO: everything between "a packet was captured" and "send this datagram",
//! and between "a datagram arrived" and "inject this packet".
//!
//! The core owns the decoy set, the caps, the node selector, one [`TunnelSession`] and one
//! [`PathProbe`] per farm node, the counters and the heartbeat. It performs no I/O: the caller
//! passes captured packets and received datagrams in, and a [`SensorIo`] that performs the
//! sends. Time and randomness come from [`rsh_base::Env`].
//!
//! # No added timing signature
//!
//! When the selected node's tunnel is up, a captured packet is encrypted and handed to
//! [`SensorIo::send_datagram`] **before [`SensorCore::on_capture`] returns**; a reply is
//! handed to [`SensorIo::inject`] before [`SensorCore::on_datagram`] returns. There is no
//! batching, no timer and no queue on that path. The only queue is the per-node *pending*
//! queue used while a tunnel is (re)connecting: bounded (`pending_queue_packets`), aged
//! (`pending_max_age_ms`), **drop-oldest** on overflow. The kernel socket buffers below the
//! core are bounded too and drop the newest packet when full (counted as `tunnel_send` or
//! `inject_failed`).

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::config::SensorConfig;
use crate::decoy::DecoySet;
use crate::event::{CapScope, ConfigSource, DropReason, EdgeEvent, EdgeObserver, SensorCounters};
use crate::frame::{self, Control, Kind, Origin};
use crate::heartbeat::{HEARTBEAT_VERSION, Heartbeat};
use crate::keys::PrivateKey;
use crate::limit::{Admission, CaptureLimiter, ReplyLimiter};
use crate::packet::{PacketInfo, classify, strip_link_padding};
use crate::path::{DfMode, InsufficientAction, OuterFamily, PathProbe, PathReport, PathVerdict};
use crate::select::NodeSelector;
use crate::tunnel::{Emit, Role, SCRATCH_LEN, SessionOptions, TunnelSession, TunnelState};

/// Why an I/O operation failed (reported by the caller's [`SensorIo`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoFailure {
    /// The socket buffer is full (the packet is dropped: drop-newest).
    WouldBlock,
    /// The datagram or packet exceeds the local interface MTU (EMSGSIZE).
    TooLarge,
    /// Anything else.
    Other,
}

/// The I/O the sensor core asks for.
pub trait SensorIo {
    /// Sends one datagram to farm node `node` at `endpoint`. `df` overrides the node's
    /// steady DF mode for this datagram (path probes); `None` uses the steady mode.
    fn send_datagram(
        &mut self,
        node: usize,
        endpoint: SocketAddr,
        datagram: &[u8],
        df: Option<DfMode>,
    ) -> Result<(), IoFailure>;

    /// Puts a reply on the wire, exactly as given.
    fn inject(&mut self, packet: &[u8], info: &PacketInfo) -> Result<(), IoFailure>;

    /// Sets the steady DF mode of node `node`'s datagrams (after the path probe).
    fn set_steady_df(&mut self, _node: usize, _mode: DfMode) {}
}

/// What happened to a captured packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureOutcome {
    /// Encrypted and handed to the I/O layer (to `node`).
    Forwarded { node: usize, wrapped: bool },
    /// Held in `node`'s pending queue while its tunnel connects.
    Queued { node: usize },
    /// Not addressed to a decoy: ignored.
    NotDecoy,
    /// Dropped and counted.
    Dropped(DropReason),
}

/// Status of one farm node, for health endpoints and tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub name: String,
    pub endpoint: SocketAddr,
    pub state: TunnelState,
    pub eligible: bool,
    pub pending: usize,
    pub path: Option<PathReport>,
    pub tunnel: crate::tunnel::TunnelCounters,
}

struct Node {
    name: String,
    endpoint: SocketAddr,
    public_key: crate::keys::PublicKey,
    preshared: Option<[u8; 32]>,
    session: TunnelSession,
    probe: Option<PathProbe>,
    reported: bool,
    /// The verdict in force while a re-probe runs.
    previous: Option<PathReport>,
    /// When the current verdict was reached (for the periodic re-probe).
    verdict_at: Option<Duration>,
    pending: VecDeque<(Duration, Vec<u8>)>,
    last_heartbeat: Option<Duration>,
}

struct PendingApply {
    deadline: Duration,
    version: u64,
    previous: Box<SensorConfig>,
    previous_version: u64,
}

/// A configuration change the runtime must mirror in kernel state (nftables, claims).
#[derive(Clone, Debug)]
pub struct Rollback {
    /// The configuration now in force again.
    pub restored: SensorConfig,
}

/// The sans-IO sensor.
pub struct SensorCore {
    cfg: SensorConfig,
    version: u64,
    decoys: DecoySet,
    farm_addrs: HashSet<IpAddr>,
    selector: NodeSelector,
    nodes: Vec<Node>,
    capture: CaptureLimiter,
    replies: ReplyLimiter,
    counters: SensorCounters,
    env: Arc<dyn Env>,
    observer: Arc<dyn EdgeObserver>,
    key: PrivateKey,
    scratch: Vec<u8>,
    frame_buf: Vec<u8>,
    eligible: Vec<bool>,
    hb_seq: u64,
    offload_reported: bool,
    pending_apply: Option<PendingApply>,
    last_sweep: Duration,
}

impl std::fmt::Debug for SensorCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SensorCore")
            .field("sensor_id", &self.cfg.sensor_id)
            .field("version", &self.version)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

/// Errors creating a core.
#[derive(Debug, thiserror::Error)]
pub enum SensorError {
    #[error("invalid configuration: {}", .0.join("; "))]
    Config(Vec<String>),
    #[error("pre-shared key: {0}")]
    Key(#[from] crate::keys::KeyError),
}

fn session_options(cfg: &SensorConfig) -> SessionOptions {
    let t = &cfg.tunnel;
    SessionOptions {
        persistent_keepalive: (t.persistent_keepalive_secs > 0)
            .then_some(t.persistent_keepalive_secs),
        dead_after: Duration::from_secs(u64::from(t.dead_after_secs)),
        retry_min: Duration::from_millis(u64::from(t.retry_min_ms)),
        retry_max: Duration::from_millis(u64::from(t.retry_max_ms)),
    }
}

fn load_psk(node: &crate::config::FarmNode) -> Result<Option<[u8; 32]>, crate::keys::KeyError> {
    match &node.preshared_key_file {
        Some(p) => Ok(Some(*crate::keys::load_preshared_key(p)?)),
        None => Ok(None),
    }
}

/// Reply-side checks, borrowing the parts of the core they need.
struct ReplyCtx<'a> {
    decoys: &'a DecoySet,
    farm: &'a HashSet<IpAddr>,
    replies: &'a mut ReplyLimiter,
    counters: &'a mut SensorCounters,
    observer: &'a dyn EdgeObserver,
    now: Duration,
}

impl ReplyCtx<'_> {
    fn reply(&mut self, packet: &[u8], io: &mut dyn SensorIo) {
        let info = match classify(packet) {
            Ok(i) => i,
            Err(_) => {
                self.counters.drops.add(DropReason::ReplyUnreadable);
                return;
            }
        };
        // The sensor only ever emits packets *from* its decoy addresses: a farm (or a
        // compromised farm) cannot use it to spoof anything else.
        if !self.decoys.contains(info.src) {
            self.counters.drops.add(DropReason::BadReplySource);
            return;
        }
        if bad_reply_destination(info.dst, self.decoys, self.farm) {
            self.counters.drops.add(DropReason::BadReplyDestination);
            return;
        }
        if let Err(first) = self.replies.admit(packet.len(), self.now) {
            self.counters.drops.add(DropReason::ReplyCap);
            if first {
                self.observer
                    .on_event(&EdgeEvent::CapReached(CapScope::Reply));
            }
            return;
        }
        match io.inject(packet, &info) {
            Ok(()) => self.counters.injected += 1,
            Err(_) => self.counters.drops.add(DropReason::InjectFailed),
        }
    }
}

fn in_control_prefix(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(a) => frame::control_prefix().contains(&a),
        IpAddr::V4(_) => false,
    }
}

fn bad_reply_destination(dst: IpAddr, decoys: &DecoySet, farm: &HashSet<IpAddr>) -> bool {
    let special = match dst {
        IpAddr::V4(a) => {
            a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast()
        }
        IpAddr::V6(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast(),
    };
    special || decoys.contains(dst) || farm.contains(&dst) || in_control_prefix(dst)
}

impl SensorCore {
    /// Builds a core from a validated configuration and the sensor's private key.
    pub fn new(
        cfg: SensorConfig,
        key: PrivateKey,
        env: Arc<dyn Env>,
        observer: Arc<dyn EdgeObserver>,
    ) -> Result<Self, SensorError> {
        cfg.validate().map_err(SensorError::Config)?;
        let now = env.monotonic();
        let decoys = DecoySet::new(&cfg.decoys, cfg.max_decoys)
            .map_err(|e| SensorError::Config(vec![e.to_string()]))?;
        let names: Vec<&str> = cfg.farm_nodes.iter().map(|n| n.name.as_str()).collect();
        let selector = NodeSelector::new(cfg.selection_seed, &names);
        let opts = session_options(&cfg);
        let mut nodes = Vec::with_capacity(cfg.farm_nodes.len());
        for (i, n) in cfg.farm_nodes.iter().enumerate() {
            let preshared = load_psk(n)?;
            nodes.push(Node {
                name: n.name.clone(),
                endpoint: n.endpoint,
                public_key: n.public_key,
                preshared,
                session: TunnelSession::new(
                    Role::Initiator,
                    &key,
                    &n.public_key,
                    preshared,
                    u32::try_from(i).unwrap_or(0),
                    opts,
                ),
                probe: None,
                reported: false,
                previous: None,
                verdict_at: None,
                pending: VecDeque::new(),
                last_heartbeat: None,
            });
        }
        let eligible = vec![false; nodes.len()];
        Ok(Self {
            farm_addrs: cfg.farm_addresses(),
            capture: CaptureLimiter::new(cfg.capture_caps.clone(), now),
            replies: ReplyLimiter::new(&cfg.reply_caps, now),
            decoys,
            selector,
            nodes,
            counters: SensorCounters::default(),
            env,
            observer,
            key,
            scratch: vec![0u8; SCRATCH_LEN],
            frame_buf: Vec::with_capacity(SCRATCH_LEN),
            eligible,
            hb_seq: 0,
            offload_reported: false,
            pending_apply: None,
            last_sweep: now,
            version: 0,
            cfg,
        })
    }

    /// The configuration in force.
    pub fn config(&self) -> &SensorConfig {
        &self.cfg
    }

    /// Version of the configuration in force (0: the local file).
    pub fn config_version(&self) -> u64 {
        self.version
    }

    /// The decoy set in force.
    pub fn decoys(&self) -> &DecoySet {
        &self.decoys
    }

    /// Counters so far.
    pub fn counters(&self) -> &SensorCounters {
        &self.counters
    }

    /// Packets waiting in pending queues.
    pub fn queue_depth(&self) -> usize {
        self.nodes.iter().map(|n| n.pending.len()).sum()
    }

    /// Status of every node.
    pub fn nodes(&self) -> Vec<NodeStatus> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(i, n)| NodeStatus {
                name: n.name.clone(),
                endpoint: n.endpoint,
                state: n.session.state(),
                eligible: self.is_eligible(i),
                pending: n.pending.len(),
                path: n
                    .probe
                    .as_ref()
                    .and_then(|p| p.report().cloned())
                    .or_else(|| n.previous.clone()),
                tunnel: n.session.counters().clone(),
            })
            .collect()
    }

    /// Endpoint of node `i`.
    pub fn node_endpoint(&self, i: usize) -> Option<SocketAddr> {
        self.nodes.get(i).map(|n| n.endpoint)
    }

    /// Reports the start and connects every node.
    pub fn start(&mut self, io: &mut dyn SensorIo) {
        self.observer.on_event(&EdgeEvent::SensorStarted {
            sensor_id: self.cfg.sensor_id.clone(),
            decoys: self.decoys.len(),
            nodes: self.nodes.len(),
        });
        self.on_tick(io);
    }

    fn path_allows(&self, n: &Node) -> bool {
        let verdict = n
            .probe
            .as_ref()
            .and_then(|p| p.verdict())
            .or_else(|| n.previous.as_ref().map(|r| r.verdict));
        match verdict {
            None | Some(PathVerdict::Unfragmented | PathVerdict::Fragmented) => true,
            Some(PathVerdict::Insufficient) => {
                self.cfg.path.on_insufficient == InsufficientAction::Degrade
            }
        }
    }

    fn is_eligible(&self, i: usize) -> bool {
        self.nodes
            .get(i)
            .is_some_and(|n| n.session.state() == TunnelState::Up && self.path_allows(n))
    }

    fn drop(&mut self, reason: DropReason) -> CaptureOutcome {
        self.counters.drops.add(reason);
        CaptureOutcome::Dropped(reason)
    }

    /// Processes one captured IP packet (no link header).
    pub fn on_capture(&mut self, raw: &[u8], io: &mut dyn SensorIo) -> CaptureOutcome {
        let now = self.env.monotonic();
        self.counters.captured += 1;
        let info = match classify(raw) {
            Ok(i) => i,
            Err(_) => return self.drop(DropReason::Unreadable),
        };
        if !self.decoys.contains(info.dst) {
            self.counters.not_decoy += 1;
            return CaptureOutcome::NotDecoy;
        }
        let (bytes, stripped) =
            strip_link_padding(raw, &info, usize::from(self.cfg.capture.link_min_payload));
        if stripped {
            self.counters.link_padding_stripped += 1;
        }
        let max_inner = self.cfg.max_inner();
        if bytes.len() > max_inner {
            if !self.offload_reported {
                self.offload_reported = true;
                self.observer.on_event(&EdgeEvent::OffloadSuspected {
                    captured_len: bytes.len(),
                    limit: max_inner,
                });
            }
            return self.drop(DropReason::Oversize);
        }
        if self.decoys.contains(info.src)
            || self.farm_addrs.contains(&info.src)
            || in_control_prefix(info.src)
        {
            return self.drop(DropReason::SpoofedSource);
        }
        match self.capture.admit(info.src, now) {
            Admission::Admit => {}
            Admission::SourceCap { first } => {
                if first {
                    self.observer
                        .on_event(&EdgeEvent::CapReached(CapScope::Source {
                            source: info.src,
                        }));
                }
                return self.drop(DropReason::SourceCap);
            }
            Admission::SourceBlocked => return self.drop(DropReason::SourceBlocked),
            Admission::GlobalCap { first } => {
                if first {
                    self.observer
                        .on_event(&EdgeEvent::CapReached(CapScope::Global));
                }
                return self.drop(DropReason::GlobalCap);
            }
        }
        if !info.anomalies.is_empty() {
            self.counters.anomalous += 1;
        }
        if info.fragment.is_some() {
            self.counters.fragments += 1;
        }
        let wrapped = match frame::frame_packet(Origin::Sensor, bytes, &mut self.frame_buf) {
            Ok(w) => w,
            Err(_) => return self.drop(DropReason::Oversize),
        };

        // `self.eligible` is refreshed after every state or verdict change (end of
        // `on_datagram` and `on_tick`), so the per-packet path allocates nothing.
        let eligible = &self.eligible;
        if let Some(node) = self
            .selector
            .select(info.src, |i| eligible.get(i).copied().unwrap_or(false))
        {
            return match self.send_framed(node, io) {
                Ok(()) => {
                    self.counters.forwarded += 1;
                    if wrapped {
                        self.counters.forwarded_wrapped += 1;
                    }
                    CaptureOutcome::Forwarded { node, wrapped }
                }
                Err(reason) => self.drop(reason),
            };
        }
        // No tunnel up: hold the packet for the preferred node among those still usable.
        let usable: Vec<bool> = self.nodes.iter().map(|n| self.path_allows(n)).collect();
        let Some(node) = self
            .selector
            .select(info.src, |i| usable.get(i).copied().unwrap_or(false))
        else {
            return self.drop(DropReason::NoNode);
        };
        let cap = self.cfg.tunnel.pending_queue_packets;
        if cap == 0 {
            return self.drop(DropReason::NoNode);
        }
        let mut overflowed = false;
        if let Some(n) = self.nodes.get_mut(node) {
            if n.pending.len() >= cap {
                n.pending.pop_front();
                overflowed = true;
            }
            n.pending.push_back((now, self.frame_buf.clone()));
        }
        if overflowed {
            self.counters.drops.add(DropReason::PendingOverflow);
        }
        CaptureOutcome::Queued { node }
    }

    /// Encrypts `self.frame_buf` for `node` and sends it.
    fn send_framed(&mut self, node: usize, io: &mut dyn SensorIo) -> Result<(), DropReason> {
        let Some(n) = self.nodes.get_mut(node) else {
            return Err(DropReason::NoNode);
        };
        let endpoint = n.endpoint;
        let mut failed = false;
        let r = n
            .session
            .encapsulate(&self.frame_buf, &mut self.scratch, &mut |e| {
                if let Emit::Network(d) = e
                    && io.send_datagram(node, endpoint, d, None).is_err()
                {
                    failed = true;
                }
            });
        if r.is_err() || failed {
            Err(DropReason::TunnelSend)
        } else {
            Ok(())
        }
    }

    /// Processes one datagram received from farm node `node`.
    pub fn on_datagram(
        &mut self,
        node: usize,
        from: SocketAddr,
        datagram: &[u8],
        io: &mut dyn SensorIo,
    ) {
        let now = self.env.monotonic();
        let Some(n) = self.nodes.get_mut(node) else {
            return;
        };
        if from != n.endpoint {
            // A sensor accepts nothing from anybody but its configured nodes.
            self.counters.drops.add(DropReason::TunnelAuth);
            return;
        }
        let endpoint = n.endpoint;
        let Node { session, probe, .. } = n;
        let mut ctx = ReplyCtx {
            decoys: &self.decoys,
            farm: &self.farm_addrs,
            replies: &mut self.replies,
            counters: &mut self.counters,
            observer: &*self.observer,
            now,
        };
        let r = session.decapsulate(now, datagram, &mut self.scratch, &mut |e| match e {
            Emit::Network(d) => {
                let _ = io.send_datagram(node, endpoint, d, None);
            }
            Emit::Packet(p) => match frame::decode(p, Origin::Hub) {
                None => ctx.reply(p, io),
                Some(Control::Wrapped(raw)) => ctx.reply(raw, io),
                Some(Control::ProbeReply {
                    id,
                    received_len,
                    total_len,
                }) => {
                    if let Some(pr) = probe.as_mut() {
                        pr.on_reply(id, usize::from(received_len), total_len);
                    }
                }
                Some(Control::HeartbeatAck { .. }) => {}
                Some(_) => ctx.counters.drops.add(DropReason::UnexpectedControl),
            },
        });
        if !r.authenticated && r.packets == 0 {
            let c = session.counters();
            // Unauthenticated garbage is counted once here (the session also counts details).
            if c.unexpected_handshakes > 0 && crate::tunnel::is_handshake_initiation(datagram) {
                self.counters.drops.add(DropReason::UnexpectedHandshake);
            } else {
                self.counters.drops.add(DropReason::TunnelAuth);
            }
        }
        if let Some(state) = r.changed {
            self.on_state_change(node, state, io);
        }
        self.report_probe(node, io);
        self.check_eligibility();
    }

    fn on_state_change(&mut self, node: usize, state: TunnelState, io: &mut dyn SensorIo) {
        let now = self.env.monotonic();
        let Some(n) = self.nodes.get_mut(node) else {
            return;
        };
        match state {
            TunnelState::Up => {
                self.observer.on_event(&EdgeEvent::TunnelUp {
                    node: n.name.clone(),
                    endpoint: n.endpoint,
                });
                if n.probe.is_none() {
                    let first_id = u32::from_le_bytes(rsh_base::random_array::<4>(&*self.env));
                    n.probe = Some(PathProbe::new(
                        &n.name,
                        self.cfg.path.clone(),
                        OuterFamily::of(&n.endpoint),
                        first_id,
                    ));
                }
                self.flush_pending(node, now, io);
            }
            TunnelState::Down => self.observer.on_event(&EdgeEvent::TunnelDown {
                node: n.name.clone(),
                reason: "no authenticated traffic or session expired".to_owned(),
            }),
            TunnelState::Idle | TunnelState::Handshaking => {}
        }
    }

    fn flush_pending(&mut self, node: usize, now: Duration, io: &mut dyn SensorIo) {
        let max_age = Duration::from_millis(u64::from(self.cfg.tunnel.pending_max_age_ms));
        let Some(n) = self.nodes.get_mut(node) else {
            return;
        };
        let queued: Vec<(Duration, Vec<u8>)> = n.pending.drain(..).collect();
        for (at, framed) in queued {
            if now.saturating_sub(at) > max_age {
                self.counters.drops.add(DropReason::Stale);
                continue;
            }
            self.frame_buf.clear();
            self.frame_buf.extend_from_slice(&framed);
            match self.send_framed(node, io) {
                Ok(()) => self.counters.forwarded += 1,
                Err(r) => self.counters.drops.add(r),
            }
        }
    }

    fn check_eligibility(&mut self) {
        let now: Vec<bool> = (0..self.nodes.len()).map(|i| self.is_eligible(i)).collect();
        if now != self.eligible {
            self.eligible = now;
            let names = self
                .eligible
                .iter()
                .enumerate()
                .filter(|(_, e)| **e)
                .filter_map(|(i, _)| self.selector.name(i).map(str::to_owned))
                .collect();
            self.observer
                .on_event(&EdgeEvent::NodeChange { eligible: names });
        }
    }

    /// Drives timers: tunnel timers, reconnection, path probes, pending-queue ageing,
    /// heartbeats, cap-table sweeping, post-apply health. Call every 100–250 ms.
    /// Returns a [`Rollback`] when an applied configuration was reverted.
    pub fn on_tick(&mut self, io: &mut dyn SensorIo) -> Option<Rollback> {
        let now = self.env.monotonic();
        let jitter = u16::from_le_bytes(rsh_base::random_array::<2>(&*self.env)) % 1001;
        for i in 0..self.nodes.len() {
            let changed = {
                let Some(n) = self.nodes.get_mut(i) else {
                    continue;
                };
                let endpoint = n.endpoint;
                n.session.tick(now, jitter, &mut self.scratch, &mut |e| {
                    if let Emit::Network(d) = e {
                        let _ = io.send_datagram(i, endpoint, d, None);
                    }
                })
            };
            if let Some(s) = changed {
                self.on_state_change(i, s, io);
            }
            self.tick_probe(i, now, io);
            self.age_pending(i, now);
            self.tick_heartbeat(i, now, io);
        }
        if now.saturating_sub(self.last_sweep) >= Duration::from_secs(10) {
            self.capture.sweep(now);
            self.last_sweep = now;
        }
        self.check_eligibility();
        self.check_apply(now)
    }

    fn tick_probe(&mut self, i: usize, now: Duration, io: &mut dyn SensorIo) {
        let interval = self.cfg.path.reprobe_interval_s;
        let assumed = self.cfg.path.assume.is_some();
        let Some(n) = self.nodes.get_mut(i) else {
            return;
        };
        if n.session.state() != TunnelState::Up {
            return;
        }
        let due = interval != 0
            && !assumed
            && n.reported
            && n.verdict_at.is_some_and(|at| {
                now.saturating_sub(at) >= Duration::from_secs(u64::from(interval))
            });
        if due {
            // Start over; the verdict reached last time stays in force until the new one.
            let first_id = u32::from_le_bytes(rsh_base::random_array::<4>(&*self.env));
            n.previous = n.probe.as_ref().and_then(|p| p.report().cloned());
            n.probe = Some(PathProbe::new(
                &n.name,
                self.cfg.path.clone(),
                OuterFamily::of(&n.endpoint),
                first_id,
            ));
            n.reported = false;
            n.verdict_at = None;
        }
        let Some(probe) = n.probe.as_mut() else {
            return;
        };
        if let Some(ps) = probe.poll(now) {
            let len_field = u16::try_from(ps.inner_len).unwrap_or(u16::MAX);
            if frame::encode_probe(
                Origin::Sensor,
                Kind::ProbeRequest,
                ps.id,
                len_field,
                ps.inner_len,
                &mut self.frame_buf,
            )
            .is_ok()
            {
                let endpoint = n.endpoint;
                let mut too_large = false;
                let _ = n
                    .session
                    .encapsulate(&self.frame_buf, &mut self.scratch, &mut |e| {
                        if let Emit::Network(d) = e
                            && io.send_datagram(i, endpoint, d, Some(ps.df))
                                == Err(IoFailure::TooLarge)
                        {
                            too_large = true;
                        }
                    });
                if too_large {
                    probe.on_send_too_large(ps.id);
                }
            }
        }
        self.report_probe(i, io);
    }

    /// Applies and reports the probe verdict once it exists (from a tick or a reply).
    fn report_probe(&mut self, i: usize, io: &mut dyn SensorIo) {
        let Some(n) = self.nodes.get_mut(i) else {
            return;
        };
        if n.reported {
            return;
        }
        if let Some(report) = n.probe.as_ref().and_then(|p| p.report()).cloned() {
            n.reported = true;
            n.verdict_at = Some(self.env.monotonic());
            n.previous = None;
            io.set_steady_df(i, report.verdict.df_mode());
            self.observer.on_event(&EdgeEvent::PathReport(report));
        }
    }

    fn age_pending(&mut self, i: usize, now: Duration) {
        let max_age = Duration::from_millis(u64::from(self.cfg.tunnel.pending_max_age_ms));
        let Some(n) = self.nodes.get_mut(i) else {
            return;
        };
        while n
            .pending
            .front()
            .is_some_and(|(at, _)| now.saturating_sub(*at) > max_age)
        {
            n.pending.pop_front();
            self.counters.drops.add(DropReason::Stale);
        }
    }

    fn tick_heartbeat(&mut self, i: usize, now: Duration, io: &mut dyn SensorIo) {
        let interval = Duration::from_secs(u64::from(self.cfg.heartbeat.interval_secs));
        let depth = u32::try_from(self.queue_depth()).unwrap_or(u32::MAX);
        let Some(n) = self.nodes.get_mut(i) else {
            return;
        };
        if n.session.state() != TunnelState::Up
            || n.last_heartbeat
                .is_some_and(|t| now.saturating_sub(t) < interval)
        {
            return;
        }
        n.last_heartbeat = Some(now);
        self.hb_seq += 1;
        let hb = Heartbeat {
            v: HEARTBEAT_VERSION,
            seq: self.hb_seq,
            clock_unix_ms: self
                .env
                .now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0),
            uptime_ms: u64::try_from(now.as_millis()).unwrap_or(u64::MAX),
            tunnel: n.session.state(),
            captured: self.counters.captured,
            forwarded: self.counters.forwarded,
            injected: self.counters.injected,
            drops: self.counters.drops.clone(),
            queue_depth: depth,
        };
        if frame::encode(
            Origin::Sensor,
            Kind::Heartbeat,
            &hb.encode(),
            &mut self.frame_buf,
        )
        .is_ok()
            && self.send_framed(i, io).is_ok()
        {
            self.counters.heartbeats += 1;
        }
    }

    /// Validates `candidate` and builds what it needs, without changing anything.
    pub fn check(&self, candidate: &SensorConfig) -> Result<(), Vec<String>> {
        candidate.validate()?;
        if candidate.private_key_file != self.cfg.private_key_file {
            return Err(vec![
                "private_key_file cannot change at run time".to_owned(),
            ]);
        }
        if candidate.capture.interface != self.cfg.capture.interface {
            return Err(vec![
                "capture.interface cannot change at run time".to_owned(),
            ]);
        }
        for n in &candidate.farm_nodes {
            if let Err(e) = load_psk(n) {
                return Err(vec![format!("farm node {}: {e}", n.name)]);
            }
        }
        Ok(())
    }

    /// Applies `candidate` atomically: either everything changes or nothing does. Nodes whose
    /// name, endpoint and keys are unchanged keep their tunnel (no reconnection). With
    /// `grace`, the change is reverted unless a node is up within that time.
    pub fn apply(
        &mut self,
        candidate: SensorConfig,
        version: u64,
        source: ConfigSource,
        grace: Option<Duration>,
    ) -> Result<(), Vec<String>> {
        if let Err(reasons) = self.check(&candidate) {
            self.observer.on_event(&EdgeEvent::ConfigRejected {
                version,
                source,
                reasons: reasons.clone(),
            });
            return Err(reasons);
        }
        let previous = self.cfg.clone();
        let previous_version = self.version;
        if let Err(reasons) = self.install(candidate) {
            self.observer.on_event(&EdgeEvent::ConfigRejected {
                version,
                source,
                reasons: reasons.clone(),
            });
            return Err(reasons);
        }
        self.version = version;
        self.check_eligibility();
        self.observer
            .on_event(&EdgeEvent::ConfigApplied { version, source });
        self.pending_apply = grace.map(|g| PendingApply {
            deadline: self.env.monotonic().saturating_add(g),
            version,
            previous: Box::new(previous),
            previous_version,
        });
        Ok(())
    }

    fn install(&mut self, cfg: SensorConfig) -> Result<(), Vec<String>> {
        let now = self.env.monotonic();
        let decoys = DecoySet::new(&cfg.decoys, cfg.max_decoys).map_err(|e| vec![e.to_string()])?;
        let names: Vec<&str> = cfg.farm_nodes.iter().map(|n| n.name.as_str()).collect();
        let selector = NodeSelector::new(cfg.selection_seed, &names);
        let opts = session_options(&cfg);
        let mut old: Vec<Option<Node>> = self.nodes.drain(..).map(Some).collect();
        let mut nodes = Vec::with_capacity(cfg.farm_nodes.len());
        for (i, fnode) in cfg.farm_nodes.iter().enumerate() {
            let preshared = load_psk(fnode).map_err(|e| vec![e.to_string()])?;
            let reuse = old.iter_mut().find_map(|slot| {
                let keep = slot.as_ref().is_some_and(|n| {
                    n.name == fnode.name
                        && n.endpoint == fnode.endpoint
                        && n.public_key == fnode.public_key
                        && n.preshared == preshared
                });
                if keep { slot.take() } else { None }
            });
            nodes.push(match reuse {
                Some(n) => n,
                None => Node {
                    name: fnode.name.clone(),
                    endpoint: fnode.endpoint,
                    public_key: fnode.public_key,
                    preshared,
                    session: TunnelSession::new(
                        Role::Initiator,
                        &self.key,
                        &fnode.public_key,
                        preshared,
                        u32::try_from(i).unwrap_or(0),
                        opts,
                    ),
                    probe: None,
                    reported: false,
                    previous: None,
                    verdict_at: None,
                    pending: VecDeque::new(),
                    last_heartbeat: None,
                },
            });
        }
        if cfg.capture_caps != self.cfg.capture_caps {
            self.capture = CaptureLimiter::new(cfg.capture_caps.clone(), now);
        }
        if cfg.reply_caps != self.cfg.reply_caps {
            self.replies = ReplyLimiter::new(&cfg.reply_caps, now);
        }
        self.eligible = vec![false; nodes.len()];
        self.nodes = nodes;
        self.decoys = decoys;
        self.selector = selector;
        self.farm_addrs = cfg.farm_addresses();
        self.cfg = cfg;
        Ok(())
    }

    fn check_apply(&mut self, now: Duration) -> Option<Rollback> {
        let pending = self.pending_apply.as_ref()?;
        if self
            .nodes
            .iter()
            .any(|n| n.session.state() == TunnelState::Up)
        {
            self.pending_apply = None;
            return None;
        }
        if now < pending.deadline {
            return None;
        }
        let pending = self.pending_apply.take()?;
        let failed = pending.version;
        if self.install(*pending.previous).is_err() {
            return None;
        }
        self.version = pending.previous_version;
        self.observer.on_event(&EdgeEvent::ConfigRolledBack {
            version: failed,
            restored: pending.previous_version,
            reason: "no farm node came up within the grace period".to_owned(),
        });
        Some(Rollback {
            restored: self.cfg.clone(),
        })
    }

    /// Forces a fresh handshake on every node with a tunnel up (rekey on demand).
    pub fn rekey_all(&mut self, io: &mut dyn SensorIo) {
        for (i, n) in self.nodes.iter_mut().enumerate() {
            let endpoint = n.endpoint;
            n.session.connect(true, &mut self.scratch, &mut |e| {
                if let Emit::Network(d) = e {
                    let _ = io.send_datagram(i, endpoint, d, None);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::CollectingObserver;
    use crate::keys::PublicKey;
    use crate::packet::testpkt::v4;

    #[derive(Default)]
    struct Rec {
        sent: Vec<(usize, Vec<u8>, Option<DfMode>)>,
        injected: Vec<Vec<u8>>,
    }

    impl SensorIo for Rec {
        fn send_datagram(
            &mut self,
            node: usize,
            _endpoint: SocketAddr,
            d: &[u8],
            df: Option<DfMode>,
        ) -> Result<(), IoFailure> {
            self.sent.push((node, d.to_vec(), df));
            Ok(())
        }
        fn inject(&mut self, p: &[u8], _info: &PacketInfo) -> Result<(), IoFailure> {
            self.injected.push(p.to_vec());
            Ok(())
        }
    }

    fn core() -> (SensorCore, Arc<CollectingObserver>, Arc<rsh_base::TestEnv>) {
        let env = Arc::new(rsh_base::TestEnv::default());
        let obs = Arc::new(CollectingObserver::default());
        let key = PrivateKey::generate(&*env);
        let cfg = crate::config::tests::sample(PublicKey([9u8; 32]));
        let c = SensorCore::new(cfg, key, env.clone(), obs.clone()).expect("core");
        (c, obs, env)
    }

    #[test]
    fn capture_rules_without_a_tunnel() {
        let (mut c, _obs, _env) = core();
        let mut io = Rec::default();
        c.start(&mut io);
        // The first tick sent a handshake initiation.
        assert_eq!(io.sent.len(), 1);
        let to_decoy = v4(
            [203, 0, 113, 9],
            [198, 51, 100, 20],
            6,
            64,
            1,
            0,
            &[0u8; 20],
        );
        assert_eq!(
            c.on_capture(&to_decoy, &mut io),
            CaptureOutcome::Queued { node: 0 }
        );
        let elsewhere = v4(
            [203, 0, 113, 9],
            [198, 51, 100, 21],
            6,
            64,
            1,
            0,
            &[0u8; 20],
        );
        assert_eq!(c.on_capture(&elsewhere, &mut io), CaptureOutcome::NotDecoy);
        let spoofed = v4(
            [198, 51, 100, 20],
            [198, 51, 100, 20],
            6,
            64,
            1,
            0,
            &[0u8; 20],
        );
        assert_eq!(
            c.on_capture(&spoofed, &mut io),
            CaptureOutcome::Dropped(DropReason::SpoofedSource)
        );
        let from_farm = v4([192, 0, 2, 10], [198, 51, 100, 20], 6, 64, 1, 0, &[0u8; 20]);
        assert_eq!(
            c.on_capture(&from_farm, &mut io),
            CaptureOutcome::Dropped(DropReason::SpoofedSource)
        );
        assert_eq!(
            c.on_capture(&[0x45, 0, 0], &mut io),
            CaptureOutcome::Dropped(DropReason::Unreadable)
        );
        let big = v4(
            [203, 0, 113, 9],
            [198, 51, 100, 20],
            17,
            64,
            1,
            0,
            &vec![0u8; 3000],
        );
        assert_eq!(
            c.on_capture(&big, &mut io),
            CaptureOutcome::Dropped(DropReason::Oversize)
        );
        assert_eq!(c.queue_depth(), 1);
        assert_eq!(c.counters().drops.get(DropReason::SpoofedSource), 2);
    }

    #[test]
    fn pending_queue_is_bounded_drop_oldest_and_aged() {
        let (mut c, _obs, env) = core();
        let mut io = Rec::default();
        c.start(&mut io);
        let cap = c.config().tunnel.pending_queue_packets;
        for i in 0..(cap + 10) {
            let p = v4(
                [203, 0, 113, 9],
                [198, 51, 100, 20],
                17,
                64,
                i as u16,
                0,
                &[0u8; 8],
            );
            let _ = c.on_capture(&p, &mut io);
        }
        assert_eq!(c.queue_depth(), cap);
        assert_eq!(c.counters().drops.get(DropReason::PendingOverflow), 10);
        env.advance(Duration::from_secs(2));
        c.on_tick(&mut io);
        assert_eq!(c.queue_depth(), 0);
        assert_eq!(c.counters().drops.get(DropReason::Stale), cap as u64);
    }

    #[test]
    fn reply_destination_rules() {
        let decoys = DecoySet::new(&["198.51.100.20/32".parse().expect("net")], 4).expect("set");
        let farm: HashSet<IpAddr> = ["192.0.2.10".parse().expect("ip")].into_iter().collect();
        for (dst, bad) in [
            ("203.0.113.9", false),
            ("198.51.100.20", true),
            ("192.0.2.10", true),
            ("255.255.255.255", true),
            ("224.0.0.1", true),
            ("127.0.0.1", true),
            ("100::1", true),
            ("ff02::1", true),
            ("2001:db8::9", false),
        ] {
            let ip: IpAddr = dst.parse().expect("ip");
            assert_eq!(bad_reply_destination(ip, &decoys, &farm), bad, "{dst}");
        }
    }
}
