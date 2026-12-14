//! The sans-IO stack: packets in, packets and events out, timers polled.
//!
//! ```text
//!   handle_packet(now, bytes) ─┐
//!   poll(now) ─────────────────┼─▶ Actions { transmit, events, app, next_poll }
//!   app ops (accept, recv,     │
//!   send, close, connect…) ────┘   (their packets come out of the next poll)
//! ```
//!
//! Time is a monotonic [`Duration`] supplied by the caller (normally
//! [`rsh_base::Env::monotonic`]); randomness comes from the [`rsh_base::Env`] given to
//! [`Stack::new`].

pub mod conn;
mod reasm;
mod reply;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rsh_base::{Env, Transport};

pub use conn::{ConnError, ConnStatus, TcpState};

use conn::{Conn, Ctx, Outcome, SegIn, seq_gt};
use reply::{ClassIp, ReqMeta};

use crate::events::{
    Anomaly, AnomalyKind, ClientSyn, ClosedSummary, ConnId, ConnSummary, IcmpSeen, IpSeen,
    LimitKind, LimitReached, NetEvent, TcpProbeSeen, UdpSeen,
};
use crate::generators::{IpIdGen, IsnGen, RateLimiter, Rng, TsClock};
use crate::limits::StackLimits;
use crate::persona::{
    HexBytes, MalformedPolicy, NetPersona, PersonaError, ProbeClass, ProbeReply, ReplyClass,
    SynView, TcpReply, UdpClosedReply,
};
use crate::surface::{FilteredReply, HostConfig, PortState, Surface};
use crate::wire::tcp::{self, ParsedOptions, TcpFlags, TcpSegment};
use crate::wire::{icmp, ipv4, ipv6, udp};

/// Everything a call produced.
#[derive(Debug, Default)]
pub struct Actions {
    /// IP packets to send, in order.
    pub transmit: Vec<Bytes>,
    /// Telemetry.
    pub events: Vec<NetEvent>,
    /// Notifications for the application side.
    pub app: Vec<AppEvent>,
    /// When [`Stack::poll`] must next be called (monotonic), if ever.
    pub next_poll: Option<Duration>,
}

/// A notification for the application side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppEvent {
    /// A connection is waiting in the accept queue of `local`.
    Incoming {
        /// Listening address and port.
        local: SocketAddr,
    },
    /// Something changed on an attached connection (data, space, established, closed).
    Conn(ConnId),
    /// A datagram arrived on an open UDP port.
    Datagram(Datagram),
}

/// A UDP datagram for the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Decoy address and port.
    pub local: SocketAddr,
    /// Sender.
    pub remote: SocketAddr,
    /// Payload.
    pub payload: Bytes,
}

/// A connection taken from an accept queue.
#[derive(Clone, Debug)]
pub struct Accepted {
    /// Connection identifier.
    pub conn: ConnId,
    /// Local end.
    pub local: SocketAddr,
    /// Remote end.
    pub remote: SocketAddr,
    /// The SYN that opened it.
    pub client_syn: Option<Arc<ClientSyn>>,
}

/// Configuration of a stack.
#[derive(Clone, Debug)]
pub struct StackConfig {
    /// Decoy addresses served.
    pub hosts: Vec<HostConfig>,
    /// Resource limits.
    pub limits: StackLimits,
}

/// Why a stack could not be built.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StackError {
    /// A persona failed validation.
    #[error(transparent)]
    Persona(#[from] PersonaError),
    /// The same address appears twice.
    #[error("address {0} configured twice")]
    DuplicateHost(IpAddr),
    /// IPv6 decoy addresses are not served yet.
    #[error("IPv6 address {0}: IPv6 is not served yet")]
    Ipv6NotSupported(IpAddr),
}

pub(crate) struct Host {
    pub addr: IpAddr,
    pub persona: Arc<NetPersona>,
    pub surface: Surface,
    pub gens: Vec<IpIdGen>,
    pub gen_index: HashMap<String, usize>,
    pub class_ip: Vec<ClassIp>,
    pub isn: IsnGen,
    pub ts: TsClock,
    pub echo_rl: Option<RateLimiter>,
    pub unreach_rl: Option<RateLimiter>,
}

impl Host {
    fn new(cfg: &HostConfig, limits: &StackLimits, rng: &mut Rng) -> Result<Host, StackError> {
        let p = &cfg.persona;
        p.validate()?;
        let mut gens = Vec::new();
        let mut gen_index = HashMap::new();
        for (name, mode) in &p.ip.ip_id_generators {
            gen_index.insert(name.clone(), gens.len());
            gens.push(IpIdGen::new(mode, rng));
        }
        let default_gen = gen_index.get(&p.ip.ip_id).copied().unwrap_or(0);
        let class_ip = ReplyClass::ALL
            .iter()
            .map(|class| {
                let o = p.ip.per_class.get(class);
                ClassIp {
                    ttl: o.and_then(|o| o.ttl).unwrap_or(p.ip.ttl),
                    df: o.and_then(|o| o.df).unwrap_or(p.ip.df),
                    tos: o.and_then(|o| o.tos).unwrap_or(p.ip.tos),
                    id_gen: o
                        .and_then(|o| o.ip_id.as_ref())
                        .and_then(|n| gen_index.get(n).copied())
                        .unwrap_or(default_gen),
                }
            })
            .collect();
        Ok(Host {
            addr: cfg.address,
            persona: p.clone(),
            surface: cfg.surface.clone(),
            gens,
            gen_index,
            class_ip,
            isn: IsnGen::new(&p.tcp.isn, rng),
            ts: TsClock::new(&p.tcp.timestamps, cfg.uptime_at_origin, rng),
            echo_rl: p
                .icmp
                .echo
                .rate_limit
                .map(|r| RateLimiter::new(r, limits.rate_limit_buckets, rng)),
            unreach_rl: p
                .icmp
                .unreachable
                .rate_limit
                .map(|r| RateLimiter::new(r, limits.rate_limit_buckets, rng)),
        })
    }
}

pub(crate) struct Output {
    pub transmit: Vec<Bytes>,
    pub events: Vec<NetEvent>,
    pub app: Vec<AppEvent>,
    pub dropped_events: u64,
    pub transmit_limited: bool,
    pub max_events: usize,
    pub max_transmit: usize,
}

#[derive(Default)]
struct Listener {
    queue: VecDeque<ConnId>,
    half_open: usize,
}

#[derive(Default)]
struct SourceCount {
    conns: usize,
    half_open: usize,
}

/// IP-level facts of a received packet.
struct IpMeta<'a> {
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    tos: u8,
    df: bool,
    id: u16,
    total_length: u16,
    options: &'a [u8],
    raw_header: &'a [u8],
    packet: &'a [u8],
}

impl IpMeta<'_> {
    fn seen(&self) -> IpSeen {
        IpSeen {
            version: 4,
            ttl: self.ttl,
            tos: self.tos,
            df: self.df,
            id: self.id,
            total_length: self.total_length,
            options: HexBytes(self.options.to_vec()),
        }
    }

    fn req(&self) -> ReqMeta {
        ReqMeta {
            df: self.df,
            tos: self.tos,
            id: Some(self.id),
        }
    }
}

/// A userspace TCP/IP stack serving one or more decoy addresses, each with its persona.
pub struct Stack {
    hosts: HashMap<IpAddr, Host>,
    limits: StackLimits,
    rng: Rng,
    wall_at_origin: SystemTime,
    conns: HashMap<ConnId, Conn>,
    by_tuple: HashMap<(SocketAddr, SocketAddr), ConnId>,
    next_id: ConnId,
    timers: BTreeSet<(Duration, ConnId)>,
    listeners: HashMap<SocketAddr, Listener>,
    sources: HashMap<IpAddr, SourceCount>,
    half_open: usize,
    time_wait: VecDeque<ConnId>,
    time_wait_count: usize,
    buffered: usize,
    pending: Vec<ConnId>,
    out: Output,
    last_now: Duration,
}

impl Stack {
    /// Builds a stack. Every persona is validated.
    pub fn new(config: StackConfig, env: Arc<dyn Env>) -> Result<Stack, StackError> {
        let wall_at_origin = env.now().checked_sub(env.monotonic()).unwrap_or(UNIX_EPOCH);
        let mut rng = Rng::new(env);
        let mut hosts = HashMap::new();
        for h in &config.hosts {
            if h.address.is_ipv6() {
                return Err(StackError::Ipv6NotSupported(h.address));
            }
            if hosts.contains_key(&h.address) {
                return Err(StackError::DuplicateHost(h.address));
            }
            hosts.insert(h.address, Host::new(h, &config.limits, &mut rng)?);
        }
        let out = Output {
            transmit: Vec::new(),
            events: Vec::new(),
            app: Vec::new(),
            dropped_events: 0,
            transmit_limited: false,
            max_events: config.limits.max_events_per_call.max(1),
            max_transmit: config.limits.max_transmit_per_call.max(1),
        };
        Ok(Stack {
            hosts,
            limits: config.limits,
            rng,
            wall_at_origin,
            conns: HashMap::new(),
            by_tuple: HashMap::new(),
            next_id: 1,
            timers: BTreeSet::new(),
            listeners: HashMap::new(),
            sources: HashMap::new(),
            half_open: 0,
            time_wait: VecDeque::new(),
            time_wait_count: 0,
            buffered: 0,
            pending: Vec::new(),
            out,
            last_now: Duration::ZERO,
        })
    }

    // -----------------------------------------------------------------------------------------
    // Inspection
    // -----------------------------------------------------------------------------------------

    /// Decoy addresses served.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.hosts.keys().copied().collect()
    }

    /// Persona of `addr`.
    pub fn persona(&self, addr: IpAddr) -> Option<&Arc<NetPersona>> {
        self.hosts.get(&addr).map(|h| &h.persona)
    }

    /// State of a port on a decoy address.
    pub fn port_state(&self, addr: IpAddr, transport: Transport, port: u16) -> Option<PortState> {
        let h = self.hosts.get(&addr)?;
        Some(match transport {
            Transport::Tcp => h.surface.tcp.state(port),
            Transport::Udp => h.surface.udp.state(port),
        })
    }

    /// Connections in any state.
    pub fn connection_count(&self) -> usize {
        self.conns.len()
    }

    /// Half-open connections.
    pub fn half_open_count(&self) -> usize {
        self.half_open
    }

    /// Bytes held in connection buffers.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Application-visible status of a connection.
    pub fn status(&self, id: ConnId) -> Option<ConnStatus> {
        self.conns.get(&id).map(Conn::status)
    }

    /// The SYN that opened a passive connection.
    pub fn client_syn(&self, id: ConnId) -> Option<Arc<ClientSyn>> {
        self.conns.get(&id).and_then(|c| c.client_syn.clone())
    }

    /// When [`Stack::poll`] must next be called.
    pub fn next_poll(&self) -> Option<Duration> {
        if !self.pending.is_empty() {
            return Some(self.last_now);
        }
        self.timers.first().map(|(d, _)| *d)
    }

    // -----------------------------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------------------------

    /// Processes one received IP packet.
    pub fn handle_packet(&mut self, now: Duration, packet: &[u8]) -> Actions {
        self.advance(now);
        self.dispatch(now, packet);
        self.run_pending(now);
        self.take_actions()
    }

    /// Runs expired timers and pending application output.
    pub fn poll(&mut self, now: Duration) -> Actions {
        self.advance(now);
        self.run_pending(now);
        let due: Vec<ConnId> = self
            .timers
            .iter()
            .take_while(|(d, _)| *d <= now)
            .map(|(_, id)| *id)
            .collect();
        for id in due {
            self.with_conn(id, now, |c, ctx| c.on_timer(ctx));
        }
        self.take_actions()
    }

    fn advance(&mut self, now: Duration) {
        if now > self.last_now {
            self.last_now = now;
        }
    }

    fn take_actions(&mut self) -> Actions {
        if self.out.dropped_events > 0 {
            let count = self.out.dropped_events;
            self.out.dropped_events = 0;
            self.out.events.push(NetEvent::EventsDropped { count });
        }
        self.out.transmit_limited = false;
        Actions {
            transmit: std::mem::take(&mut self.out.transmit),
            events: std::mem::take(&mut self.out.events),
            app: std::mem::take(&mut self.out.app),
            next_poll: self.next_poll(),
        }
    }

    fn run_pending(&mut self, now: Duration) {
        let pending = std::mem::take(&mut self.pending);
        for id in pending {
            if let Some(c) = self.conns.get_mut(&id) {
                c.pending = false;
            }
            self.with_conn(id, now, |c, ctx| c.output(ctx));
        }
    }

    fn anomaly(&mut self, peer: Option<IpAddr>, local: Option<IpAddr>, kind: AnomalyKind) {
        self.out
            .event(NetEvent::Anomaly(Anomaly { peer, local, kind }));
    }

    fn limit(&mut self, kind: LimitKind, peer: Option<IpAddr>) {
        self.out.event(NetEvent::Limit(LimitReached { kind, peer }));
    }

    // -----------------------------------------------------------------------------------------
    // IP
    // -----------------------------------------------------------------------------------------

    fn dispatch(&mut self, now: Duration, buf: &[u8]) {
        let version = buf.first().map(|b| b >> 4).unwrap_or(0);
        if version == 6 {
            match ipv6::parse(buf) {
                Ok(p) => self.anomaly(
                    Some(IpAddr::V6(p.src)),
                    Some(IpAddr::V6(p.dst)),
                    AnomalyKind::Ipv6Unsupported,
                ),
                Err(e) => self.anomaly(None, None, AnomalyKind::Malformed(e)),
            }
            return;
        }
        let p = match ipv4::parse(buf) {
            Ok(p) => p,
            Err(e) => {
                self.anomaly(None, None, AnomalyKind::Malformed(e));
                return;
            }
        };
        let src = IpAddr::V4(p.header.src);
        let dst = IpAddr::V4(p.header.dst);
        if !p.checksum_ok() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::BadIpChecksum);
            return;
        }
        if !self.hosts.contains_key(&dst) {
            self.anomaly(Some(src), Some(dst), AnomalyKind::UnknownDestination);
            return;
        }
        if martian(p.header.src) || src == dst {
            self.anomaly(Some(src), Some(dst), AnomalyKind::MartianSource);
            return;
        }
        if p.header.is_fragment() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::Fragment);
            return;
        }
        if !p.options.is_empty() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::IpOptions);
        }
        if p.header.flags & ipv4::FLAG_RESERVED != 0 {
            self.anomaly(Some(src), Some(dst), AnomalyKind::IpReservedFlag);
        }
        if !p.trailing.is_empty() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::TrailingBytes);
        }
        let total = usize::from(p.header.total_length);
        let ipm = IpMeta {
            src,
            dst,
            ttl: p.header.ttl,
            tos: p.header.tos,
            df: p.header.df(),
            id: p.header.id,
            total_length: p.header.total_length,
            options: p.options,
            raw_header: p.raw_header,
            packet: buf.get(..total).unwrap_or(buf),
        };
        match p.header.protocol {
            ipv4::proto::TCP => self.on_tcp(now, &ipm, p.payload),
            ipv4::proto::UDP => self.on_udp(now, &ipm, p.payload),
            ipv4::proto::ICMP => self.on_icmp(now, &ipm, p.payload),
            other => {
                self.anomaly(Some(src), Some(dst), AnomalyKind::UnknownProtocol(other));
                let respond = self
                    .hosts
                    .get(&dst)
                    .is_some_and(|h| h.persona.icmp.protocol_unreachable);
                if respond && let Some(h) = self.hosts.get_mut(&dst) {
                    reply::icmp_unreachable(
                        h,
                        &mut self.rng,
                        &mut self.out,
                        now,
                        2,
                        src,
                        ipm.packet,
                        ipm.req(),
                    );
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // TCP
    // -----------------------------------------------------------------------------------------

    fn on_tcp(&mut self, now: Duration, ipm: &IpMeta<'_>, l4: &[u8]) {
        let seg = match tcp::parse(l4) {
            Ok(s) => s,
            Err(e) => {
                self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::Malformed(e));
                return;
            }
        };
        if !tcp::checksum_ok(ipm.src, ipm.dst, l4) {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::BadTcpChecksum);
            return;
        }
        let opts = tcp::parse_options(seg.options);
        if opts.malformed {
            self.anomaly(
                Some(ipm.src),
                Some(ipm.dst),
                AnomalyKind::MalformedTcpOptions,
            );
        }
        if seg.header.x2 != 0 {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::TcpReservedBits);
        }
        let local = SocketAddr::new(ipm.dst, seg.header.dst_port);
        let remote = SocketAddr::new(ipm.src, seg.header.src_port);
        let class = ProbeClass::of(seg.header.flags);
        let port_state = match self.hosts.get(&ipm.dst) {
            Some(h) => h.surface.tcp.state(seg.header.dst_port),
            None => return,
        };
        let client_syn = (class == ProbeClass::Syn)
            .then(|| Arc::new(client_syn_of(ipm, &seg, &opts, local, remote, port_state)));
        if let Some(cs) = &client_syn {
            self.out
                .event(NetEvent::ClientSyn(Box::new((**cs).clone())));
        }
        if let Some(&id) = self.by_tuple.get(&(local, remote)) {
            let reuse = class == ProbeClass::Syn
                && self.conns.get(&id).is_some_and(|c| {
                    c.state == TcpState::TimeWait && seq_gt(seg.header.seq, c.rcv_nxt())
                });
            if reuse {
                self.remove_conn(id);
            } else {
                self.on_conn_segment(now, id, ipm, &seg, &opts);
                return;
            }
        }
        match port_state {
            PortState::Filtered => {
                let replied = self.filtered_reply(now, ipm);
                self.probe_event(ipm, &seg, class, port_state, replied);
            }
            PortState::Closed => {
                let reply = self
                    .hosts
                    .get(&ipm.dst)
                    .and_then(|h| h.persona.tcp.closed_port.get(class).cloned());
                let replied = match reply {
                    Some(ProbeReply::Reply(r)) => {
                        self.stateless(now, ReplyClass::ClosedPortReset, &r, ipm, &seg, &opts);
                        true
                    }
                    _ => false,
                };
                if class != ProbeClass::Syn {
                    self.probe_event(ipm, &seg, class, port_state, replied);
                }
            }
            PortState::Open => {
                if class == ProbeClass::Syn {
                    self.on_syn_open(now, ipm, &seg, &opts, client_syn);
                    return;
                }
                let reply = self
                    .hosts
                    .get(&ipm.dst)
                    .and_then(|h| h.persona.tcp.open_port.get(class).cloned());
                let replied = match reply {
                    Some(ProbeReply::Reply(r)) => {
                        self.stateless(now, ReplyClass::OpenPortReset, &r, ipm, &seg, &opts);
                        true
                    }
                    Some(ProbeReply::Handshake) => {
                        let cs =
                            Arc::new(client_syn_of(ipm, &seg, &opts, local, remote, port_state));
                        self.on_syn_open(now, ipm, &seg, &opts, Some(cs));
                        true
                    }
                    _ => false,
                };
                self.probe_event(ipm, &seg, class, port_state, replied);
            }
        }
    }

    fn probe_event(
        &mut self,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        class: ProbeClass,
        port_state: PortState,
        replied: bool,
    ) {
        self.out.event(NetEvent::TcpProbe(TcpProbeSeen {
            peer: SocketAddr::new(ipm.src, seg.header.src_port),
            local: SocketAddr::new(ipm.dst, seg.header.dst_port),
            class,
            flags: seg.header.flags,
            port_state,
            replied,
            ip: ipm.seen(),
        }));
    }

    fn filtered_reply(&mut self, now: Duration, ipm: &IpMeta<'_>) -> bool {
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return false;
        };
        match h.surface.filtered_reply {
            FilteredReply::Silent => false,
            FilteredReply::Unreachable(code) => reply::icmp_unreachable(
                h,
                &mut self.rng,
                &mut self.out,
                now,
                code,
                ipm.src,
                ipm.packet,
                ipm.req(),
            ),
        }
    }

    fn stateless(
        &mut self,
        now: Duration,
        class: ReplyClass,
        r: &TcpReply,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        opts: &ParsedOptions,
    ) {
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        reply::tcp_stateless(
            h,
            &mut self.rng,
            &mut self.out,
            now,
            class,
            r,
            SocketAddr::new(ipm.dst, seg.header.dst_port),
            SocketAddr::new(ipm.src, seg.header.src_port),
            &seg.header,
            opts,
            seg.payload.len(),
            ipm.req(),
        );
    }

    fn on_conn_segment(
        &mut self,
        now: Duration,
        id: ConnId,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        opts: &ParsedOptions,
    ) {
        let segin = SegIn {
            seq: seg.header.seq,
            ack: seg.header.ack,
            flags: seg.header.flags,
            window: seg.header.window,
            urgent: seg.header.urgent,
            opts,
            payload: seg.payload,
        };
        let outcome = self.with_conn(id, now, |c, ctx| c.on_segment(ctx, &segin));
        if let Some(Outcome::StatelessReply(class)) = outcome {
            let reply = self
                .hosts
                .get(&ipm.dst)
                .and_then(|h| h.persona.tcp.open_port.get(class).cloned());
            if let Some(ProbeReply::Reply(r)) = reply {
                self.stateless(now, ReplyClass::OpenPortReset, &r, ipm, seg, opts);
            }
        }
    }

    fn on_syn_open(
        &mut self,
        now: Duration,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        opts: &ParsedOptions,
        client_syn: Option<Arc<ClientSyn>>,
    ) {
        let local = SocketAddr::new(ipm.dst, seg.header.dst_port);
        let remote = SocketAddr::new(ipm.src, seg.header.src_port);
        let Some(persona) = self.hosts.get(&ipm.dst).map(|h| h.persona.clone()) else {
            return;
        };
        if opts.malformed {
            match &persona.tcp.syn_validation.malformed_options {
                MalformedPolicy::Accept => {}
                MalformedPolicy::Silent => return,
                MalformedPolicy::Reply(r) => {
                    self.stateless(now, ReplyClass::OpenPortReset, r, ipm, seg, opts);
                    return;
                }
            }
        }
        let listener = self.listeners.entry(local).or_default();
        if listener.half_open + listener.queue.len() >= usize::from(persona.tcp.backlog) {
            self.limit(LimitKind::Backlog, Some(remote.ip()));
            if let ProbeReply::Reply(r) = &persona.tcp.on_backlog_full {
                self.stateless(now, ReplyClass::OpenPortReset, r, ipm, seg, opts);
            }
            return;
        }
        if !self.admit(remote.ip(), true) {
            return;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let iss = h.isn.next(&mut self.rng, now, local, remote);
        let ts_offset = h.ts.offset(&mut self.rng, local.ip(), remote.ip());
        let view = SynView {
            mss: opts.mss,
            window_scale: opts.window_scale,
            sack_permitted: opts.sack_permitted,
            timestamp: opts.timestamp.is_some(),
            ecn_setup: seg.header.flags.has(TcpFlags::ECE | TcpFlags::CWR),
        };
        let segin = SegIn {
            seq: seg.header.seq,
            ack: seg.header.ack,
            flags: seg.header.flags,
            window: seg.header.window,
            urgent: seg.header.urgent,
            opts,
            payload: seg.payload,
        };
        let mut ctx = Ctx {
            now,
            ts_base: h.ts.value(now, 0),
            persona: &persona,
            max_reasm_segs: self.limits.max_reassembly_segments,
            headroom: 0,
            out: Vec::new(),
        };
        let mut conn = Conn::passive(id, local, remote, iss, &segin, view, ts_offset, &mut ctx);
        conn.client_syn = client_syn;
        let segs = std::mem::take(&mut ctx.out);
        for s in &segs {
            reply::send_tcp(
                h,
                &mut self.rng,
                &mut self.out,
                local,
                remote,
                s,
                None,
                None,
            );
        }
        self.conns.insert(id, conn);
        self.by_tuple.insert((local, remote), id);
        self.half_open += 1;
        let src = self.sources.entry(remote.ip()).or_default();
        src.conns += 1;
        src.half_open += 1;
        if let Some(l) = self.listeners.get_mut(&local) {
            l.half_open += 1;
        }
        self.reschedule(id);
    }

    /// Checks global and per-source limits for a new connection; recycles TIME-WAIT if needed.
    fn admit(&mut self, peer: IpAddr, half_open: bool) -> bool {
        if self.conns.len() >= self.limits.max_connections && !self.recycle_time_wait() {
            self.limit(LimitKind::Connections, Some(peer));
            return false;
        }
        if half_open && self.half_open >= self.limits.max_half_open {
            self.limit(LimitKind::HalfOpen, Some(peer));
            return false;
        }
        let s = self.sources.get(&peer);
        if half_open && s.is_some_and(|s| s.half_open >= self.limits.max_half_open_per_source) {
            self.limit(LimitKind::HalfOpenPerSource, Some(peer));
            return false;
        }
        if s.is_some_and(|s| s.conns >= self.limits.max_connections_per_source) {
            self.limit(LimitKind::ConnectionsPerSource, Some(peer));
            return false;
        }
        true
    }

    fn recycle_time_wait(&mut self) -> bool {
        while let Some(id) = self.time_wait.pop_front() {
            if self
                .conns
                .get(&id)
                .is_some_and(|c| c.state == TcpState::TimeWait)
            {
                self.remove_conn(id);
                return true;
            }
        }
        false
    }

    /// Runs `f` on a connection with a context, sends its segments and does the bookkeeping.
    fn with_conn<R>(
        &mut self,
        id: ConnId,
        now: Duration,
        f: impl FnOnce(&mut Conn, &mut Ctx<'_>) -> R,
    ) -> Option<R> {
        let conn = self.conns.get_mut(&id)?;
        let host = self.hosts.get_mut(&conn.local.ip())?;
        let persona = host.persona.clone();
        let before = conn.buffered();
        let was_half_open = conn.is_half_open();
        let mut ctx = Ctx {
            now,
            ts_base: host.ts.value(now, 0),
            persona: &persona,
            max_reasm_segs: self.limits.max_reassembly_segments,
            headroom: self.limits.max_buffered_bytes.saturating_sub(self.buffered),
            out: Vec::new(),
        };
        let r = f(conn, &mut ctx);
        let segs = std::mem::take(&mut ctx.out);
        let after = conn.buffered();
        self.buffered = self.buffered.saturating_sub(before).saturating_add(after);
        let (local, remote) = (conn.local, conn.remote);
        for s in &segs {
            reply::send_tcp(
                host,
                &mut self.rng,
                &mut self.out,
                local,
                remote,
                s,
                None,
                None,
            );
        }
        self.after_conn(id, was_half_open);
        Some(r)
    }

    fn after_conn(&mut self, id: ConnId, was_half_open: bool) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        let (local, remote) = (c.local, c.remote);
        if was_half_open && !c.is_half_open() {
            self.half_open = self.half_open.saturating_sub(1);
            if let Some(s) = self.sources.get_mut(&remote.ip()) {
                s.half_open = s.half_open.saturating_sub(1);
            }
            if c.passive
                && let Some(l) = self.listeners.get_mut(&local)
            {
                l.half_open = l.half_open.saturating_sub(1);
            }
        }
        if c.just_established {
            c.just_established = false;
            self.out.event(NetEvent::Established(ConnSummary {
                conn: id,
                peer: remote,
                local,
            }));
            if c.passive {
                if let Some(l) = self.listeners.get_mut(&local) {
                    l.queue.push_back(id);
                }
                self.out.app.push(AppEvent::Incoming { local });
            }
        }
        if c.entered_time_wait {
            c.entered_time_wait = false;
            if !c.tw_counted {
                c.tw_counted = true;
                self.time_wait.push_back(id);
                self.time_wait_count += 1;
            }
        }
        if c.touched {
            c.touched = false;
            if c.app_attached {
                self.out.app.push(AppEvent::Conn(id));
            }
        }
        if c.state == TcpState::Closed {
            if !c.closed_reported {
                c.closed_reported = true;
                let summary = ClosedSummary {
                    conn: id,
                    peer: remote,
                    local,
                    reason: c.close_reason.unwrap_or(crate::events::CloseReason::Normal),
                    bytes_in: c.bytes_in,
                    bytes_out: c.bytes_out,
                };
                self.out.event(NetEvent::Closed(summary));
            }
            if !c.app_attached {
                self.remove_conn(id);
                return;
            }
        }
        self.reschedule(id);
        if self.time_wait_count > self.limits.max_time_wait {
            self.limit(LimitKind::TimeWait, None);
            self.recycle_time_wait();
        }
        if self.time_wait.len()
            > self
                .limits
                .max_time_wait
                .saturating_mul(2)
                .saturating_add(16)
        {
            let conns = &self.conns;
            self.time_wait
                .retain(|x| conns.get(x).is_some_and(|c| c.tw_counted));
        }
    }

    fn reschedule(&mut self, id: ConnId) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        let new = if c.state == TcpState::Closed {
            None
        } else {
            c.next_deadline()
        };
        if c.timer_key != new {
            if let Some(old) = c.timer_key {
                self.timers.remove(&(old, id));
            }
            if let Some(n) = new {
                self.timers.insert((n, id));
            }
            c.timer_key = new;
        }
    }

    fn remove_conn(&mut self, id: ConnId) {
        let Some(c) = self.conns.remove(&id) else {
            return;
        };
        self.by_tuple.remove(&(c.local, c.remote));
        if let Some(k) = c.timer_key {
            self.timers.remove(&(k, id));
        }
        if c.is_half_open() {
            self.half_open = self.half_open.saturating_sub(1);
            if c.passive
                && let Some(l) = self.listeners.get_mut(&c.local)
            {
                l.half_open = l.half_open.saturating_sub(1);
            }
        }
        if let Some(s) = self.sources.get_mut(&c.remote.ip()) {
            s.conns = s.conns.saturating_sub(1);
            if c.is_half_open() {
                s.half_open = s.half_open.saturating_sub(1);
            }
            if s.conns == 0 {
                self.sources.remove(&c.remote.ip());
            }
        }
        if c.tw_counted {
            self.time_wait_count = self.time_wait_count.saturating_sub(1);
        }
        self.buffered = self.buffered.saturating_sub(c.buffered());
        if let Some(l) = self.listeners.get_mut(&c.local) {
            l.queue.retain(|x| *x != id);
        }
        if c.state != TcpState::Closed && !c.closed_reported {
            self.out.event(NetEvent::Closed(ClosedSummary {
                conn: id,
                peer: c.remote,
                local: c.local,
                reason: crate::events::CloseReason::Evicted,
                bytes_in: c.bytes_in,
                bytes_out: c.bytes_out,
            }));
        }
    }

    // -----------------------------------------------------------------------------------------
    // UDP and ICMP
    // -----------------------------------------------------------------------------------------

    fn on_udp(&mut self, now: Duration, ipm: &IpMeta<'_>, l4: &[u8]) {
        let d = match udp::parse(l4) {
            Ok(d) => d,
            Err(e) => {
                self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::Malformed(e));
                return;
            }
        };
        if !udp::checksum_ok(ipm.src, ipm.dst, l4) {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::BadUdpChecksum);
            return;
        }
        if d.length_mismatch {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::UdpLengthMismatch);
        }
        let local = SocketAddr::new(ipm.dst, d.dst_port);
        let remote = SocketAddr::new(ipm.src, d.src_port);
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let state = h.surface.udp.state(d.dst_port);
        let replied = match state {
            PortState::Open => {
                self.out.app.push(AppEvent::Datagram(Datagram {
                    local,
                    remote,
                    payload: Bytes::copy_from_slice(d.payload),
                }));
                false
            }
            PortState::Closed => match h.persona.udp.closed_port {
                UdpClosedReply::PortUnreachable => reply::icmp_unreachable(
                    h,
                    &mut self.rng,
                    &mut self.out,
                    now,
                    icmp::unreach::PORT,
                    ipm.src,
                    ipm.packet,
                    ipm.req(),
                ),
                UdpClosedReply::Silent => false,
            },
            PortState::Filtered => self.filtered_reply(now, ipm),
        };
        self.out.event(NetEvent::Udp(UdpSeen {
            peer: remote,
            local,
            port_state: state,
            payload_len: d.payload.len(),
            replied,
        }));
    }

    fn on_icmp(&mut self, now: Duration, ipm: &IpMeta<'_>, l4: &[u8]) {
        let m = match icmp::parse(l4) {
            Ok(m) => m,
            Err(e) => {
                self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::Malformed(e));
                return;
            }
        };
        if !icmp::checksum_ok(l4) {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::BadIcmpChecksum);
            return;
        }
        let wall_ms = self.wall_ms(now);
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let persona = h.persona.clone();
        let replied = match m.kind {
            icmp::kind::ECHO_REQUEST if h.surface.icmp_echo => {
                reply::icmp_echo_reply(h, &mut self.rng, &mut self.out, now, ipm.src, &m, ipm.req())
            }
            icmp::kind::TIMESTAMP if persona.icmp.timestamp_reply && m.data.len() >= 12 => {
                let mut data = m.data.get(..4).unwrap_or(&[0; 4]).to_vec();
                data.extend_from_slice(&wall_ms.to_be_bytes());
                data.extend_from_slice(&wall_ms.to_be_bytes());
                reply::icmp_info_reply(
                    h,
                    &mut self.rng,
                    &mut self.out,
                    ipm.src,
                    icmp::kind::TIMESTAMP_REPLY,
                    m.rest,
                    &data,
                    ipm.req(),
                );
                true
            }
            icmp::kind::ADDRESS_MASK => match persona.icmp.address_mask_reply {
                Some(mask) => {
                    reply::icmp_info_reply(
                        h,
                        &mut self.rng,
                        &mut self.out,
                        ipm.src,
                        icmp::kind::ADDRESS_MASK_REPLY,
                        m.rest,
                        &mask.octets(),
                        ipm.req(),
                    );
                    true
                }
                None => false,
            },
            _ => false,
        };
        self.out.event(NetEvent::Icmp(IcmpSeen {
            peer: ipm.src,
            local: ipm.dst,
            kind: m.kind,
            code: m.code,
            ident: m.ident(),
            sequence: m.sequence(),
            payload_len: m.data.len(),
            replied,
            ip: ipm.seen(),
        }));
    }

    fn wall_ms(&self, now: Duration) -> u32 {
        let wall = self.wall_at_origin + now;
        let ms = wall
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() % 86_400_000)
            .unwrap_or(0);
        u32::try_from(ms).unwrap_or(0)
    }

    // -----------------------------------------------------------------------------------------
    // Application side
    // -----------------------------------------------------------------------------------------

    /// Takes the next established connection from the accept queue of any address on `port`.
    pub fn accept(&mut self, port: u16) -> Option<Accepted> {
        let locals: Vec<SocketAddr> = self
            .listeners
            .iter()
            .filter(|(l, q)| l.port() == port && !q.queue.is_empty())
            .map(|(l, _)| *l)
            .collect();
        locals.into_iter().find_map(|l| self.accept_on(l))
    }

    /// Takes the next established connection from the accept queue of `local`.
    pub fn accept_on(&mut self, local: SocketAddr) -> Option<Accepted> {
        loop {
            let id = self.listeners.get_mut(&local)?.queue.pop_front()?;
            if let Some(c) = self.conns.get_mut(&id) {
                c.app_attached = true;
                if c.readable() > 0 || c.eof() || c.state == TcpState::Closed {
                    self.out.app.push(AppEvent::Conn(id));
                }
                return Some(Accepted {
                    conn: id,
                    local: c.local,
                    remote: c.remote,
                    client_syn: c.client_syn.clone(),
                });
            }
        }
    }

    /// Number of connections waiting in accept queues on `port`.
    pub fn backlog_len(&self, port: u16) -> usize {
        self.listeners
            .iter()
            .filter(|(l, _)| l.port() == port)
            .map(|(_, q)| q.queue.len())
            .sum()
    }

    /// Opens a connection from `local` (a decoy address) to `remote`.
    pub fn connect(
        &mut self,
        now: Duration,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<ConnId, ConnError> {
        self.advance(now);
        if !self.hosts.contains_key(&local.ip()) || local.is_ipv6() || remote.is_ipv6() {
            return Err(ConnError::AddrUnavailable);
        }
        if self.by_tuple.contains_key(&(local, remote)) {
            return Err(ConnError::AddrUnavailable);
        }
        if !self.admit(remote.ip(), false) {
            return Err(ConnError::Limit);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let h = self
            .hosts
            .get_mut(&local.ip())
            .ok_or(ConnError::AddrUnavailable)?;
        let persona = h.persona.clone();
        let iss = h.isn.next(&mut self.rng, now, local, remote);
        let ts_offset = h.ts.offset(&mut self.rng, local.ip(), remote.ip());
        let mut ctx = Ctx {
            now,
            ts_base: h.ts.value(now, 0),
            persona: &persona,
            max_reasm_segs: self.limits.max_reassembly_segments,
            headroom: 0,
            out: Vec::new(),
        };
        let conn = Conn::active(id, local, remote, iss, ts_offset, &mut ctx);
        for s in &ctx.out {
            reply::send_tcp(
                h,
                &mut self.rng,
                &mut self.out,
                local,
                remote,
                s,
                None,
                None,
            );
        }
        self.conns.insert(id, conn);
        self.by_tuple.insert((local, remote), id);
        self.sources.entry(remote.ip()).or_default().conns += 1;
        self.reschedule(id);
        Ok(id)
    }

    fn mark_pending(&mut self, id: ConnId) {
        if let Some(c) = self.conns.get_mut(&id)
            && !c.pending
            && c.wants_output()
        {
            c.pending = true;
            self.pending.push(id);
        }
    }

    /// Reads received data. `Ok(0)` is end of stream.
    pub fn recv(&mut self, id: ConnId, buf: &mut [u8]) -> Result<usize, ConnError> {
        let c = self.conns.get_mut(&id).ok_or(ConnError::NotFound)?;
        let before = c.buffered();
        let r = c.app_recv(buf);
        let after = c.buffered();
        self.buffered = self.buffered.saturating_sub(before).saturating_add(after);
        self.mark_pending(id);
        r
    }

    /// Queues data for sending; returns how much was accepted.
    pub fn send(&mut self, id: ConnId, data: &[u8]) -> Result<usize, ConnError> {
        let headroom = self.limits.max_buffered_bytes.saturating_sub(self.buffered);
        let c = self.conns.get_mut(&id).ok_or(ConnError::NotFound)?;
        let n = c.app_send(data, headroom)?;
        self.buffered = self.buffered.saturating_add(n);
        self.mark_pending(id);
        Ok(n)
    }

    /// Bytes that `send` would accept now.
    pub fn send_space(&self, id: ConnId) -> usize {
        let headroom = self.limits.max_buffered_bytes.saturating_sub(self.buffered);
        self.conns
            .get(&id)
            .map(|c| c.send_space().min(headroom))
            .unwrap_or(0)
    }

    /// Half-closes the connection: FIN after the queued data.
    pub fn shutdown(&mut self, id: ConnId) -> Result<(), ConnError> {
        let c = self.conns.get_mut(&id).ok_or(ConnError::NotFound)?;
        c.app_shutdown();
        self.mark_pending(id);
        Ok(())
    }

    /// Closes and releases the connection. It lingers internally until the protocol is done.
    pub fn close(&mut self, id: ConnId) {
        let now = self.last_now;
        self.with_conn(id, now, |c, ctx| c.app_close(ctx));
    }

    /// Resets and releases the connection.
    pub fn abort(&mut self, id: ConnId) {
        let now = self.last_now;
        self.with_conn(id, now, |c, ctx| {
            c.app_abort(ctx);
            c.app_attached = false;
        });
    }

    /// Sends a UDP datagram from `local` (a decoy address and port) to `remote`.
    pub fn send_udp(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        payload: &[u8],
    ) -> Result<(), ConnError> {
        let h = self
            .hosts
            .get_mut(&local.ip())
            .ok_or(ConnError::AddrUnavailable)?;
        if remote.is_ipv6() {
            return Err(ConnError::AddrUnavailable);
        }
        reply::send_udp(h, &mut self.rng, &mut self.out, local, remote, payload);
        Ok(())
    }

    /// Packets, events and notifications produced by application calls since the last call
    /// to [`Stack::handle_packet`] or [`Stack::poll`].
    pub fn take(&mut self) -> Actions {
        self.take_actions()
    }
}

fn martian(a: Ipv4Addr) -> bool {
    a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_loopback()
}

fn client_syn_of(
    ipm: &IpMeta<'_>,
    seg: &TcpSegment<'_>,
    opts: &ParsedOptions,
    local: SocketAddr,
    peer: SocketAddr,
    port_state: PortState,
) -> ClientSyn {
    let mut headers = ipm.raw_header.to_vec();
    headers.extend_from_slice(seg.raw_header);
    ClientSyn {
        peer,
        local,
        port_state,
        ip: ipm.seen(),
        window: seg.header.window,
        seq: seg.header.seq,
        ack: seg.header.ack,
        flags: seg.header.flags,
        x2: seg.header.x2,
        urgent: seg.header.urgent,
        options: opts.list.clone(),
        layout: opts.layout(),
        mss: opts.mss,
        window_scale: opts.window_scale,
        sack_permitted: opts.sack_permitted,
        timestamp: opts.timestamp,
        options_malformed: opts.malformed,
        data_after_eol: opts.data_after_eol,
        ecn_setup: seg.header.flags.has(TcpFlags::ECE | TcpFlags::CWR),
        payload_len: seg.payload.len(),
        headers: HexBytes(headers),
    }
}
