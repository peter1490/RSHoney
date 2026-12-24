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
mod frag;
mod pmtu;
mod reasm;
mod reply;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rsh_base::{Env, Transport};

pub use conn::{ConnError, ConnStatus, TcpState};

use conn::{Conn, ConnInit, Ctx, Outcome, SegIn, seq_gt};
use frag::{FirstFrag, FragKey, Fragment, Fragments};
use reply::{ClassIp, ClassIp6, ReqMeta};

use crate::events::{
    Anomaly, AnomalyKind, ClientSyn, ClosedSummary, ConnId, ConnSummary, IcmpSeen, IpSeen,
    LimitKind, LimitReached, NetEvent, TcpProbeSeen, UdpSeen,
};
use crate::generators::{IpIdGen, IsnGen, RateLimiter, Rng, TsClock, ip_bytes, keyed_hash};
use crate::limits::{ExtendedLimits, StackLimits};
use crate::persona::{
    CookieWhen, FragmentSpec, HexBytes, MalformedPolicy, NetPersona, OptionValues, PersonaError,
    ProbeClass, ProbeReply, ReplyClass, SackBlocks, SynCookieSpec, SynDataPolicy, SynView,
    TcpReply, TsEcrRule, TsOffset, UdpClosedReply,
};
use crate::surface::{FilteredReply, HostConfig, PortState, Surface};
use crate::wire::tcp::{self, ParsedOptions, TcpFlags, TcpSegment};
use crate::wire::{icmp, icmp6, ipv4, ipv6, udp};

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
    /// An IPv6 decoy address whose persona has no `ipv6` section.
    #[error("IPv6 address {0}: the persona has no IPv6 behaviour")]
    Ipv6NotSupported(IpAddr),
    /// The address is not served by this stack.
    #[error("address {0} is not served by this stack")]
    UnknownHost(IpAddr),
}

pub(crate) struct Host {
    pub addr: IpAddr,
    pub persona: Arc<NetPersona>,
    pub surface: Surface,
    pub gens: Vec<IpIdGen>,
    pub gen_index: HashMap<String, usize>,
    pub class_ip: Vec<ClassIp>,
    pub class_ip6: Vec<ClassIp6>,
    pub isn: IsnGen,
    pub ts: TsClock,
    pub uptime_at_origin: Duration,
    pub echo_rl: Option<RateLimiter>,
    pub unreach_rl: Option<RateLimiter>,
    pub echo6_rl: Option<RateLimiter>,
    pub err6_rl: Option<RateLimiter>,
    /// Key of SYN-cookie hashes.
    pub cookie_key: (u64, u64),
    /// Key of per-flow IPv6 flow labels.
    pub flow_key: (u64, u64),
    /// IPv4 path MTUs learned from ICMP.
    pub path_mtus: pmtu::PathMtus,
}

fn class_ip_table(p: &NetPersona, gen_index: &HashMap<String, usize>) -> Vec<ClassIp> {
    let default_gen = gen_index.get(&p.ip.ip_id).copied().unwrap_or(0);
    ReplyClass::ALL
        .iter()
        .map(|class| {
            let o = p.ip.per_class.get(class).or_else(|| {
                let established = *class == ReplyClass::Minisocket;
                established
                    .then(|| p.ip.per_class.get(&ReplyClass::Established))
                    .flatten()
            });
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
        .collect()
}

fn class_ip6_table(p: &NetPersona) -> Vec<ClassIp6> {
    let Some(v6) = p.ipv6.as_ref() else {
        return Vec::new();
    };
    ReplyClass::ALL
        .iter()
        .map(|class| {
            let o = v6.per_class.get(class).or_else(|| {
                let established = *class == ReplyClass::Minisocket;
                established
                    .then(|| v6.per_class.get(&ReplyClass::Established))
                    .flatten()
            });
            ClassIp6 {
                hop_limit: o.and_then(|o| o.hop_limit).unwrap_or(v6.hop_limit),
                tclass: o.and_then(|o| o.traffic_class).unwrap_or(v6.traffic_class),
                flow: o.and_then(|o| o.flow_label).unwrap_or(v6.flow_label),
            }
        })
        .collect()
}

fn limiter(
    spec: Option<crate::persona::RateLimit>,
    old: Option<RateLimiter>,
    limits: &StackLimits,
    rng: &mut Rng,
) -> Option<RateLimiter> {
    match (spec, old) {
        (Some(s), Some(o)) if o.spec() == s => Some(o),
        (Some(s), _) => Some(RateLimiter::new(s, limits.rate_limit_buckets, rng)),
        (None, _) => None,
    }
}

impl Host {
    fn new(cfg: &HostConfig, limits: &StackLimits, rng: &mut Rng) -> Result<Host, StackError> {
        let p = &cfg.persona;
        p.validate()?;
        if cfg.address.is_ipv6() && p.ipv6.is_none() {
            return Err(StackError::Ipv6NotSupported(cfg.address));
        }
        let mut gens = Vec::new();
        let mut gen_index = HashMap::new();
        for (name, mode) in &p.ip.ip_id_generators {
            gen_index.insert(name.clone(), gens.len());
            gens.push(IpIdGen::new(mode, rng));
        }
        let class_ip = class_ip_table(p, &gen_index);
        let v6 = p.ipv6.as_ref();
        Ok(Host {
            addr: cfg.address,
            persona: p.clone(),
            surface: cfg.surface.clone(),
            gens,
            gen_index,
            class_ip,
            class_ip6: class_ip6_table(p),
            isn: IsnGen::new(&p.tcp.isn, rng),
            ts: TsClock::new(&p.tcp.timestamps, cfg.uptime_at_origin, rng),
            uptime_at_origin: cfg.uptime_at_origin,
            echo_rl: limiter(p.icmp.echo.rate_limit, None, limits, rng),
            unreach_rl: limiter(p.icmp.unreachable.rate_limit, None, limits, rng),
            echo6_rl: limiter(v6.and_then(|v| v.echo.rate_limit), None, limits, rng),
            err6_rl: limiter(v6.and_then(|v| v.errors.rate_limit), None, limits, rng),
            cookie_key: rng.key(),
            flow_key: rng.key(),
            path_mtus: pmtu::PathMtus::default(),
        })
    }

    /// Switches to `p`, keeping the state of every generator whose specification did not
    /// change (IP ID counters, ISN counter, timestamp clock, rate limiters).
    fn set_persona(
        &mut self,
        p: Arc<NetPersona>,
        limits: &StackLimits,
        rng: &mut Rng,
    ) -> Result<(), StackError> {
        p.validate()?;
        if self.addr.is_ipv6() && p.ipv6.is_none() {
            return Err(StackError::Ipv6NotSupported(self.addr));
        }
        if p.ip.ip_id_generators != self.persona.ip.ip_id_generators {
            let mut gens = Vec::new();
            let mut gen_index = HashMap::new();
            for (name, mode) in &p.ip.ip_id_generators {
                gen_index.insert(name.clone(), gens.len());
                gens.push(IpIdGen::new(mode, rng));
            }
            self.gens = gens;
            self.gen_index = gen_index;
        }
        self.class_ip = class_ip_table(&p, &self.gen_index);
        self.class_ip6 = class_ip6_table(&p);
        if self.isn.spec() != &p.tcp.isn {
            self.isn = IsnGen::new(&p.tcp.isn, rng);
        }
        if !self.ts.same_spec(&p.tcp.timestamps) {
            self.ts = TsClock::new(&p.tcp.timestamps, self.uptime_at_origin, rng);
        }
        let v6 = p.ipv6.as_ref();
        self.echo_rl = limiter(p.icmp.echo.rate_limit, self.echo_rl.take(), limits, rng);
        self.unreach_rl = limiter(
            p.icmp.unreachable.rate_limit,
            self.unreach_rl.take(),
            limits,
            rng,
        );
        self.echo6_rl = limiter(
            v6.and_then(|v| v.echo.rate_limit),
            self.echo6_rl.take(),
            limits,
            rng,
        );
        self.err6_rl = limiter(
            v6.and_then(|v| v.errors.rate_limit),
            self.err6_rl.take(),
            limits,
            rng,
        );
        self.persona = p;
        Ok(())
    }

    /// The MTU that applies to IPv6 packets towards `peer`: the link's and what has been
    /// learned about the path. `None` for a persona without one.
    pub(crate) fn mtu6(&self, peer: IpAddr, now: Duration) -> Option<u16> {
        let link = self.persona.ipv6.as_ref().and_then(|v| v.mtu);
        let learned = self.path_mtus.get(peer, now).map(|l| l.mtu);
        link.into_iter().chain(learned).min()
    }

    /// MSS this host advertises (the IPv6 value on an IPv6 address, when the persona has one).
    pub(crate) fn own_mss(&self) -> u16 {
        let p = &self.persona;
        match (self.addr, p.ipv6.as_ref().and_then(|v| v.mss)) {
            (IpAddr::V6(_), Some(m)) => m,
            _ => p.tcp.syn_ack.mss.value,
        }
    }

    /// MSS advertised to `peer`: the host's, or what fits the path MTU learned for it when
    /// the persona advertises that.
    fn own_mss_to(&self, peer: IpAddr, now: Duration) -> u16 {
        let own = self.own_mss();
        let (spec, headers) = match self.addr {
            IpAddr::V4(_) => (self.persona.ip.path_mtu, 40),
            IpAddr::V6(_) => (self.persona.ipv6.as_ref().and_then(|v| v.path_mtu), 60),
        };
        if !spec.is_some_and(|s| s.advertise_learned) {
            return own;
        }
        self.path_mtus
            .get(peer, now)
            .map_or(own, |l| own.min(l.mtu.saturating_sub(headers).max(1)))
    }

    /// Fragment reassembly of the host's address family, if the persona enables it.
    fn fragments(&self) -> Option<FragmentSpec> {
        match self.addr {
            IpAddr::V4(_) => self.persona.ip.fragments,
            IpAddr::V6(_) => self.persona.ipv6.as_ref().and_then(|v| v.fragments),
        }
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
    /// The time of the latest call that gave one.
    pub now: Duration,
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
#[derive(Clone, Copy)]
struct IpMeta<'a> {
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    tos: u8,
    df: bool,
    id: u16,
    total_length: u16,
    /// IPv4 options or IPv6 extension headers.
    options: &'a [u8],
    raw_header: &'a [u8],
    packet: &'a [u8],
    version: u8,
    flow: u32,
}

impl IpMeta<'_> {
    fn seen(&self) -> IpSeen {
        IpSeen {
            version: self.version,
            ttl: self.ttl,
            tos: self.tos,
            df: self.df,
            id: self.id,
            total_length: self.total_length,
            options: HexBytes(self.options.to_vec()),
            flow_label: self.flow,
        }
    }

    fn req(&self) -> ReqMeta {
        ReqMeta {
            df: self.df,
            tos: self.tos,
            id: Some(self.id),
            flow: self.flow,
        }
    }
}

/// An ICMP error the stack sends, independent of the address family.
#[derive(Clone, Copy, Debug)]
enum IcmpErr {
    /// Destination unreachable with this ICMPv4 code (mapped for IPv6).
    Unreachable(u8),
    /// Port unreachable.
    Port,
    /// Protocol unreachable (IPv4) or unrecognised next header (IPv6, pointing at the byte).
    Protocol { pointer: u32 },
    /// Fragment reassembly time exceeded.
    Reassembly,
    /// IPv6 parameter problem about an unrecognised option.
    Option { pointer: u32 },
    /// IPv6 parameter problem about an erroneous header field (code 0).
    Header { pointer: u32 },
    /// IPv6 parameter problem about a first fragment that cuts the header chain (code 3).
    HeaderChain,
}

/// ICMPv6 destination-unreachable code for a filter's ICMPv4 code (RFC 4443 §3.1 meanings).
fn v6_unreach_code(v4: u8) -> u8 {
    match v4 {
        0 => icmp6::unreach::NO_ROUTE,
        1 => icmp6::unreach::ADDRESS,
        3 => icmp6::unreach::PORT,
        _ => icmp6::unreach::ADMIN_PROHIBITED,
    }
}

/// A userspace TCP/IP stack serving one or more decoy addresses, each with its persona.
pub struct Stack {
    hosts: HashMap<IpAddr, Host>,
    limits: StackLimits,
    ext: ExtendedLimits,
    frags: Fragments,
    /// Client SYNs of SYN-cookie handshakes in flight, oldest first.
    cookie_syns: HashMap<(SocketAddr, SocketAddr), Arc<ClientSyn>>,
    cookie_order: VecDeque<(SocketAddr, SocketAddr)>,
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
    /// Builds a stack with the default [`ExtendedLimits`]. Every persona is validated; an
    /// IPv6 address needs a persona with an `ipv6` section.
    pub fn new(config: StackConfig, env: Arc<dyn Env>) -> Result<Stack, StackError> {
        Stack::new_extended(config, ExtendedLimits::default(), env)
    }

    /// Builds a stack with explicit [`ExtendedLimits`].
    pub fn new_extended(
        config: StackConfig,
        extended: ExtendedLimits,
        env: Arc<dyn Env>,
    ) -> Result<Stack, StackError> {
        let wall_at_origin = env.now().checked_sub(env.monotonic()).unwrap_or(UNIX_EPOCH);
        let mut rng = Rng::new(env);
        let mut hosts = HashMap::new();
        for h in &config.hosts {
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
            now: Duration::ZERO,
        };
        Ok(Stack {
            hosts,
            limits: config.limits,
            ext: extended,
            frags: Fragments::default(),
            cookie_syns: HashMap::new(),
            cookie_order: VecDeque::new(),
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
        let conn = self.timers.first().map(|(d, _)| *d);
        match (conn, self.frags.next_deadline()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Port surface of `addr`.
    pub fn surface(&self, addr: IpAddr) -> Option<&Surface> {
        self.hosts.get(&addr).map(|h| &h.surface)
    }

    /// The persona a connection runs with (the host's persona when it opened).
    pub fn conn_persona(&self, id: ConnId) -> Option<&Arc<NetPersona>> {
        self.conns.get(&id).map(|c| &c.persona)
    }

    /// Datagrams being reassembled from fragments.
    pub fn fragment_queue_count(&self) -> usize {
        self.frags.len()
    }

    /// The extended limits in force.
    pub fn extended_limits(&self) -> &ExtendedLimits {
        &self.ext
    }

    // -----------------------------------------------------------------------------------------
    // Live changes
    // -----------------------------------------------------------------------------------------

    /// Replaces the port surface of `addr` at once. Connections in progress (established,
    /// half-open, waiting in an accept queue, closing) are kept; only new segments, SYNs and
    /// datagrams see the new port states.
    pub fn set_surface(&mut self, addr: IpAddr, surface: Surface) -> Result<(), StackError> {
        let h = self
            .hosts
            .get_mut(&addr)
            .ok_or(StackError::UnknownHost(addr))?;
        h.surface = surface;
        Ok(())
    }

    /// Replaces the persona of `addr` (validated first). Connections keep the persona they
    /// opened with; replies and new connections use the new one. Generators whose
    /// specification is unchanged keep their state, so IP ID sequences, ISN counters and the
    /// timestamp clock (the inferred uptime) continue.
    pub fn set_persona(
        &mut self,
        addr: IpAddr,
        persona: Arc<NetPersona>,
    ) -> Result<(), StackError> {
        let h = self
            .hosts
            .get_mut(&addr)
            .ok_or(StackError::UnknownHost(addr))?;
        h.set_persona(persona, &self.limits, &mut self.rng)
    }

    /// Starts serving another address.
    pub fn add_host(&mut self, host: HostConfig) -> Result<(), StackError> {
        if self.hosts.contains_key(&host.address) {
            return Err(StackError::DuplicateHost(host.address));
        }
        let h = Host::new(&host, &self.limits, &mut self.rng)?;
        self.hosts.insert(host.address, h);
        Ok(())
    }

    /// Stops serving `addr`. Its connections are dropped without a packet (as if the address
    /// had gone away) and reported closed (`evicted`). Returns false when it was not served.
    pub fn remove_host(&mut self, addr: IpAddr) -> bool {
        if !self.hosts.contains_key(&addr) {
            return false;
        }
        let ids: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| c.local.ip() == addr)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.remove_conn(id);
        }
        self.listeners.retain(|l, _| l.ip() != addr);
        self.cookie_syns.retain(|(l, _), _| l.ip() != addr);
        self.cookie_order.retain(|(l, _)| l.ip() != addr);
        self.hosts.remove(&addr);
        true
    }

    /// Replaces the extended limits (they apply to what arrives next).
    pub fn set_extended_limits(&mut self, extended: ExtendedLimits) {
        self.ext = extended;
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
        self.expire_fragments(now);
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

    /// Tells the stack the time ahead of an application call that acts at once.
    pub(crate) fn set_clock(&mut self, now: Duration) {
        self.advance(now);
    }

    fn advance(&mut self, now: Duration) {
        if now > self.last_now {
            self.last_now = now;
            self.out.now = now;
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
            self.dispatch_v6(now, buf, 0);
        } else {
            self.dispatch_v4(now, buf, 0);
        }
    }

    fn dispatch_v4(&mut self, now: Duration, buf: &[u8], depth: u8) {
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
        if !p.options.is_empty() && !self.accept_ip_options(now, &p, buf) {
            return;
        }
        if p.header.is_fragment() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::Fragment);
            let spec = self.hosts.get(&dst).and_then(Host::fragments);
            if let Some(spec) = spec
                && depth == 0
            {
                let total = usize::from(p.header.total_length);
                let packet = buf.get(..total).unwrap_or(buf);
                let offset = u64::from(p.header.frag_offset) * 8;
                let first = (offset == 0).then(|| FirstFrag {
                    packet: packet.to_vec(),
                    prefix: p.raw_header.to_vec(),
                    nh_index: 0,
                    next_header: p.header.protocol,
                });
                let key = FragKey {
                    src,
                    dst,
                    id: u32::from(p.header.id),
                    proto: p.header.protocol,
                };
                let max_payload = 65_535u64.saturating_sub(ipv4::MIN_HEADER_LEN as u64);
                let frag = Fragment {
                    offset,
                    more: p.header.mf(),
                    data: p.payload,
                    first,
                    max_payload,
                    ecn: p.header.tos & 3,
                };
                if let Some((first, data)) = self.add_fragment(now, key, &spec, frag) {
                    let mut whole = first.prefix;
                    let len = whole.len().saturating_add(data.len());
                    let Ok(len16) = u16::try_from(len) else {
                        self.anomaly(Some(src), Some(dst), AnomalyKind::FragmentInvalid);
                        return;
                    };
                    if whole.len() >= ipv4::MIN_HEADER_LEN {
                        whole[2..4].copy_from_slice(&len16.to_be_bytes());
                        // Keep DF and the reserved bit; clear MF and the offset.
                        whole[6] &= 0xc0;
                        whole[7] = 0;
                        whole[10] = 0;
                        whole[11] = 0;
                        let ck = crate::wire::checksum::checksum(&whole).to_be_bytes();
                        whole[10..12].copy_from_slice(&ck);
                    }
                    whole.extend_from_slice(&data);
                    self.dispatch_v4(now, &whole, depth.saturating_add(1));
                }
            }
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
            version: 4,
            flow: 0,
        };
        match p.header.protocol {
            ipv4::proto::TCP => self.on_tcp(now, &ipm, p.payload),
            ipv4::proto::UDP => self.on_udp(now, &ipm, p.payload),
            ipv4::proto::ICMP => self.on_icmp(now, &ipm, p.payload),
            other => {
                self.anomaly(Some(src), Some(dst), AnomalyKind::UnknownProtocol(other));
                let respond = self.hosts.get(&dst).is_some_and(|h| {
                    h.persona.icmp.protocol_unreachable
                        && !h.persona.icmp.silent_protocols.contains(&other)
                });
                if respond {
                    self.icmp_error(now, &ipm, IcmpErr::Protocol { pointer: 9 });
                }
            }
        }
    }

    fn dispatch_v6(&mut self, now: Duration, buf: &[u8], depth: u8) {
        let p = match ipv6::parse(buf) {
            Ok(p) => p,
            Err(e) => {
                self.anomaly(None, None, AnomalyKind::Malformed(e));
                return;
            }
        };
        let src = IpAddr::V6(p.src);
        let dst = IpAddr::V6(p.dst);
        if !self.hosts.keys().any(IpAddr::is_ipv6) {
            self.anomaly(Some(src), Some(dst), AnomalyKind::Ipv6Unsupported);
            return;
        }
        // Extension headers the addressed system does not process.
        let unprocessed = self
            .hosts
            .get(&dst)
            .and_then(|h| h.persona.ipv6.as_ref())
            .map_or_else(Vec::new, |v| v.unprocessed_headers.clone());
        let max_headers = self.ext.max_ipv6_extension_headers;
        let chain = match ipv6::walk_until(&p, max_headers, &unprocessed) {
            Ok(c) => c,
            Err(e) => {
                self.anomaly(Some(src), Some(dst), AnomalyKind::Malformed(e));
                return;
            }
        };
        let multicast_ns = p.dst.is_multicast()
            && chain.protocol == ipv6::next::ICMPV6
            && chain.fragment.is_none()
            && chain.payload.first() == Some(&icmp6::kind::NEIGHBOR_SOLICITATION);
        let host_addr = if self.hosts.contains_key(&dst) {
            dst
        } else if multicast_ns
            && let Some(t) = chain
                .payload
                .get(8..24)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(Ipv6Addr::from)
            && self.hosts.contains_key(&IpAddr::V6(t))
            && ipv6::solicited_node(t) == p.dst
        {
            IpAddr::V6(t)
        } else {
            self.anomaly(Some(src), Some(dst), AnomalyKind::UnknownDestination);
            return;
        };
        let dad_probe = p.src.is_unspecified() && multicast_ns;
        if (martian6(p.src) && !dad_probe) || src == host_addr {
            self.anomaly(Some(src), Some(dst), AnomalyKind::MartianSource);
            return;
        }
        if !p.trailing.is_empty() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::TrailingBytes);
        }
        if !chain.kinds.is_empty() {
            self.anomaly(Some(src), Some(dst), AnomalyKind::Ipv6Extensions);
        }
        if !chain.kinds.is_empty() && !self.accept_options(now, &p, &chain, host_addr) {
            return;
        }
        if chain.routing_segments_left.is_some_and(|n| n != 0) {
            self.anomaly(Some(src), Some(dst), AnomalyKind::Ipv6Routing);
            let silent = self
                .hosts
                .get(&host_addr)
                .and_then(|h| h.persona.ipv6.as_ref())
                .and_then(|v| v.silent_routing_types.as_ref());
            if let Some((kind, at)) = chain.routing
                && silent.is_some_and(|s| !s.contains(&kind))
                && !p.dst.is_multicast()
            {
                // The pointer names the routing type.
                let pointer = u32::try_from(at.saturating_add(2)).unwrap_or(u32::MAX);
                let ipm = ip6_meta(&p, &chain, src, host_addr);
                self.icmp_error(now, &ipm, IcmpErr::Header { pointer });
            }
            return;
        }
        if let Some(f) = chain.fragment
            && !f.atomic()
        {
            self.anomaly(Some(src), Some(dst), AnomalyKind::Fragment);
            let cut = self.header_cut(host_addr, &f, chain.payload.len());
            let unusable = self.unusable_fragment(host_addr, &f, chain.payload.len());
            if let Some(err) = cut.or(unusable.map(|pointer| IcmpErr::Header { pointer })) {
                self.anomaly(Some(src), Some(dst), AnomalyKind::FragmentInvalid);
                if !p.dst.is_multicast() {
                    let ipm = IpMeta {
                        src,
                        dst: host_addr,
                        ttl: p.hop_limit,
                        tos: p.traffic_class,
                        df: false,
                        id: 0,
                        total_length: u16::try_from(p.packet.len()).unwrap_or(u16::MAX),
                        options: chain.extensions,
                        raw_header: p.packet.get(..chain.payload_at).unwrap_or(&[]),
                        packet: p.packet,
                        version: 6,
                        flow: p.flow_label,
                    };
                    self.icmp_error(now, &ipm, err);
                }
                return;
            }
            let spec = self.hosts.get(&host_addr).and_then(Host::fragments);
            if let Some(spec) = spec
                && depth == 0
            {
                let offset = u64::from(f.offset) * 8;
                let first = (offset == 0).then(|| FirstFrag {
                    packet: p.packet.to_vec(),
                    prefix: p.packet.get(..f.header_at).unwrap_or(&[]).to_vec(),
                    nh_index: f.nh_index,
                    next_header: f.next_header,
                });
                let key = FragKey {
                    src,
                    dst,
                    id: f.id,
                    proto: 0,
                };
                let frag = Fragment {
                    offset,
                    more: f.more,
                    data: chain.payload,
                    first,
                    max_payload: 65_535 - 8,
                    ecn: p.traffic_class & 3,
                };
                if let Some((first, data)) = self.add_fragment(now, key, &spec, frag) {
                    let mut whole = first.prefix;
                    let payload_len = whole
                        .len()
                        .saturating_sub(ipv6::HEADER_LEN)
                        .saturating_add(data.len());
                    let Ok(len16) = u16::try_from(payload_len) else {
                        self.anomaly(Some(src), Some(dst), AnomalyKind::FragmentInvalid);
                        return;
                    };
                    if let Some(b) = whole.get_mut(first.nh_index) {
                        *b = first.next_header;
                    }
                    if let Some(l) = whole.get_mut(4..6) {
                        l.copy_from_slice(&len16.to_be_bytes());
                    }
                    whole.extend_from_slice(&data);
                    self.dispatch_v6(now, &whole, depth.saturating_add(1));
                }
            }
            return;
        }
        let ipm = IpMeta {
            src,
            dst: host_addr,
            ttl: p.hop_limit,
            tos: p.traffic_class,
            df: false,
            id: chain.fragment.map_or(0, |f| (f.id & 0xffff) as u16),
            total_length: u16::try_from(p.packet.len()).unwrap_or(u16::MAX),
            options: chain.extensions,
            raw_header: p.packet.get(..chain.payload_at).unwrap_or(&[]),
            packet: p.packet,
            version: 6,
            flow: p.flow_label,
        };
        match chain.protocol {
            ipv6::next::TCP => self.on_tcp(now, &ipm, chain.payload),
            ipv6::next::UDP => self.on_udp(now, &ipm, chain.payload),
            ipv6::next::ICMPV6 => self.on_icmp6(now, &ipm, p.dst, p.hop_limit, chain.payload),
            ipv6::next::NO_NEXT => {}
            other => {
                self.anomaly(Some(src), Some(dst), AnomalyKind::UnknownProtocol(other));
                let respond = self.hosts.get(&host_addr).is_some_and(|h| {
                    h.persona.ipv6.as_ref().is_some_and(|v| {
                        v.unknown_next_header && !v.silent_next_headers.contains(&other)
                    })
                });
                if respond && !p.dst.is_multicast() {
                    let pointer = u32::try_from(chain.next_header_index).unwrap_or(6);
                    self.icmp_error(now, &ipm, IcmpErr::Protocol { pointer });
                }
            }
        }
    }

    /// Applies the persona's IPv4 option processing; false when the datagram goes no further.
    fn accept_ip_options(&mut self, now: Duration, p: &ipv4::Ipv4Packet<'_>, buf: &[u8]) -> bool {
        let dst = IpAddr::V4(p.header.dst);
        let Some(h) = self.hosts.get(&dst) else {
            return true;
        };
        let (drop, report) = (
            h.persona.ip.drop_source_routed,
            h.persona.ip.report_bad_options,
        );
        let err = match ipv4::check_options_routed(p.options) {
            Ok(source_route) if !(source_route && drop) => return true,
            Ok(_) => None,
            Err(_) if !report => return true,
            // An error about what follows a source route would be sent back along it: Linux
            // says nothing on the link the datagram came from.
            Err((_, true)) if drop => None,
            // The pointer counts from the start of the header; a later fragment is never
            // the cause of an ICMP message.
            Err((at, _)) => (p.header.frag_offset == 0).then(|| IcmpErr::Header {
                pointer: u32::try_from(ipv4::MIN_HEADER_LEN + at).unwrap_or(u32::MAX),
            }),
        };
        let src = IpAddr::V4(p.header.src);
        self.anomaly(Some(src), Some(dst), AnomalyKind::IpOptions);
        if let Some(err) = err {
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
                version: 4,
                flow: 0,
            };
            self.icmp_error(now, &ipm, err);
        }
        false
    }

    /// For a persona that reports them, the error for a first fragment with too little data
    /// (`len` bytes) to hold the upper-layer header (RFC 7112).
    fn header_cut(
        &self,
        host_addr: IpAddr,
        f: &ipv6::FragmentHeader,
        len: usize,
    ) -> Option<IcmpErr> {
        let v6 = self.hosts.get(&host_addr)?.persona.ipv6.as_ref()?;
        if !v6.header_chain_errors || f.offset != 0 {
            return None;
        }
        let need = match f.next_header {
            ipv6::next::TCP => 20,
            ipv6::next::UDP | ipv6::next::ICMPV6 => 8,
            _ => 1,
        };
        (len < need).then_some(IcmpErr::HeaderChain)
    }

    /// For a persona that reports them, the offset of the field that keeps a fragment with
    /// `len` bytes of data from ever being reassembled (RFC 8200 §4.5).
    fn unusable_fragment(
        &self,
        host_addr: IpAddr,
        f: &ipv6::FragmentHeader,
        len: usize,
    ) -> Option<u32> {
        let v6 = self.hosts.get(&host_addr)?.persona.ipv6.as_ref()?;
        if !v6.fragment_errors {
            return None;
        }
        // In this order in Linux 7.2, when both apply.
        if usize::from(f.offset) * 8 + len > 65_535 {
            return u32::try_from(f.header_at.saturating_add(2)).ok();
        }
        if f.more && !len.is_multiple_of(8) {
            // The payload length of the fixed header.
            return Some(4);
        }
        None
    }

    /// Applies the persona's IPv6 option processing; false when the packet must go no further.
    fn accept_options(
        &mut self,
        now: Duration,
        p: &ipv6::Ipv6Packet<'_>,
        chain: &ipv6::Ipv6Chain<'_>,
        host_addr: IpAddr,
    ) -> bool {
        let Some(v6) = self
            .hosts
            .get(&host_addr)
            .and_then(|h| h.persona.ipv6.as_ref())
        else {
            return true;
        };
        let Some(spec) = v6.options.as_ref() else {
            return true;
        };
        let max = self.ext.max_ipv6_extension_headers;
        let rules = ipv6::OptionRules {
            recognised: &spec.recognised,
            max_padding: spec.max_padding,
            zero_padding: spec.zero_padding,
            max_options: spec.max_options,
            report_small_jumbo: spec.report_small_jumbo,
        };
        let (err, multicast) = match ipv6::check_options_with(p, max, &rules) {
            ipv6::OptionVerdict::Accept => return true,
            ipv6::OptionVerdict::FieldError { pointer } => {
                (Some(IcmpErr::Header { pointer }), false)
            }
            ipv6::OptionVerdict::Discard => (None, false),
            ipv6::OptionVerdict::Report { pointer, multicast } => {
                (Some(IcmpErr::Option { pointer }), multicast)
            }
            ipv6::OptionVerdict::MisplacedHopByHop { pointer } => {
                let answer = v6.unknown_next_header;
                (answer.then_some(IcmpErr::Protocol { pointer }), false)
            }
        };
        let (src, dst) = (IpAddr::V6(p.src), IpAddr::V6(p.dst));
        self.anomaly(Some(src), Some(dst), AnomalyKind::Ipv6OptionRefused);
        if let Some(err) = err
            && (multicast || !p.dst.is_multicast())
        {
            let ipm = IpMeta {
                src,
                dst: host_addr,
                ttl: p.hop_limit,
                tos: p.traffic_class,
                df: false,
                id: 0,
                total_length: u16::try_from(p.packet.len()).unwrap_or(u16::MAX),
                options: chain.extensions,
                raw_header: p.packet.get(..chain.payload_at).unwrap_or(&[]),
                packet: p.packet,
                version: 6,
                flow: p.flow_label,
            };
            self.icmp_error(now, &ipm, err);
        }
        false
    }

    /// A Packet Too Big: `data` quotes the packet that did not fit.
    fn packet_too_big(&mut self, now: Duration, local: IpAddr, mtu: u32, data: &[u8]) {
        // RFC 8201 §4: an MTU below the IPv6 minimum is not acted on.
        let Some(mtu) = u16::try_from(mtu.min(65_535)).ok().filter(|m| *m >= 1280) else {
            return;
        };
        // The quote may be cut short, so it is read field by field.
        let (Some(header), Some(quoted)) = (data.get(..ipv6::HEADER_LEN), data.get(40..48)) else {
            return;
        };
        let address = |at: usize| {
            header
                .get(at..at + 16)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(|b| IpAddr::V6(Ipv6Addr::from(b)))
        };
        let (Some(src), Some(dst)) = (address(8), address(24)) else {
            return;
        };
        let Some(&[b0, b1, b2, b3, b4, b5, b6, b7]) = quoted.first_chunk::<8>() else {
            return;
        };
        if header.first().map(|b| b >> 4) != Some(6) || src != local {
            return;
        }
        let protocol = header.get(6).copied().unwrap_or(0);
        let Some(h) = self.hosts.get_mut(&local) else {
            return;
        };
        let spec = h.persona.ipv6.as_ref().and_then(|v| v.path_mtu);
        let tcp_only = h
            .persona
            .ipv6
            .as_ref()
            .is_some_and(|v| v.path_mtu_discovery);
        if spec.is_none() && !tcp_only {
            return;
        }
        if spec.is_some_and(|s| mtu < s.min_mtu) {
            return;
        }
        let from = SocketAddr::new(local, u16::from_be_bytes([b0, b1]));
        let to = SocketAddr::new(dst, u16::from_be_bytes([b2, b3]));
        let seq = u32::from_be_bytes([b4, b5, b6, b7]);
        let mut conn = None;
        match protocol {
            ipv6::next::TCP => {
                // Only about data that is on its way (RFC 5927 §7.2).
                let next = spec.is_some_and(|s| s.quote_next_byte);
                let Some(&id) = self.by_tuple.get(&(from, to)) else {
                    return;
                };
                if !self.conns.get(&id).is_some_and(|c| c.quotable(seq, next)) {
                    return;
                }
                conn = Some(id);
            }
            ipv6::next::ICMPV6 if spec.is_some() && b0 == icmp6::kind::ECHO_REPLY => {}
            ipv6::next::UDP => {
                let Some(spec) = spec else {
                    return;
                };
                if !spec.udp_any_port && h.surface.udp.state(from.port()) != PortState::Open {
                    return;
                }
            }
            _ => return,
        }
        match spec {
            // Remembered per peer: everything sent there keeps within it.
            Some(spec) => {
                let link = h
                    .persona
                    .ipv6
                    .as_ref()
                    .and_then(|v| v.mtu)
                    .unwrap_or(u16::MAX);
                let lowered = h
                    .path_mtus
                    .learn(dst, mtu, link, &spec, now, self.ext.max_path_mtus);
                if let (Some(_), Some(id)) = (lowered, conn) {
                    self.with_conn(id, now, |c, ctx| c.resend_for_path(ctx));
                }
            }
            // This connection only.
            None => {
                if let Some(id) = conn {
                    // IPv6 and TCP headers without options.
                    let mss = mtu - 60;
                    self.with_conn(id, now, |c, ctx| c.path_mtu(ctx, seq, mss));
                }
            }
        }
    }

    /// Adds a fragment to its datagram; returns the datagram's first fragment and payload once
    /// complete. Reports overlaps, drops and limits.
    fn add_fragment(
        &mut self,
        now: Duration,
        key: FragKey,
        spec: &FragmentSpec,
        frag: Fragment<'_>,
    ) -> Option<(FirstFrag, Vec<u8>)> {
        let r = self.frags.add(now, key, spec, &self.ext, frag);
        let (peer, local) = (Some(key.src), Some(key.dst));
        if r.overlapped {
            self.anomaly(peer, local, AnomalyKind::FragmentOverlap);
        }
        if r.conflict {
            self.anomaly(peer, local, AnomalyKind::FragmentConflict);
        }
        if let Some(k) = r.dropped
            && k != AnomalyKind::FragmentOverlap
        {
            self.anomaly(peer, local, k);
        }
        if r.limited {
            self.limit(LimitKind::Reassembly, peer);
        }
        let congestion = r.congestion;
        let six = key.src.is_ipv6();
        r.complete.map(|(mut first, data)| {
            if congestion {
                // Into the second byte of the header: the TOS over IPv4, the low half of
                // the traffic class over IPv6.
                if let Some(b) = first.prefix.get_mut(1) {
                    *b |= if six { 0x30 } else { 0x03 };
                }
            }
            (first, data)
        })
    }

    /// Gives up on fragmented datagrams past their deadline, answering with time exceeded
    /// where the persona says so.
    fn expire_fragments(&mut self, now: Duration) {
        for e in self.frags.expire(now) {
            self.anomaly(
                Some(e.key.src),
                Some(e.key.dst),
                AnomalyKind::FragmentTimeout,
            );
            let Some(first) = e.first else {
                continue;
            };
            if !e.time_exceeded || !self.hosts.contains_key(&e.key.dst) {
                continue;
            }
            let (ttl, tos, df, id, flow) =
                match (ipv4::parse(&first.packet), ipv6::parse(&first.packet)) {
                    (Ok(p), _) => (p.header.ttl, p.header.tos, p.header.df(), p.header.id, 0),
                    (_, Ok(p)) => (p.hop_limit, p.traffic_class, false, 0, p.flow_label),
                    _ => continue,
                };
            let ipm = IpMeta {
                src: e.key.src,
                dst: e.key.dst,
                ttl,
                tos,
                df,
                id,
                total_length: u16::try_from(first.packet.len()).unwrap_or(u16::MAX),
                options: &[],
                raw_header: &[],
                packet: &first.packet,
                version: if e.key.dst.is_ipv6() { 6 } else { 4 },
                flow,
            };
            self.icmp_error(now, &ipm, IcmpErr::Reassembly);
        }
    }

    /// Sends an ICMP error about the packet of `ipm` in the destination host's address family.
    fn icmp_error(&mut self, now: Duration, ipm: &IpMeta<'_>, err: IcmpErr) -> bool {
        // Never about an ICMP error or an ICMPv6 redirect (RFC 1122 §3.2.2, RFC 4443 §2.4(e)),
        // and over IPv4 never about a fragment other than the first. The type of an ICMPv6
        // message can only be read where the message starts: not in a later fragment.
        let about_error = if ipm.dst.is_ipv4() {
            ipv4::parse(ipm.packet).is_ok_and(|p| {
                p.header.frag_offset != 0
                    || (p.header.protocol == 1
                        && p.payload
                            .first()
                            .is_some_and(|t| matches!(t, 3 | 4 | 5 | 11 | 12)))
            })
        } else {
            ipv6::parse(ipm.packet).is_ok_and(|p| {
                ipv6::walk(&p, self.ext.max_ipv6_extension_headers).is_ok_and(|c| {
                    c.protocol == ipv6::next::ICMPV6
                        && c.fragment.is_none_or(|f| f.offset == 0)
                        && c.payload.first().is_some_and(|t| *t < 128 || *t == 137)
                })
            })
        };
        if about_error {
            return false;
        }
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return false;
        };
        let req = ipm.req();
        if ipm.dst.is_ipv4() {
            let (kind, code, rest) = match err {
                IcmpErr::Unreachable(c) => (icmp::kind::DEST_UNREACHABLE, c, None),
                IcmpErr::Port => (icmp::kind::DEST_UNREACHABLE, icmp::unreach::PORT, None),
                IcmpErr::Protocol { .. } => (icmp::kind::DEST_UNREACHABLE, 2, None),
                // A bad IPv4 option: the pointer is the first of the four bytes.
                IcmpErr::Header { pointer } => (
                    icmp::kind::PARAMETER_PROBLEM,
                    0,
                    Some([u8::try_from(pointer).unwrap_or(u8::MAX), 0, 0, 0]),
                ),
                // IPv6 only.
                IcmpErr::Option { .. } | IcmpErr::HeaderChain => return false,
                IcmpErr::Reassembly => (icmp::kind::TIME_EXCEEDED, 1, None),
            };
            reply::icmp_error(
                h,
                &mut self.rng,
                &mut self.out,
                now,
                kind,
                code,
                rest,
                ipm.src,
                ipm.packet,
                req,
            )
        } else {
            let (kind, code, rest) = match err {
                IcmpErr::Unreachable(c) => {
                    (icmp6::kind::DEST_UNREACHABLE, v6_unreach_code(c), None)
                }
                IcmpErr::Port => (icmp6::kind::DEST_UNREACHABLE, icmp6::unreach::PORT, None),
                IcmpErr::Protocol { pointer } => (
                    icmp6::kind::PARAMETER_PROBLEM,
                    1,
                    Some(pointer.to_be_bytes()),
                ),
                IcmpErr::Option { pointer } => (
                    icmp6::kind::PARAMETER_PROBLEM,
                    2,
                    Some(pointer.to_be_bytes()),
                ),
                IcmpErr::Header { pointer } => (
                    icmp6::kind::PARAMETER_PROBLEM,
                    0,
                    Some(pointer.to_be_bytes()),
                ),
                IcmpErr::HeaderChain => (icmp6::kind::PARAMETER_PROBLEM, 3, None),
                IcmpErr::Reassembly => (icmp6::kind::TIME_EXCEEDED, 1, None),
            };
            reply::icmp6_error(
                h,
                &mut self.rng,
                &mut self.out,
                now,
                kind,
                code,
                rest,
                ipm.src,
                ipm.packet,
                req,
            )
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
        let refused = self.hosts.get(&ipm.dst).is_some_and(|h| {
            h.persona
                .tcp
                .option_filter
                .as_ref()
                .is_some_and(|f| f.refuses(seg.options))
        });
        if refused {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::TcpOptionsRefused);
            return;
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
        if port_state == PortState::Open
            && class == ProbeClass::Ack
            && !seg.header.flags.any(TcpFlags::SYN | TcpFlags::RST)
            && self.cookie_ack(now, ipm, &seg, &opts)
        {
            return;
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
        let Some(h) = self.hosts.get(&ipm.dst) else {
            return false;
        };
        match h.surface.filtered_reply {
            FilteredReply::Silent => false,
            FilteredReply::Unreachable(code) => {
                self.icmp_error(now, ipm, IcmpErr::Unreachable(code))
            }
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
        self.reply_on(now, class, r, ipm, seg, opts, reply::Flow::Stateless);
    }

    /// [`Stack::stateless`] on the flow label of `flow`.
    #[allow(clippy::too_many_arguments)]
    fn reply_on(
        &mut self,
        now: Duration,
        class: ReplyClass,
        r: &TcpReply,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        opts: &ParsedOptions,
        flow: reply::Flow,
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
            flow,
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
            ce: ipm.tos & 3 == 3,
            tos: ipm.tos,
        };
        let outcome = self.with_conn(id, now, |c, ctx| c.on_segment(ctx, &segin));
        let answer = match outcome {
            Some(Outcome::StatelessReply(class)) => Some((class, reply::Flow::Stateless)),
            Some(Outcome::ClosingReply(class, flow)) => Some((class, flow)),
            _ => None,
        };
        if let Some((class, flow)) = answer {
            let reply = self.hosts.get(&ipm.dst).and_then(|h| {
                let tcp = &h.persona.tcp;
                // A SYN that ends a half-open connection is answered as on a closed port.
                let rules = tcp.open_port.get(class);
                rules.or_else(|| tcp.closed_port.get(class)).cloned()
            });
            if let Some(ProbeReply::Reply(r)) = reply {
                self.reply_on(now, ReplyClass::OpenPortReset, &r, ipm, seg, opts, flow);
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
        let validation = &persona.tcp.syn_validation;
        if opts.malformed && (opts.broken || !validation.ignore_wrong_sized_options) {
            match &validation.malformed_options {
                MalformedPolicy::Accept => {}
                MalformedPolicy::Silent => return,
                MalformedPolicy::Reply(r) => {
                    self.stateless(now, ReplyClass::OpenPortReset, r, ipm, seg, opts);
                    return;
                }
            }
        }
        if !seg.payload.is_empty() {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::SynData);
        }
        let view = SynView {
            mss: validation.offered_mss(opts.mss),
            window_scale: opts.window_scale,
            sack_permitted: opts.sack_permitted,
            timestamp: opts.timestamp.is_some(),
            ecn_setup: seg.header.flags.has(TcpFlags::ECE | TcpFlags::CWR)
                && !(persona.tcp.syn_ack.ecn.refuse_ect_syn && ipm.tos & 0x03 != 0),
        };
        let cookies = persona.tcp.syn_cookies.as_ref();
        if cookies.is_some_and(|c| c.when == CookieWhen::Always) {
            self.cookie_syn_ack(now, ipm, seg, opts, view, client_syn);
            return;
        }
        let listener = self.listeners.entry(local).or_default();
        if listener.half_open + listener.queue.len() >= usize::from(persona.tcp.backlog) {
            self.limit(LimitKind::Backlog, Some(remote.ip()));
            if cookies.is_some() {
                self.cookie_syn_ack(now, ipm, seg, opts, view, client_syn);
                return;
            }
            if let ProbeReply::Reply(r) = &persona.tcp.on_backlog_full {
                self.stateless(now, ReplyClass::OpenPortReset, r, ipm, seg, opts);
            }
            return;
        }
        if let Err(kind) = self.admit(remote.ip(), true) {
            self.limit(kind, Some(remote.ip()));
            if cookies.is_some()
                && matches!(kind, LimitKind::HalfOpen | LimitKind::HalfOpenPerSource)
            {
                self.cookie_syn_ack(now, ipm, seg, opts, view, client_syn);
            }
            return;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let headroom = self.limits.max_buffered_bytes.saturating_sub(self.buffered);
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let iss = h.isn.next(&mut self.rng, now, local, remote);
        let ts_offset = h.ts.offset(&mut self.rng, local.ip(), remote.ip());
        let segin = SegIn {
            seq: seg.header.seq,
            ack: seg.header.ack,
            flags: seg.header.flags,
            window: seg.header.window,
            urgent: seg.header.urgent,
            opts,
            payload: seg.payload,
            ce: ipm.tos & 3 == 3,
            tos: ipm.tos,
        };
        let mut ctx = Ctx {
            now,
            ts_base: h.ts.value(now, 0),
            persona: &persona,
            max_reasm_segs: self.limits.max_reassembly_segments,
            max_sack_ranges: self.ext.max_sack_ranges,
            headroom: if persona.tcp.syn_data == SynDataPolicy::Discard {
                0
            } else {
                headroom
            },
            out: Vec::new(),
            anomalies: Vec::new(),
        };
        let init = ConnInit {
            id,
            local,
            remote,
            iss,
            ts_offset,
            persona: persona.clone(),
            ts_clock: h.ts.clone(),
            own_mss: h.own_mss_to(remote.ip(), now),
        };
        let mut conn = Conn::passive(init, &segin, view, &mut ctx);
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
                conn.flow(),
            );
        }
        self.buffered = self.buffered.saturating_add(conn.buffered());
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

    // -----------------------------------------------------------------------------------------
    // SYN cookies
    // -----------------------------------------------------------------------------------------

    fn cookie_counter(now: Duration, spec: &SynCookieSpec) -> u64 {
        let ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        ms / u64::from(spec.period_ms.max(1))
    }

    fn cookie_value(
        key: (u64, u64),
        spec: &SynCookieSpec,
        local: SocketAddr,
        remote: SocketAddr,
        peer_isn: u32,
        counter: u64,
        mss_idx: u32,
    ) -> u32 {
        let cb = u32::from(spec.counter_bits.clamp(1, 8));
        let mb = u32::from(spec.mss_bits.min(4));
        let hb = 32 - cb - mb;
        let h = keyed_hash(
            key,
            &[
                &ip_bytes(local.ip()),
                &local.port().to_be_bytes(),
                &ip_bytes(remote.ip()),
                &remote.port().to_be_bytes(),
                &counter.to_be_bytes(),
            ],
        );
        let hmask = (1u32 << hb) - 1;
        let low = ((h & 0xffff_ffff) as u32).wrapping_add(peer_isn) & hmask;
        let cmask = (1u32 << cb) - 1;
        let c = ((counter & u64::from(cmask)) as u32) << (32 - cb);
        let m = if mb == 0 {
            0
        } else {
            (mss_idx & ((1u32 << mb) - 1)) << hb
        };
        c | m | low
    }

    /// Timestamp offset of a cookie connection: recomputable from the tuple alone.
    fn cookie_ts_offset(&mut self, h_addr: IpAddr, local: SocketAddr, remote: SocketAddr) -> u32 {
        let Some(h) = self.hosts.get(&h_addr) else {
            return 0;
        };
        if h.persona.tcp.timestamps.offset == TsOffset::RandomPerConnection {
            let v = keyed_hash(
                h.cookie_key,
                &[
                    b"ts",
                    &ip_bytes(local.ip()),
                    &local.port().to_be_bytes(),
                    &ip_bytes(remote.ip()),
                    &remote.port().to_be_bytes(),
                ],
            );
            (v & 0xffff_ffff) as u32
        } else {
            h.ts.offset(&mut self.rng, local.ip(), remote.ip())
        }
    }

    /// Answers a SYN with a stateless SYN-ACK whose sequence number is a cookie.
    fn cookie_syn_ack(
        &mut self,
        now: Duration,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        opts: &ParsedOptions,
        view: SynView,
        client_syn: Option<Arc<ClientSyn>>,
    ) {
        let local = SocketAddr::new(ipm.dst, seg.header.dst_port);
        let remote = SocketAddr::new(ipm.src, seg.header.src_port);
        let ts_offset = self.cookie_ts_offset(ipm.dst, local, remote);
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let persona = h.persona.clone();
        let Some(spec) = persona.tcp.syn_cookies.as_ref() else {
            return;
        };
        let sa = &persona.tcp.syn_ack;
        let v = &persona.tcp.syn_validation;
        let own = h.own_mss_to(remote.ip(), now);
        let peer_mss = view
            .mss
            .unwrap_or_else(|| persona.default_peer_mss(remote.ip()))
            .max(v.min_peer_mss);
        let idx = persona
            .cookie_mss_table(remote.ip(), spec)
            .iter()
            .rposition(|m| *m <= peer_mss)
            .unwrap_or(0);
        let counter = Self::cookie_counter(now, spec);
        let iss = Self::cookie_value(
            h.cookie_key,
            spec,
            local,
            remote,
            seg.header.seq,
            counter,
            u32::try_from(idx).unwrap_or(0),
        );
        let layout = spec.syn_ack_options.as_ref().unwrap_or(&sa.options);
        let tsecr = match sa.tsecr {
            TsEcrRule::Echo => opts.timestamp.map(|t| t.0).unwrap_or(0),
            TsEcrRule::Zero => 0,
        };
        let mut tsval = h.ts.value(now, ts_offset);
        if spec.options_in_timestamp && view.timestamp {
            let ws = u32::from(view.window_scale.map_or(0x0f, |w| w.min(14)));
            let bits =
                ws | (u32::from(view.sack_permitted) << 4) | (u32::from(view.ecn_setup) << 5);
            let base = tsval;
            tsval = (base & !0x3f) | bits;
            if conn::seq_gt(tsval, base) {
                tsval = tsval.wrapping_sub(64);
            }
        }
        let mss = if sa.mss.clamp_to_peer {
            view.mss.map_or(own, |m| m.min(own))
        } else {
            own
        };
        let values = OptionValues {
            mss,
            window_scale: sa.window_scale,
            timestamp: (tsval, tsecr),
            sack_blocks: SackBlocks::default(),
        };
        let kept = spec.options_in_timestamp && view.timestamp;
        let view = SynView {
            window_scale: view.window_scale.filter(|_| kept),
            sack_permitted: view.sack_permitted && kept,
            ecn_setup: view.ecn_setup && kept,
            ..view
        };
        let rendered = layout.render(&view, &values);
        let mut flags = TcpFlags::SYN | TcpFlags::ACK;
        if view.ecn_setup {
            flags |= sa.ecn.setup_reply.0;
        }
        let out = conn::SegOut {
            seq: iss,
            ack: seg.header.seq.wrapping_add(1),
            flags: TcpFlags(flags),
            window: conn::eval_window(&sa.window, &view, own, peer_mss),
            x2: sa.quirks.x2,
            urgent: conn::urgent_value(sa.quirks.urgent, seg.header.urgent),
            options: rendered.bytes,
            payload: Vec::new(),
            class: ReplyClass::SynAck,
            ect: false,
            tos: 0,
        };
        reply::send_tcp(
            h,
            &mut self.rng,
            &mut self.out,
            local,
            remote,
            &out,
            None,
            None,
            reply::Flow::Fresh,
        );
        if let Some(cs) = client_syn {
            let key = (local, remote);
            if self.cookie_syns.insert(key, cs).is_none() {
                self.cookie_order.push_back(key);
            }
            while self.cookie_syns.len() > self.ext.max_cookie_syns {
                match self.cookie_order.pop_front() {
                    Some(k) => {
                        self.cookie_syns.remove(&k);
                    }
                    None => break,
                }
            }
        }
    }

    /// Completes a SYN-cookie handshake when `seg` (an ACK matching no connection on an open
    /// port) acknowledges a valid cookie. Returns true when the segment was consumed.
    fn cookie_ack(
        &mut self,
        now: Duration,
        ipm: &IpMeta<'_>,
        seg: &TcpSegment<'_>,
        opts: &ParsedOptions,
    ) -> bool {
        let local = SocketAddr::new(ipm.dst, seg.header.dst_port);
        let remote = SocketAddr::new(ipm.src, seg.header.src_port);
        let Some(h) = self.hosts.get(&ipm.dst) else {
            return false;
        };
        let persona = h.persona.clone();
        let Some(spec) = persona.tcp.syn_cookies.as_ref() else {
            return false;
        };
        let cookie = seg.header.ack.wrapping_sub(1);
        let peer_isn = seg.header.seq.wrapping_sub(1);
        let cb = u32::from(spec.counter_bits.clamp(1, 8));
        let mb = u32::from(spec.mss_bits.min(4));
        let hb = 32 - cb - mb;
        let cmask = (1u32 << cb) - 1;
        let current = Self::cookie_counter(now, spec);
        let age = ((current as u32) & cmask).wrapping_sub(cookie >> (32 - cb)) & cmask;
        if age >= u32::from(spec.valid_periods) {
            return false;
        }
        let counter = current.saturating_sub(u64::from(age));
        let idx = if mb == 0 {
            0
        } else {
            (cookie >> hb) & ((1u32 << mb) - 1)
        };
        let Some(&mss) = persona
            .cookie_mss_table(remote.ip(), spec)
            .get(usize::try_from(idx).unwrap_or(usize::MAX))
        else {
            return false;
        };
        if Self::cookie_value(h.cookie_key, spec, local, remote, peer_isn, counter, idx) != cookie {
            return false;
        }
        let listener_full = self
            .listeners
            .get(&local)
            .is_some_and(|l| l.queue.len() >= usize::from(persona.tcp.backlog));
        if listener_full {
            self.limit(LimitKind::Backlog, Some(remote.ip()));
            return true;
        }
        if let Err(kind) = self.admit(remote.ip(), false) {
            self.limit(kind, Some(remote.ip()));
            return true;
        }
        let (ws, sack, ecn) = match opts.timestamp {
            Some((_, tsecr)) if spec.options_in_timestamp => {
                let w = tsecr & 0x0f;
                (
                    (w != 0x0f).then_some(u8::try_from(w).unwrap_or(0)),
                    tsecr & 0x10 != 0,
                    tsecr & 0x20 != 0,
                )
            }
            _ => (None, false, false),
        };
        let view = SynView {
            mss: Some(mss),
            window_scale: ws,
            sack_permitted: sack,
            timestamp: opts.timestamp.is_some(),
            ecn_setup: ecn,
        };
        let ts_offset = self.cookie_ts_offset(ipm.dst, local, remote);
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let Some(h) = self.hosts.get(&ipm.dst) else {
            return true;
        };
        let layout = spec
            .syn_ack_options
            .clone()
            .unwrap_or_else(|| persona.tcp.syn_ack.options.clone());
        let segin = SegIn {
            seq: seg.header.seq,
            ack: seg.header.ack,
            flags: seg.header.flags,
            window: seg.header.window,
            urgent: seg.header.urgent,
            opts,
            payload: seg.payload,
            ce: ipm.tos & 3 == 3,
            tos: ipm.tos,
        };
        let mut ctx = Ctx {
            now,
            ts_base: h.ts.value(now, 0),
            persona: &persona,
            max_reasm_segs: self.limits.max_reassembly_segments,
            max_sack_ranges: self.ext.max_sack_ranges,
            headroom: 0,
            out: Vec::new(),
            anomalies: Vec::new(),
        };
        let init = ConnInit {
            id,
            local,
            remote,
            iss: cookie,
            ts_offset,
            persona: persona.clone(),
            ts_clock: h.ts.clone(),
            own_mss: h.own_mss_to(remote.ip(), now),
        };
        let mut conn = Conn::from_cookie(init, &segin, view, &layout, &mut ctx);
        conn.client_syn = self.cookie_syns.remove(&(local, remote));
        self.cookie_order.retain(|k| *k != (local, remote));
        self.conns.insert(id, conn);
        self.by_tuple.insert((local, remote), id);
        self.sources.entry(remote.ip()).or_default().conns += 1;
        self.listeners.entry(local).or_default();
        self.after_conn(id, false);
        // The ACK may carry data or a FIN.
        if !seg.payload.is_empty() || seg.header.flags.any(TcpFlags::FIN) {
            self.with_conn(id, now, |c, ctx| c.on_segment(ctx, &segin));
        }
        true
    }

    /// Checks global and per-source limits for a new connection; recycles TIME-WAIT if needed.
    fn admit(&mut self, peer: IpAddr, half_open: bool) -> Result<(), LimitKind> {
        if self.conns.len() >= self.limits.max_connections && !self.recycle_time_wait() {
            return Err(LimitKind::Connections);
        }
        if half_open && self.half_open >= self.limits.max_half_open {
            return Err(LimitKind::HalfOpen);
        }
        let s = self.sources.get(&peer);
        if half_open && s.is_some_and(|s| s.half_open >= self.limits.max_half_open_per_source) {
            return Err(LimitKind::HalfOpenPerSource);
        }
        if s.is_some_and(|s| s.conns >= self.limits.max_connections_per_source) {
            return Err(LimitKind::ConnectionsPerSource);
        }
        Ok(())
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
        let persona = conn.persona.clone();
        let before = conn.buffered();
        let was_half_open = conn.is_half_open();
        conn.path_mss = match conn.remote.ip() {
            peer @ IpAddr::V4(_) => {
                let learned = host.path_mtus.get(peer, now).map(|l| l.mtu);
                let mtu = persona.ip.mtu.into_iter().chain(learned).min();
                // IPv4 and TCP headers without options.
                mtu.map(|m| m.saturating_sub(40))
            }
            // IPv6 and TCP headers without options.
            peer @ IpAddr::V6(_) => host.mtu6(peer, now).map(|m| m.saturating_sub(60)),
        };
        let mut ctx = Ctx {
            now,
            ts_base: conn.ts_clock.value(now, 0),
            persona: &persona,
            max_reasm_segs: self.limits.max_reassembly_segments,
            max_sack_ranges: self.ext.max_sack_ranges,
            headroom: self.limits.max_buffered_bytes.saturating_sub(self.buffered),
            out: Vec::new(),
            anomalies: Vec::new(),
        };
        let r = f(conn, &mut ctx);
        let segs = std::mem::take(&mut ctx.out);
        for kind in std::mem::take(&mut ctx.anomalies) {
            self.out.event(NetEvent::Anomaly(Anomaly {
                peer: Some(conn.remote.ip()),
                local: Some(conn.local.ip()),
                kind,
            }));
        }
        let after = conn.buffered();
        self.buffered = self.buffered.saturating_sub(before).saturating_add(after);
        let (local, remote, flow) = (conn.local, conn.remote, conn.flow());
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
                flow,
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
            // As a kernel takes a dead socket out of its table although the application
            // still holds it: what arrives for these addresses is for no connection.
            if self.by_tuple.get(&(c.local, c.remote)) == Some(&id) {
                self.by_tuple.remove(&(c.local, c.remote));
            }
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
        // Another connection may hold these addresses by now.
        if self.by_tuple.get(&(c.local, c.remote)) == Some(&id) {
            self.by_tuple.remove(&(c.local, c.remote));
        }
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
        if d.length_mismatch {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::UdpLengthMismatch);
        }
        // What the length field covers is what is checked and delivered; a length that cannot
        // be true drops the datagram.
        let Some(covered) = udp::covered(ipm.src, l4) else {
            return;
        };
        if !udp::checksum_ok(ipm.src, ipm.dst, covered) {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::BadUdpChecksum);
            return;
        }
        let payload = covered.get(udp::HEADER_LEN..).unwrap_or(&[]);
        // What lies past the datagram is cut off, from what an error quotes too (Linux).
        let past = l4.len().saturating_sub(covered.len());
        let ipm = &IpMeta {
            packet: ipm
                .packet
                .get(..ipm.packet.len().saturating_sub(past))
                .unwrap_or(ipm.packet),
            ..*ipm
        };
        let local = SocketAddr::new(ipm.dst, d.dst_port);
        let remote = SocketAddr::new(ipm.src, d.src_port);
        let Some(h) = self.hosts.get(&ipm.dst) else {
            return;
        };
        let state = h.surface.udp.state(d.dst_port);
        let closed_reply = h.persona.udp.closed_port;
        let replied = match state {
            PortState::Open => {
                self.out.app.push(AppEvent::Datagram(Datagram {
                    local,
                    remote,
                    payload: Bytes::copy_from_slice(payload),
                }));
                false
            }
            PortState::Closed => match closed_reply {
                UdpClosedReply::PortUnreachable => self.icmp_error(now, ipm, IcmpErr::Port),
                UdpClosedReply::Silent => false,
            },
            PortState::Filtered => self.filtered_reply(now, ipm),
        };
        self.out.event(NetEvent::Udp(UdpSeen {
            peer: remote,
            local,
            port_state: state,
            payload_len: payload.len(),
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
        let aborts = self.hosts.get(&ipm.dst).is_some_and(|h| {
            h.persona
                .tcp
                .connection
                .half_open_icmp_aborts
                .contains(&[m.kind, m.code])
        });
        if aborts {
            self.abort_half_open_quoted(now, ipm.dst, m.data);
        }
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let persona = h.persona.clone();
        let replied = match m.kind {
            // "Fragmentation needed and DF set" (RFC 1191 §4).
            icmp::kind::DEST_UNREACHABLE if m.code == 4 && persona.ip.path_mtu.is_some() => {
                let reported = u16::from_be_bytes([m.rest[2], m.rest[3]]);
                self.fragmentation_needed(now, ipm.dst, reported, m.data);
                false
            }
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

    /// An IPv4 router could not forward a packet of `local` that it quotes.
    fn fragmentation_needed(&mut self, now: Duration, local: IpAddr, reported: u16, quoted: &[u8]) {
        // The quote need not hold the whole packet: the header and 8 bytes (RFC 792).
        let Some(&[first, _, _, _, _, _, frag_hi, frag_lo, _, protocol]) = quoted.get(..10) else {
            return;
        };
        let header = usize::from(first & 0x0f) * 4;
        let address = |at: usize| {
            let four = quoted.get(at..)?.first_chunk::<4>()?;
            Some(Ipv4Addr::from(*four))
        };
        let (Some(src), Some(dst), Some(l4)) = (address(12), address(16), quoted.get(header..))
        else {
            return;
        };
        let later_fragment = u16::from_be_bytes([frag_hi, frag_lo]) & 0x1fff != 0;
        if first >> 4 != 4 || header < 20 || IpAddr::V4(src) != local || later_fragment {
            return;
        }
        let Some(&[b0, b1, b2, b3, b4, b5, b6, b7]) = l4.first_chunk::<8>() else {
            return;
        };
        let Some(h) = self.hosts.get_mut(&local) else {
            return;
        };
        let Some(spec) = h.persona.ip.path_mtu else {
            return;
        };
        let mut resend = None;
        match protocol {
            ipv4::proto::ICMP if b0 == icmp::kind::ECHO_REPLY => {}
            ipv4::proto::UDP => {
                let port = u16::from_be_bytes([b0, b1]);
                let open = h.surface.udp.state(port) == PortState::Open;
                if !spec.udp_any_port && !open {
                    return;
                }
            }
            ipv4::proto::TCP => {
                let from = SocketAddr::new(local, u16::from_be_bytes([b0, b1]));
                let to = SocketAddr::new(IpAddr::V4(dst), u16::from_be_bytes([b2, b3]));
                let seq = u32::from_be_bytes([b4, b5, b6, b7]);
                // Only about data that is on its way (RFC 5927 §7.2).
                let Some(&id) = self.by_tuple.get(&(from, to)) else {
                    return;
                };
                let next = spec.quote_next_byte;
                if !self.conns.get(&id).is_some_and(|c| c.quotable(seq, next)) {
                    return;
                }
                resend = Some(id);
            }
            _ => return,
        }
        let link = h.persona.ip.mtu.unwrap_or(u16::MAX);
        let lowered = h.path_mtus.learn(
            IpAddr::V4(dst),
            reported,
            link,
            &spec,
            now,
            self.ext.max_path_mtus,
        );
        if let (Some(_), Some(id)) = (lowered, resend) {
            self.with_conn(id, now, |c, ctx| c.resend_for_path(ctx));
        }
    }

    /// An ICMP error quoting a segment of ours, one that removes a half-open connection:
    /// `quoted` has to name its ports and the sequence number of its SYN-ACK.
    fn abort_half_open_quoted(&mut self, now: Duration, local: IpAddr, quoted: &[u8]) {
        let parts = match (local, quoted.first().map(|b| b >> 4)) {
            (IpAddr::V4(_), Some(4)) => {
                let header = usize::from(quoted.first().map_or(0, |b| b & 0x0f)) * 4;
                let address = |at: usize| {
                    let four = quoted.get(at..)?.first_chunk::<4>()?;
                    Some(IpAddr::V4(Ipv4Addr::from(*four)))
                };
                (quoted.get(9) == Some(&ipv4::proto::TCP) && header >= ipv4::MIN_HEADER_LEN)
                    .then(|| Some((address(12)?, address(16)?, quoted.get(header..)?)))
                    .flatten()
            }
            (IpAddr::V6(_), Some(6)) => {
                let address = |at: usize| {
                    let sixteen = quoted.get(at..)?.first_chunk::<16>()?;
                    Some(IpAddr::V6(Ipv6Addr::from(*sixteen)))
                };
                (quoted.get(6) == Some(&ipv6::next::TCP))
                    .then(|| Some((address(8)?, address(24)?, quoted.get(ipv6::HEADER_LEN..)?)))
                    .flatten()
            }
            _ => None,
        };
        let Some((source, destination, l4)) = parts else {
            return;
        };
        let Some(&[s0, s1, d0, d1, q0, q1, q2, q3]) = l4.first_chunk::<8>() else {
            return;
        };
        if source != local {
            return;
        }
        let from = SocketAddr::new(local, u16::from_be_bytes([s0, s1]));
        let to = SocketAddr::new(destination, u16::from_be_bytes([d0, d1]));
        let seq = u32::from_be_bytes([q0, q1, q2, q3]);
        if let Some(&id) = self.by_tuple.get(&(from, to)) {
            self.with_conn(id, now, |c, _| c.abort_half_open(seq));
        }
    }

    /// ICMPv6 addressed to a served host (`dst_raw` is the packet's own destination, which is
    /// the solicited-node group for a multicast neighbour solicitation).
    fn on_icmp6(
        &mut self,
        now: Duration,
        ipm: &IpMeta<'_>,
        dst_raw: Ipv6Addr,
        hop_limit: u8,
        l4: &[u8],
    ) {
        let m = match icmp::parse(l4) {
            Ok(m) => m,
            Err(e) => {
                self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::Malformed(e));
                return;
            }
        };
        let IpAddr::V6(src6) = ipm.src else {
            return;
        };
        if !icmp6::checksum_ok(src6, dst_raw, l4) {
            self.anomaly(Some(ipm.src), Some(ipm.dst), AnomalyKind::BadIcmpChecksum);
            return;
        }
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let persona = h.persona.clone();
        let Some(v6) = persona.ipv6.as_ref() else {
            return;
        };
        if persona
            .tcp
            .connection
            .half_open_icmp6_aborts
            .contains(&[m.kind, m.code])
        {
            self.abort_half_open_quoted(now, ipm.dst, m.data);
        }
        let Some(h) = self.hosts.get_mut(&ipm.dst) else {
            return;
        };
        let replied = match m.kind {
            // The code is ignored on receipt (RFC 4443 §3.2).
            icmp6::kind::PACKET_TOO_BIG if v6.path_mtu_discovery || v6.path_mtu.is_some() => {
                self.packet_too_big(now, ipm.dst, u32::from_be_bytes(m.rest), m.data);
                false
            }
            icmp6::kind::ECHO_REQUEST if h.surface.icmp_echo && !dst_raw.is_multicast() => {
                reply::icmp6_echo_reply(
                    h,
                    &mut self.rng,
                    &mut self.out,
                    now,
                    ipm.src,
                    &m,
                    ipm.req(),
                )
            }
            icmp6::kind::NEIGHBOR_SOLICITATION => {
                // Validity checks of RFC 4861 §7.1.1.
                let ns = icmp6::parse_solicitation(m.data);
                let dad = src6.is_unspecified();
                let valid = match &ns {
                    Some(ns) => {
                        hop_limit == 255
                            && m.code == 0
                            && !ns.malformed_options
                            && !ns.target.is_multicast()
                            && IpAddr::V6(ns.target) == ipm.dst
                            && (!dad
                                || (ns.source_lla.is_none()
                                    && dst_raw == ipv6::solicited_node(ns.target)))
                    }
                    None => false,
                };
                match (ns, &v6.neighbor) {
                    (Some(ns), Some(spec)) if valid && (!dad || spec.answer_dad) => {
                        reply::neighbor_advert(
                            h,
                            &mut self.rng,
                            &mut self.out,
                            spec,
                            src6,
                            &ns,
                            dst_raw.is_multicast(),
                            ipm.req(),
                        );
                        true
                    }
                    (_, _) if !valid => {
                        self.anomaly(
                            Some(ipm.src),
                            Some(ipm.dst),
                            AnomalyKind::BadNeighborSolicitation,
                        );
                        false
                    }
                    _ => false,
                }
            }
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
        if !self.hosts.contains_key(&local.ip()) || local.is_ipv6() != remote.is_ipv6() {
            return Err(ConnError::AddrUnavailable);
        }
        if self.by_tuple.contains_key(&(local, remote)) {
            return Err(ConnError::AddrUnavailable);
        }
        if let Err(kind) = self.admit(remote.ip(), false) {
            self.limit(kind, Some(remote.ip()));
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
            max_sack_ranges: self.ext.max_sack_ranges,
            headroom: 0,
            out: Vec::new(),
            anomalies: Vec::new(),
        };
        let init = ConnInit {
            id,
            local,
            remote,
            iss,
            ts_offset,
            persona: persona.clone(),
            ts_clock: h.ts.clone(),
            own_mss: h.own_mss_to(remote.ip(), now),
        };
        let conn = Conn::active(init, &mut ctx);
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
                conn.flow(),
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

    /// The bytes left before the urgent mark (zero: the next read starts there), for a caller
    /// that joins reads and must keep that boundary.
    pub(crate) fn urgent_mark(&self, id: ConnId) -> Option<usize> {
        self.conns.get(&id).and_then(|c| c.urgent_mark())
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
    /// Like written data, the FIN leaves at the next [`Stack::poll`] or packet.
    pub fn close(&mut self, id: ConnId) {
        let now = self.last_now;
        self.with_conn(id, now, |c, ctx| c.app_close(ctx));
        self.mark_pending(id);
    }

    /// Resets and releases the connection.
    pub fn abort(&mut self, id: ConnId) {
        let now = self.last_now;
        self.with_conn(id, now, |c, ctx| {
            c.app_abort(ctx);
            c.app_attached = false;
        });
    }

    /// Turns Nagle's algorithm off (`true`) or back to the persona's setting (`false`) for one
    /// connection, like `TCP_NODELAY`.
    pub fn set_nodelay(&mut self, id: ConnId, nodelay: bool) -> Result<(), ConnError> {
        let c = self.conns.get_mut(&id).ok_or(ConnError::NotFound)?;
        c.set_nodelay(nodelay);
        self.mark_pending(id);
        Ok(())
    }

    /// Queues `data` as urgent data (`MSG_OOB`): the urgent pointer marks its last byte per
    /// the persona's urgent convention. Returns how much was accepted.
    pub fn send_urgent(&mut self, id: ConnId, data: &[u8]) -> Result<usize, ConnError> {
        let headroom = self.limits.max_buffered_bytes.saturating_sub(self.buffered);
        let c = self.conns.get_mut(&id).ok_or(ConnError::NotFound)?;
        let n = c.app_send_urgent(data, headroom)?;
        self.buffered = self.buffered.saturating_add(n);
        self.mark_pending(id);
        Ok(n)
    }

    /// Takes the urgent byte held out of band, when the persona keeps urgent data out of band
    /// and one has arrived.
    pub fn recv_urgent(&mut self, id: ConnId) -> Result<Option<u8>, ConnError> {
        let c = self.conns.get_mut(&id).ok_or(ConnError::NotFound)?;
        Ok(c.app_recv_urgent())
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
        // No system sends to port 0, whatever source a datagram claimed.
        if remote.is_ipv6() != local.is_ipv6() || remote.port() == 0 {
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

/// What an error about the IPv6 packet `p` needs to know of it.
fn ip6_meta<'a>(
    p: &ipv6::Ipv6Packet<'a>,
    chain: &ipv6::Ipv6Chain<'a>,
    src: IpAddr,
    dst: IpAddr,
) -> IpMeta<'a> {
    IpMeta {
        src,
        dst,
        ttl: p.hop_limit,
        tos: p.traffic_class,
        df: false,
        id: chain.fragment.map_or(0, |f| (f.id & 0xffff) as u16),
        total_length: u16::try_from(p.packet.len()).unwrap_or(u16::MAX),
        options: chain.extensions,
        raw_header: p.packet.get(..chain.payload_at).unwrap_or(&[]),
        packet: p.packet,
        version: 6,
        flow: p.flow_label,
    }
}

fn martian(a: Ipv4Addr) -> bool {
    a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_loopback()
}

fn martian6(a: Ipv6Addr) -> bool {
    a.is_unspecified() || a.is_multicast() || a.is_loopback() || a.to_ipv4_mapped().is_some()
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
