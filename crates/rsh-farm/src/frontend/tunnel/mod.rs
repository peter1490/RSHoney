//! `frontend.kind: tunnel`: thin sensors forward the packets addressed to decoy addresses
//! through WireGuard tunnels (rsh-edge); the node terminates them in a userspace TCP/IP stack
//! (rsh-netstack) that answers with each decoy's stack persona, and feeds the same session
//! pipeline as the socket frontend, with the true source and the original destination.
//!
//! ```text
//!  attacker ──▶ sensor (rsh-edge, captures decoy addresses)
//!                 │ WireGuard/UDP
//!                 ▼
//!  node: hub (UDP socket the node binds) ─▶ dispatcher ─▶ stack of 192.0.2.10 ─▶ node pipeline
//!                 ▲                          │ guards       stack of 192.0.2.11 ─▶ …
//!                 └──── egress guard ◀───────┴────────────── replies
//! ```
//!
//! **Inbound** (dispatcher, per packet from the hub): size bound, per-sensor rate, the
//! destination must be a decoy address the carrying sensor owns (an address two sensors claim
//! is dropped from both), the source must be answerable (not a martian, not a decoy address),
//! the address must have a running stack, the reflection guard must have room, the stack's
//! queue must have room. Every refusal is counted (`rsh_farm_tunnel_dropped_*`).
//!
//! **Egress** (every packet a stack sends, [`flows`]): only to a remote address that sent to
//! that decoy address through a sensor within `flow_idle_ms`, only through that sensor, and
//! packets a spoofed source could trigger (SYN-ACK, RST, ICMP, UDP) only within the
//! amplification budget (`amplification_allowance_bytes + amplification_ratio × bytes in`).
//! On an address whose stack persona draws predictable initial sequence numbers
//! ([`flows::predictable_isn`]), a spoofer can complete a handshake blind, so segments of
//! established connections count against the same budget too, for the life of the flow.
//! The node therefore never sends a packet to an address that did not first send it one
//! through a known sensor.
//!
//! **Sensors** come from the desired state (`sensors`, filtered by group; `retired` or absent
//! means cut) and/or the configuration. At every reconcile the hub authorises new keys and
//! revokes removed or re-keyed ones (their flows are forgotten at once). A revoked key
//! authorised again (a sensor back from `retired`, a key rotation undone) is reinstated on
//! the running hub (`HubHandle::reinstate`: the revocation is lifted and the sensor added in
//! one step); no other sensor's session is touched. Hub events (up, down, roamed,
//! heartbeat) and the node's own decisions are [`TunnelEvent`]s, published on the bus as
//! `rshoney.tunnel` once the node calls [`TunnelFrontend::publish_events`].
//!
//! **Client SYNs** of connections to open ports are kept (bounded, `limits.client_syns_kept`)
//! until the connection is handed to the node, which attaches it to the session's
//! connection-open event: the raw material of a passive TCP fingerprint.
//!
//! **Stacks**: one per decoy address (so that one address's queue, limits and failures never
//! touch another's); its open ports are the decoy's endpoints, the rest of its surface comes
//! from `frontend.tunnel.surface`, its persona from the catalogue (`netstack` descriptors,
//! chosen by [`sensors::stack_personas`]), IPv4 and IPv6 alike (an IPv6 address needs a
//! persona that describes IPv6). Changes apply to the running stack: ports opened or closed
//! through `NetStack::set_surface` (with their accept and datagram loops), a new persona
//! through `NetStack::set_persona` (connections in progress keep theirs; the uptime, IP ID
//! and ISN generators carry on), so live connections survive every change but the address's
//! removal. Data listeners (FTP passive mode) are ports of the address's own stack, opened
//! in its surface while they live. Accepted connections carry the stack's abort handle: a
//! session that ends in a reset sends a real RST.

pub mod check;
pub mod config;
pub mod events;
pub mod flows;
mod host;
pub mod sensors;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rsh_base::{BoxFuture, Env, Transport};
use rsh_core::fleet::DesiredState;
use rsh_core::ports::EventSink;
use rsh_edge::hub::{HubCounters, HubError, SensorEntry, SensorStatus};
use rsh_edge::keys::PublicKey;
use rsh_edge::{EdgeEvent, EdgeObserver, Hub, HubConfig, HubHandle, HubPacket, HubReceiver};
use rsh_netstack::bridge::NetStack;
use rsh_netstack::{ClientSyn, NetPersona};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use config::TunnelConfig;
pub use events::{SensorOrigin, TunnelEvent, TunnelMetrics};

use self::events::{BusOut, EventLog};
use self::flows::{Bucket, EgressRefusal, FlowLimits, FlowStats, FlowTable};
use self::host::{QueueKey, StackSpec};
use self::sensors::{Owner, PlannedSensor};
use super::data::{DataBinder, DataSocket, SocketDataBinder};
use super::socket::SocketFrontend;
use super::{Endpoint, EndpointStatus, Frontend, FrontendCounters, Inbound};
use crate::catalog::Catalog;
use crate::config::FrontendConfig;
use crate::error::FarmError;
use crate::safety::KilledSensors;

/// How often the dispatcher sweeps idle flows and snapshots the hub's counters.
const HOUSEKEEPING: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct Counters {
    accepted: AtomicU64,
    datagrams: AtomicU64,
    datagrams_dropped: AtomicU64,
}

/// State shared by the dispatcher, the stacks' devices and the frontend.
pub(crate) struct Shared {
    cfg: TunnelConfig,
    env: Arc<dyn Env>,
    metrics: Arc<TunnelMetrics>,
    events: Arc<EventLog>,
    /// The running hub (replaced when the hub restarts in place).
    hub: RwLock<HubHandle>,
    flows: Mutex<FlowTable>,
    routes: RwLock<HashMap<IpAddr, Owner>>,
    queues: RwLock<HashMap<QueueKey, mpsc::Sender<Bytes>>>,
    specs: RwLock<HashMap<IpAddr, StackSpec>>,
    /// The running stack of every served address.
    nets: RwLock<HashMap<IpAddr, NetStack>>,
    /// Serialises surface changes (endpoints and data listeners of one address).
    surface_lock: tokio::sync::Mutex<()>,
    data_reserved: Mutex<HashSet<(IpAddr, u16)>>,
    data_open: AtomicUsize,
    buckets: Mutex<HashMap<Arc<str>, Bucket>>,
    not_owned_last: Mutex<HashMap<Arc<str>, Duration>>,
    hub_snapshot: Mutex<Option<(HubCounters, u64)>>,
    counters: Counters,
    syns: Mutex<SynTable>,
}

/// Client SYNs waiting for their connection, keyed (peer, decoy address and port), oldest
/// first.
#[derive(Debug, Default)]
struct SynTable {
    map: HashMap<(SocketAddr, SocketAddr), Box<ClientSyn>>,
    order: std::collections::VecDeque<(SocketAddr, SocketAddr)>,
}

impl Shared {
    fn event(&self, e: TunnelEvent) {
        self.events.push(e, &self.metrics);
    }

    fn hub(&self) -> HubHandle {
        self.hub.read().clone()
    }

    /// Keeps the first SYN of a connection attempt until the connection reaches the node.
    fn keep_syn(&self, syn: &ClientSyn) {
        let cap = self.cfg.limits.client_syns_kept;
        if cap == 0 {
            return;
        }
        let key = (syn.peer, syn.local);
        let mut t = self.syns.lock();
        if t.map.contains_key(&key) {
            return;
        }
        while t.map.len() >= cap {
            let Some(old) = t.order.pop_front() else {
                break;
            };
            if t.map.remove(&old).is_some() {
                TunnelMetrics::inc(&self.metrics.client_syns_evicted);
            }
        }
        if t.order.len() >= cap.saturating_mul(2) {
            let SynTable { map, order } = &mut *t;
            order.retain(|k| map.contains_key(k));
        }
        t.map.insert(key, Box::new(syn.clone()));
        t.order.push_back(key);
        TunnelMetrics::inc(&self.metrics.client_syns_kept);
    }

    /// The SYN that opened the connection from `peer` to `local`, if it was kept.
    pub(crate) fn take_syn(&self, peer: SocketAddr, local: SocketAddr) -> Option<Box<ClientSyn>> {
        self.syns.lock().map.remove(&(peer, local))
    }

    /// One packet from a sensor (see the module documentation for the order of checks).
    fn deliver(&self, p: HubPacket) {
        let m = &*self.metrics;
        TunnelMetrics::inc(&m.packets_in);
        let len = p.packet.len();
        let lim = &self.cfg.limits;
        if len > lim.max_inner_packet {
            TunnelMetrics::inc(&m.dropped_oversize);
            return;
        }
        let now = self.env.monotonic();
        {
            let mut buckets = self.buckets.lock();
            if buckets.len() > self.cfg.hub.max_sensors && !buckets.contains_key(&p.sensor) {
                buckets.clear();
            }
            let b = buckets
                .entry(p.sensor.clone())
                .or_insert_with(|| Bucket::full(lim.per_sensor_burst, now));
            if !b.take(now, lim.per_sensor_pps, lim.per_sensor_burst) {
                TunnelMetrics::inc(&m.dropped_sensor_rate);
                return;
            }
        }
        let Some((src, dst)) = flows::ip_addrs(&p.packet) else {
            TunnelMetrics::inc(&m.dropped_unparsable);
            return;
        };
        {
            let routes = self.routes.read();
            match routes.get(&dst) {
                Some(Owner::Sensor(s)) if **s == *p.sensor => {}
                Some(Owner::Conflict(_)) => {
                    TunnelMetrics::inc(&m.dropped_conflict);
                    return;
                }
                _ => {
                    drop(routes);
                    self.not_owned(&p.sensor, dst, now);
                    return;
                }
            }
            if flows::martian_source(src) || routes.contains_key(&src) {
                TunnelMetrics::inc(&m.dropped_martian);
                return;
            }
        }
        let queue = self.queues.read().get(&QueueKey::Host(dst)).cloned();
        let Some(queue) = queue else {
            TunnelMetrics::inc(&m.dropped_no_host);
            return;
        };
        if self
            .flows
            .lock()
            .inbound(now, src, dst, &p.sensor, len)
            .is_err()
        {
            TunnelMetrics::inc(&m.dropped_flow_table_full);
            return;
        }
        match queue.try_send(p.packet) {
            Ok(()) => TunnelMetrics::inc(&m.packets_to_stack),
            Err(_) => TunnelMetrics::inc(&m.dropped_stack_queue),
        }
    }

    fn not_owned(&self, sensor: &Arc<str>, address: IpAddr, now: Duration) {
        TunnelMetrics::inc(&self.metrics.dropped_not_owned);
        let interval = Duration::from_millis(self.cfg.limits.not_owned_event_interval_ms);
        let emit = {
            let mut last = self.not_owned_last.lock();
            if last.len() > self.cfg.hub.max_sensors {
                last.clear();
            }
            let emit = last
                .get(sensor)
                .is_none_or(|t| now.saturating_sub(*t) >= interval);
            if emit {
                last.insert(sensor.clone(), now);
            }
            emit
        };
        if emit {
            self.event(TunnelEvent::AddressNotOwned {
                sensor: sensor.to_string(),
                address,
            });
        }
    }

    /// One packet a stack wants to send from `address`. `predictable_isn`: the address's
    /// stack persona draws predictable initial sequence numbers, so an established connection
    /// proves nothing and every packet counts against the amplification budget.
    fn egress(&self, address: IpAddr, packet: &Bytes, predictable_isn: bool) {
        let m = &*self.metrics;
        let Some((src, dst)) = flows::ip_addrs(packet) else {
            TunnelMetrics::inc(&m.egress_unparsable);
            return;
        };
        if src != address {
            TunnelMetrics::inc(&m.egress_bad_source);
            return;
        }
        let now = self.env.monotonic();
        let spoofable = flows::unverified(packet);
        let verdict =
            self.flows
                .lock()
                .egress(now, dst, src, packet.len(), spoofable || predictable_isn);
        match verdict {
            Err(EgressRefusal::NoFlow) => TunnelMetrics::inc(&m.egress_no_flow),
            Err(EgressRefusal::Amplification) => {
                TunnelMetrics::inc(&m.egress_amplification);
                if !spoofable {
                    TunnelMetrics::inc(&m.egress_predictable_isn);
                }
            }
            Ok(sensor) => match self.hub().send(&sensor, packet.clone()) {
                Ok(()) => TunnelMetrics::inc(&m.packets_out),
                Err(_) => TunnelMetrics::inc(&m.egress_hub_refused),
            },
        }
    }
}

/// Maps hub events to tunnel events.
struct HubObserver {
    metrics: Arc<TunnelMetrics>,
    events: Arc<EventLog>,
}

impl EdgeObserver for HubObserver {
    fn on_event(&self, event: &EdgeEvent) {
        let e = match event {
            EdgeEvent::SensorUp { sensor, endpoint } => TunnelEvent::SensorUp {
                sensor: sensor.clone(),
                endpoint: *endpoint,
            },
            EdgeEvent::SensorDown { sensor } => TunnelEvent::SensorDown {
                sensor: sensor.clone(),
            },
            EdgeEvent::SensorRoamed { sensor, from, to } => TunnelEvent::SensorRoamed {
                sensor: sensor.clone(),
                from: *from,
                to: *to,
            },
            EdgeEvent::Heartbeat { sensor, heartbeat } => TunnelEvent::Heartbeat {
                sensor: sensor.clone(),
                heartbeat: heartbeat.clone(),
            },
            // The node reports its own revocations, with the reason.
            _ => return,
        };
        self.events.push(e, &self.metrics);
    }
}

/// A running decoy address.
struct HostRun {
    spec: StackSpec,
    net: NetStack,
    cancel: CancellationToken,
    ports: host::HostPorts,
    predictable_isn: Arc<std::sync::atomic::AtomicBool>,
}

/// Ports of an address that could not be served: (transport, port, reason).
type PortFailures = Vec<(Transport, u16, String)>;

/// Status of the tunnel (`NodeHandle::tunnel`).
#[derive(Clone, Debug)]
pub struct TunnelStatus {
    /// Sensors known to the hub.
    pub sensors: Vec<SensorStatus>,
    /// Hub counters.
    pub hub: HubCounters,
    /// Packets the hub dropped because the node did not take them fast enough.
    pub hub_inbound_dropped: u64,
    /// Reflection-guard sizes.
    pub flows: FlowStats,
    /// Decoy addresses served, with their stack persona.
    pub hosts: Vec<(IpAddr, String)>,
}

/// The tunnel frontend.
pub struct TunnelFrontend {
    shared: Arc<Shared>,
    frontend_cfg: FrontendConfig,
    catalog: Arc<Catalog>,
    public_key: PublicKey,
    local_addr: SocketAddr,
    tx: mpsc::Sender<Inbound>,
    rx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    dtx: mpsc::Sender<Inbound>,
    drx: Mutex<Option<mpsc::Receiver<Inbound>>>,
    socket: Option<SocketFrontend>,
    hosts: tokio::sync::Mutex<HashMap<IpAddr, HostRun>>,
    applied: tokio::sync::Mutex<BTreeMap<String, PlannedSensor>>,
    /// The last desired state, for when only the switches change.
    desired: Mutex<Option<Arc<DesiredState>>>,
    /// Sensors a kill switch covers.
    killed: Mutex<KilledSensors>,
    /// The endpoints asked for, re-served when a switch moves addresses.
    endpoints: tokio::sync::Mutex<Vec<Endpoint>>,
    personas: Mutex<HashMap<IpAddr, String>>,
    bound: Mutex<Vec<(Endpoint, SocketAddr)>>,
    shutdown: CancellationToken,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for TunnelFrontend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelFrontend")
            .field("listen", &self.local_addr)
            .field("public_key", &self.public_key.to_base64())
            .finish_non_exhaustive()
    }
}

impl TunnelFrontend {
    /// Loads the hub key, binds `frontend.tunnel.listen`, starts the hub and the dispatcher,
    /// and authorises the sensors of the configuration (desired-state sensors come with
    /// [`Self::set_desired`]).
    pub async fn start(
        frontend: &FrontendConfig,
        catalog: Arc<Catalog>,
        env: Arc<dyn Env>,
    ) -> Result<Arc<Self>, FarmError> {
        let cfg = frontend.tunnel.clone().ok_or_else(|| {
            FarmError::Config("frontend.kind is tunnel but frontend.tunnel is missing".into())
        })?;
        cfg.validate().map_err(FarmError::Config)?;
        let key = rsh_edge::keys::load_private_key(&cfg.private_key_file)
            .map_err(|e| FarmError::Config(format!("frontend.tunnel.private_key_file: {e}")))?;
        let metrics = Arc::new(TunnelMetrics::default());
        let events = Arc::new(EventLog::new(cfg.limits.events_kept));
        let observer: Arc<dyn EdgeObserver> = Arc::new(HubObserver {
            metrics: metrics.clone(),
            events: events.clone(),
        });
        let hub = Hub::new(
            key,
            HubConfig {
                sensors: Vec::new(),
                limits: cfg.hub.clone(),
            },
            env.clone(),
            observer,
        )
        .map_err(|e| FarmError::Config(format!("frontend.tunnel: {e}")))?;
        let public_key = hub.public_key();
        let socket = tokio::net::UdpSocket::bind(cfg.listen).await.map_err(|e| {
            FarmError::Config(format!("frontend.tunnel.listen {}: {e}", cfg.listen))
        })?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| FarmError::Config(format!("frontend.tunnel.listen: {e}")))?;
        let dup = |e: io::Error| FarmError::Config(format!("frontend.tunnel.listen: {e}"));
        let std_socket = socket.into_std().map_err(dup)?;
        let socket = tokio::net::UdpSocket::from_std(std_socket).map_err(dup)?;
        let (handle, receiver, hub_task) = rsh_edge::hub::spawn(hub, socket);
        let l = &cfg.limits;
        let flows = FlowTable::new(FlowLimits {
            max_sources: l.max_flows,
            max_pairs_per_source: l.max_pairs_per_flow,
            idle: Duration::from_millis(l.flow_idle_ms),
            amplification_ratio: l.amplification_ratio,
            allowance_bytes: l.amplification_allowance_bytes,
            sweep_every: HOUSEKEEPING,
        });
        let shared = Arc::new(Shared {
            env: env.clone(),
            metrics,
            events,
            hub: RwLock::new(handle),
            flows: Mutex::new(flows),
            routes: RwLock::new(HashMap::new()),
            queues: RwLock::new(HashMap::new()),
            specs: RwLock::new(HashMap::new()),
            nets: RwLock::new(HashMap::new()),
            surface_lock: tokio::sync::Mutex::new(()),
            data_reserved: Mutex::new(HashSet::new()),
            data_open: AtomicUsize::new(0),
            buckets: Mutex::new(HashMap::new()),
            not_owned_last: Mutex::new(HashMap::new()),
            hub_snapshot: Mutex::new(None),
            counters: Counters::default(),
            syns: Mutex::new(SynTable::default()),
            cfg,
        });
        let (tx, rx) = mpsc::channel(frontend.accept_queue.max(1));
        let (dtx, drx) = mpsc::channel(frontend.datagram_queue.max(1));
        let shutdown = CancellationToken::new();
        let mut tasks = vec![
            tokio::spawn(dispatch(receiver, shared.clone(), shutdown.clone())),
            tokio::spawn(watch_hub(hub_task)),
        ];
        let socket_fe = if shared.cfg.socket_for_unowned {
            let s = SocketFrontend::new(frontend.clone());
            if let Some(r) = s.take_inbound() {
                tasks.push(tokio::spawn(forward(r, tx.clone(), shutdown.clone())));
            }
            if let Some(r) = s.take_datagrams() {
                tasks.push(tokio::spawn(forward(r, dtx.clone(), shutdown.clone())));
            }
            Some(s)
        } else {
            None
        };
        let this = Arc::new(Self {
            shared,
            frontend_cfg: frontend.clone(),
            catalog,
            public_key,
            local_addr,
            tx,
            rx: Mutex::new(Some(rx)),
            dtx,
            drx: Mutex::new(Some(drx)),
            socket: socket_fe,
            hosts: tokio::sync::Mutex::new(HashMap::new()),
            applied: tokio::sync::Mutex::new(BTreeMap::new()),
            desired: Mutex::new(None),
            killed: Mutex::new(KilledSensors::default()),
            endpoints: tokio::sync::Mutex::new(Vec::new()),
            personas: Mutex::new(HashMap::new()),
            bound: Mutex::new(Vec::new()),
            shutdown,
            tasks: Mutex::new(tasks),
        });
        this.apply_sensors().await;
        tracing::info!(
            target: "rsh_farm::tunnel",
            listen = %local_addr,
            public_key = %public_key.to_base64(),
            "tunnel hub listening"
        );
        Ok(this)
    }

    /// The UDP address the hub listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The hub's public key (what sensors pin).
    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// Recent tunnel events, oldest first.
    pub fn events(&self) -> Vec<TunnelEvent> {
        self.shared.events.snapshot()
    }

    /// Publishes every later tunnel event on `sink` as dataset `rshoney.tunnel`
    /// ([`events::to_event`]), observed by farm node `node`: queued (at most
    /// `limits.bus_queue`, beyond counted in `events_unpublished`) and handed to the sink by
    /// a task of its own, never waiting in the hub or a stack.
    pub fn publish_events(&self, sink: Arc<dyn EventSink>, node: String, env: Arc<dyn Env>) {
        let (tx, mut rx) =
            mpsc::channel::<rsh_core::event::Event>(self.shared.cfg.limits.bus_queue.max(1));
        let metrics = self.shared.metrics.clone();
        let cancel = self.shutdown.clone();
        let task = tokio::spawn(async move {
            let publish = |ev: rsh_core::event::Event| {
                let sink = sink.clone();
                let metrics = metrics.clone();
                async move {
                    match sink.publish(&ev).await {
                        Ok(()) => TunnelMetrics::inc(&metrics.events_published),
                        Err(_) => TunnelMetrics::inc(&metrics.events_unpublished),
                    }
                }
            };
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    ev = rx.recv() => match ev {
                        Some(ev) => publish(ev).await,
                        None => return,
                    },
                }
            }
            // What was queued before the node stopped still goes out.
            rx.close();
            while let Ok(ev) = rx.try_recv() {
                publish(ev).await;
            }
        });
        self.shared.events.set_bus(BusOut { tx, node, env });
        self.tasks.lock().push(task);
    }

    /// Tunnel counters.
    pub fn metrics(&self) -> &TunnelMetrics {
        &self.shared.metrics
    }

    /// The tunnel's configuration.
    pub fn config(&self) -> &TunnelConfig {
        &self.shared.cfg
    }

    /// Sensors, hub counters, guard sizes and served addresses.
    pub async fn status(&self) -> TunnelStatus {
        let (sensors, hub, hub_inbound_dropped) = self
            .shared
            .hub()
            .status()
            .await
            .unwrap_or_else(|| (Vec::new(), HubCounters::default(), 0));
        let hosts = self
            .shared
            .specs
            .read()
            .values()
            .map(|s| (s.address, s.persona_name.clone()))
            .collect();
        TunnelStatus {
            sensors,
            hub,
            hub_inbound_dropped,
            flows: self.shared.flows.lock().stats(),
            hosts,
        }
    }

    /// Prometheus text of the tunnel's counters, the hub's (snapshot of the last second) and
    /// the guard's sizes.
    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        self.shared.metrics.render(out);
        let stats = self.shared.flows.lock().stats();
        let hosts = self.shared.specs.read().len();
        let data = self.shared.data_open.load(Ordering::Relaxed);
        for (name, help, v) in [
            (
                "flow_sources",
                "Remote addresses the reflection guard tracks.",
                stats.sources,
            ),
            (
                "flow_pairs",
                "(remote, decoy address) pairs the reflection guard tracks.",
                stats.pairs,
            ),
            ("hosts", "Decoy addresses served through the tunnel.", hosts),
            ("data_listeners_open", "Data-listener stacks running.", data),
        ] {
            let _ = writeln!(out, "# HELP rsh_farm_tunnel_{name} {help}");
            let _ = writeln!(out, "# TYPE rsh_farm_tunnel_{name} gauge");
            let _ = writeln!(out, "rsh_farm_tunnel_{name} {v}");
        }
        if let Some((c, inbound_dropped)) = self.shared.hub_snapshot.lock().clone() {
            for (name, v) in [
                ("datagrams", c.datagrams),
                ("unknown_keys", c.unknown_keys),
                ("revoked", c.revoked),
                ("unroutable", c.unroutable),
                ("handshakes_refused", c.handshakes_refused),
                ("garbage", c.garbage),
                ("delivered", c.delivered),
                ("sent", c.sent),
                ("send_not_up", c.send_not_up),
                ("heartbeats", c.heartbeats),
                ("inbound_dropped", inbound_dropped),
            ] {
                let _ = writeln!(out, "# TYPE rsh_farm_tunnel_hub_{name} counter");
                let _ = writeln!(out, "rsh_farm_tunnel_hub_{name} {v}");
            }
        }
    }

    /// Applies a desired state: authorises its sensors, revokes the removed ones, recomputes
    /// address ownership and stack personas. Called before the reconciler sets endpoints.
    pub async fn set_desired(&self, state: &DesiredState) {
        *self.personas.lock() = sensors::stack_personas(&self.shared.cfg, Some(state));
        *self.desired.lock() = Some(Arc::new(state.clone()));
        self.apply_sensors().await;
    }

    /// Takes the authorisation of the sensors in `killed` away (their flows are forgotten and
    /// their addresses withdrawn) and gives it back to those no longer in it.
    pub async fn set_killed(&self, killed: KilledSensors) {
        {
            let mut current = self.killed.lock();
            if *current == killed {
                return;
            }
            *current = killed;
        }
        self.apply_sensors().await;
        let endpoints = self.endpoints.lock().await;
        for status in self.serve_endpoints(endpoints.clone()).await {
            if let Err(e) = status.bound {
                tracing::warn!(target: "rsh_farm::tunnel", endpoint = %status.endpoint, error = %e, "endpoint not served");
            }
        }
    }

    async fn apply_sensors(&self) {
        let shared = &self.shared;
        let mut applied = self.applied.lock().await;
        // Read under the lock, so that the latest state and switches are the ones applied.
        let state = self.desired.lock().clone();
        let killed = self.killed.lock().clone();
        let mut plan = sensors::plan(&shared.cfg, state.as_deref());
        plan.sensors.retain(|id, _| !killed.covers(id));
        for (sensor, reason) in plan.refused {
            shared.event(TunnelEvent::SensorRefused { sensor, reason });
        }
        let gone: Vec<(String, &'static str)> = applied
            .iter()
            .filter_map(|(id, cur)| match plan.sensors.get(id) {
                None if killed.covers(id) => Some((id.clone(), "kill switch")),
                None => Some((id.clone(), "no longer authorised")),
                Some(p)
                    if p.public_key != cur.public_key
                        || p.preshared_key_file != cur.preshared_key_file =>
                {
                    Some((id.clone(), "key changed"))
                }
                Some(_) => None,
            })
            .collect();
        for (id, reason) in gone {
            applied.remove(&id);
            shared.hub().revoke(&id).await;
            shared.flows.lock().forget_sensor(&id);
            shared.buckets.lock().remove(id.as_str());
            shared.event(TunnelEvent::SensorRevoked {
                sensor: id,
                reason: Some(reason.into()),
            });
        }
        for (id, p) in plan.sensors {
            if let Some(cur) = applied.get_mut(&id) {
                cur.addresses = p.addresses;
                continue;
            }
            match shared.hub().add_sensor(entry_of(&p)).await {
                Ok(()) => {
                    shared.event(TunnelEvent::SensorAuthorised {
                        sensor: id.clone(),
                        addresses: p.addresses.len(),
                        origin: p.origin,
                    });
                    applied.insert(id, p);
                }
                // Revoked earlier in this process: lift the revocation and add it, as one
                // step on the running hub (other sensors keep their sessions).
                Err(HubError::Revoked) => match shared.hub().reinstate(entry_of(&p)).await {
                    Ok(()) => {
                        tracing::info!(target: "rsh_farm::tunnel", sensor = %id, "revoked sensor key authorised again");
                        shared.event(TunnelEvent::SensorAuthorised {
                            sensor: id.clone(),
                            addresses: p.addresses.len(),
                            origin: p.origin,
                        });
                        applied.insert(id, p);
                    }
                    Err(e) => shared.event(TunnelEvent::SensorRefused {
                        sensor: id,
                        reason: format!("public key was revoked and could not be reinstated: {e}"),
                    }),
                },
                Err(e) => shared.event(TunnelEvent::SensorRefused {
                    sensor: id,
                    reason: e.to_string(),
                }),
            }
        }
        let next = sensors::routes(
            applied
                .iter()
                .map(|(id, s)| (id.as_str(), s.addresses.as_slice())),
        );
        let conflicts: Vec<TunnelEvent> = {
            let old = shared.routes.read();
            next.iter()
                .filter_map(|(a, o)| match o {
                    Owner::Conflict(ids) if old.get(a) != Some(o) => {
                        Some(TunnelEvent::AddressConflict {
                            address: *a,
                            sensors: ids.clone(),
                        })
                    }
                    _ => None,
                })
                .collect()
        };
        for e in conflicts {
            shared.event(e);
        }
        *shared.routes.write() = next;
    }

    fn load_persona(&self, name: &str) -> Result<Arc<NetPersona>, String> {
        let text = self
            .catalog
            .descriptor("netstack", name)
            .map_err(|e| e.to_string())?;
        host::parse_persona(&text).map(Arc::new)
    }

    async fn stop_host(&self, h: HostRun, reason: &str) {
        let address = h.spec.address;
        h.cancel.cancel();
        self.shared.queues.write().remove(&QueueKey::Host(address));
        self.shared.specs.write().remove(&address);
        self.shared.nets.write().remove(&address);
        h.net.shutdown().await;
        self.shared.event(TunnelEvent::HostStopped {
            address,
            reason: reason.into(),
        });
    }

    fn loop_targets(&self) -> host::LoopTargets {
        host::LoopTargets {
            tx: self.tx.clone(),
            dtx: self.dtx.clone(),
            max_datagram: self.frontend_cfg.max_datagram_bytes,
        }
    }

    /// Opens `tcp` and `udp` on a running stack (listeners and loops), returning the ports
    /// that failed.
    async fn open_ports(
        &self,
        run: &mut HostRun,
        tcp: impl Iterator<Item = u16>,
        udp: impl Iterator<Item = u16>,
    ) -> PortFailures {
        let to = self.loop_targets();
        let address = run.spec.address;
        let mut failed = Vec::new();
        for p in tcp {
            if let Err(e) = run
                .ports
                .open_tcp(&run.net, address, p, &run.cancel, &to, &self.shared)
                .await
            {
                failed.push((Transport::Tcp, p, e));
            }
        }
        for p in udp {
            if let Err(e) = run
                .ports
                .open_udp(&run.net, address, p, &run.cancel, &to, &self.shared)
                .await
            {
                failed.push((Transport::Udp, p, e));
            }
        }
        failed
    }

    async fn start_host(&self, spec: StackSpec) -> Result<(HostRun, PortFailures), String> {
        let address = spec.address;
        self.shared.specs.write().insert(address, spec.clone());
        let started = match host::start_stack(&self.shared, &spec).await {
            Ok(r) => r,
            Err(e) => {
                self.shared.specs.write().remove(&address);
                return Err(e);
            }
        };
        let mut run = HostRun {
            spec: spec.clone(),
            net: started.net,
            cancel: self.shutdown.child_token(),
            ports: host::HostPorts::new(),
            predictable_isn: started.predictable_isn,
        };
        let failed = self
            .open_ports(&mut run, spec.tcp.iter().copied(), spec.udp.iter().copied())
            .await;
        self.shared.event(TunnelEvent::HostStarted {
            address,
            persona: spec.persona_name.clone(),
            tcp: spec.tcp.iter().copied().collect(),
            udp: spec.udp.iter().copied().collect(),
        });
        Ok((run, failed))
    }

    /// Changes a running address to these ports and persona in place: the surface first
    /// (new SYNs see the new port states), then the listeners; the persona through
    /// `set_persona`. Returns the ports that could not be opened.
    async fn change_host(
        &self,
        run: &mut HostRun,
        tcp: BTreeSet<u16>,
        udp: BTreeSet<u16>,
        persona: Option<(String, Arc<NetPersona>)>,
    ) -> PortFailures {
        let address = run.spec.address;
        if let Some((name, persona)) = persona {
            let mut next = run.spec.clone();
            next.persona_name = name;
            next.persona = persona;
            match host::change_persona(
                &run.net,
                &next,
                &run.predictable_isn,
                self.shared.cfg.limits.unpredictable_isn_bits,
            )
            .await
            {
                Ok(()) => {
                    run.spec.persona_name = next.persona_name;
                    run.spec.persona = next.persona;
                }
                // The running persona stays; the next reconcile tries again.
                Err(e) => {
                    TunnelMetrics::inc(&self.shared.metrics.host_failures);
                    tracing::warn!(target: "rsh_farm::tunnel", %address, persona = %next.persona_name, error = %e, "stack persona not changed; the running one stays");
                }
            }
        }
        let added_tcp: Vec<u16> = tcp.difference(&run.spec.tcp).copied().collect();
        let removed_tcp: Vec<u16> = run.spec.tcp.difference(&tcp).copied().collect();
        let added_udp: Vec<u16> = udp.difference(&run.spec.udp).copied().collect();
        let removed_udp: Vec<u16> = run.spec.udp.difference(&udp).copied().collect();
        let ports_changed = !(added_tcp.is_empty()
            && removed_tcp.is_empty()
            && added_udp.is_empty()
            && removed_udp.is_empty());
        run.spec.tcp = tcp;
        run.spec.udp = udp;
        self.shared.specs.write().insert(address, run.spec.clone());
        if !ports_changed {
            return Vec::new();
        }
        if let Err(e) = host::apply_surface(&self.shared, address).await {
            let mut failed = Vec::new();
            for p in added_tcp {
                failed.push((Transport::Tcp, p, format!("surface: {e}")));
            }
            for p in added_udp {
                failed.push((Transport::Udp, p, format!("surface: {e}")));
            }
            return failed;
        }
        for p in removed_tcp {
            run.ports.close_tcp(p);
        }
        for p in removed_udp {
            run.ports.close_udp(p);
        }
        let failed = self
            .open_ports(run, added_tcp.into_iter(), added_udp.into_iter())
            .await;
        self.shared.event(TunnelEvent::HostStarted {
            address,
            persona: run.spec.persona_name.clone(),
            tcp: run.spec.tcp.iter().copied().collect(),
            udp: run.spec.udp.iter().copied().collect(),
        });
        failed
    }

    /// Serves `address` with exactly these ports (starting its stack, or changing the
    /// running one in place). `Ok` carries the ports that could not be served.
    /// Serves `endpoints` on the addresses the authorised sensors carry. The caller holds
    /// `self.endpoints`.
    async fn serve_endpoints(&self, endpoints: Vec<Endpoint>) -> Vec<EndpointStatus> {
        let owned: HashSet<IpAddr> = self.shared.routes.read().keys().copied().collect();
        let (tunnel, other): (Vec<Endpoint>, Vec<Endpoint>) = endpoints
            .into_iter()
            .partition(|e| owned.contains(&e.addr.ip()));
        let mut wanted: BTreeMap<IpAddr, (BTreeSet<u16>, BTreeSet<u16>)> = BTreeMap::new();
        for e in &tunnel {
            let w = wanted.entry(e.addr.ip()).or_default();
            match e.transport {
                Transport::Tcp => w.0.insert(e.addr.port()),
                Transport::Udp => w.1.insert(e.addr.port()),
            };
        }
        let personas = self.personas.lock().clone();
        let mut hosts = self.hosts.lock().await;
        let stale: Vec<IpAddr> = hosts
            .keys()
            .filter(|a| !wanted.contains_key(a))
            .copied()
            .collect();
        for a in stale {
            if let Some(h) = hosts.remove(&a) {
                self.stop_host(h, "no endpoint left").await;
            }
            self.shared.flows.lock().forget_local(a);
        }
        let mut results: HashMap<IpAddr, Result<(), String>> = HashMap::new();
        let mut port_failures: HashMap<(IpAddr, Transport, u16), String> = HashMap::new();
        for (address, (tcp, udp)) in wanted {
            let persona = sensors::persona_for(&self.shared.cfg, &personas, address);
            let r = self
                .ensure_host(&mut hosts, address, tcp, udp, persona)
                .await;
            let r = match r {
                Ok(failed) => {
                    for (t, p, e) in failed {
                        TunnelMetrics::inc(&self.shared.metrics.host_failures);
                        tracing::error!(target: "rsh_farm::tunnel", %address, port = p, error = %e, "cannot serve decoy port");
                        port_failures.insert((address, t, p), e);
                    }
                    Ok(())
                }
                Err(e) => {
                    TunnelMetrics::inc(&self.shared.metrics.host_failures);
                    tracing::error!(target: "rsh_farm::tunnel", %address, error = %e, "cannot serve decoy address");
                    Err(e)
                }
            };
            results.insert(address, r);
        }
        drop(hosts);
        let mut out = Vec::with_capacity(tunnel.len().saturating_add(other.len()));
        let mut bound = Vec::new();
        for e in tunnel {
            let r = match port_failures.get(&(e.addr.ip(), e.transport, e.addr.port())) {
                Some(why) => Err(why.clone()),
                None => results
                    .get(&e.addr.ip())
                    .cloned()
                    .unwrap_or_else(|| Err("not served".into())),
            };
            if r.is_ok() {
                bound.push((e, e.addr));
            }
            out.push(EndpointStatus {
                endpoint: e,
                bound: r.map(|()| e.addr),
            });
        }
        match &self.socket {
            Some(s) => {
                out.extend(s.set_endpoints(other).await);
                bound.extend(s.bound());
            }
            None => {
                for e in other {
                    out.push(EndpointStatus {
                        endpoint: e,
                        bound: Err(format!("no tunnel sensor carries {}", e.addr.ip())),
                    });
                }
            }
        }
        *self.bound.lock() = bound;
        out
    }

    async fn ensure_host(
        &self,
        hosts: &mut HashMap<IpAddr, HostRun>,
        address: IpAddr,
        tcp: BTreeSet<u16>,
        udp: BTreeSet<u16>,
        persona_name: Option<String>,
    ) -> Result<PortFailures, String> {
        let Some(persona_name) = persona_name else {
            return Err(
                "no stack persona for this address (frontend.tunnel.stack_personas)".into(),
            );
        };
        // The persona document is read again every time, so an edit that keeps its name
        // reaches the address too.
        let loaded = self.load_persona(&persona_name);
        if let Some(run) = hosts.get_mut(&address) {
            let persona = match loaded {
                Ok(p) if run.spec.persona_name != persona_name || *p != *run.spec.persona => {
                    Some((persona_name, p))
                }
                Ok(_) => None,
                Err(e) => {
                    tracing::warn!(target: "rsh_farm::tunnel", %address, error = %e, "stack persona not re-read; the running one stays");
                    None
                }
            };
            return Ok(self.change_host(run, tcp, udp, persona).await);
        }
        if hosts.len() >= self.shared.cfg.limits.max_addresses {
            return Err("frontend.tunnel.limits.max_addresses reached".into());
        }
        let persona = loaded?;
        let u = &self.shared.cfg.uptime;
        let uptime = host::address_uptime(
            &self.catalog,
            self.shared.env.as_ref(),
            address,
            u.min_secs,
            u.max_secs,
        );
        let spec = StackSpec {
            address,
            persona_name,
            persona,
            uptime,
            tcp,
            udp,
        };
        let (run, failed) = self.start_host(spec).await?;
        hosts.insert(address, run);
        Ok(failed)
    }
}

fn entry_of(p: &PlannedSensor) -> SensorEntry {
    SensorEntry {
        id: p.id.clone(),
        public_key: p.public_key,
        preshared_key_file: p.preshared_key_file.clone(),
    }
}

/// Logs how the hub task ended and signals `done`.
async fn watch_hub(task: JoinHandle<io::Result<()>>) {
    match task.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::error!(target: "rsh_farm::tunnel", error = %e, "tunnel hub stopped")
        }
        Err(e) => {
            tracing::error!(target: "rsh_farm::tunnel", error = %e, "tunnel hub task failed")
        }
    }
}

/// Packets from the hub to the stacks, plus housekeeping.
async fn dispatch(mut rx: HubReceiver, shared: Arc<Shared>, cancel: CancellationToken) {
    let mut tick = tokio::time::interval(HOUSEKEEPING);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            p = rx.recv() => match p {
                Some(p) => shared.deliver(p),
                None => return,
            },
            _ = tick.tick() => {
                let now = shared.env.monotonic();
                shared.flows.lock().sweep(now);
                let hub = shared.hub();
                if let Some((_, c, dropped)) = hub.status().await {
                    *shared.hub_snapshot.lock() = Some((c, dropped));
                }
            }
        }
    }
}

async fn forward(
    mut from: mpsc::Receiver<Inbound>,
    to: mpsc::Sender<Inbound>,
    cancel: CancellationToken,
) {
    loop {
        let item = tokio::select! {
            () = cancel.cancelled() => return,
            i = from.recv() => match i {
                Some(i) => i,
                None => return,
            },
        };
        if to.send(item).await.is_err() {
            return;
        }
    }
}

impl Frontend for TunnelFrontend {
    fn name(&self) -> &'static str {
        "tunnel"
    }

    fn set_endpoints(&self, endpoints: Vec<Endpoint>) -> BoxFuture<'_, Vec<EndpointStatus>> {
        Box::pin(async move {
            let mut current = self.endpoints.lock().await;
            current.clone_from(&endpoints);
            self.serve_endpoints(endpoints).await
        })
    }

    fn bound(&self) -> Vec<(Endpoint, SocketAddr)> {
        self.bound.lock().clone()
    }

    fn take_inbound(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.rx.lock().take()
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Inbound>> {
        self.drx.lock().take()
    }

    fn data_binder(&self) -> Option<Arc<dyn DataBinder>> {
        Some(Arc::new(TunnelDataBinder {
            shared: self.shared.clone(),
            socket: self
                .socket
                .as_ref()
                .map(|_| SocketDataBinder::new(self.frontend_cfg.clone())),
        }))
    }

    fn counters(&self) -> FrontendCounters {
        let c = &self.shared.counters;
        let mut out = FrontendCounters {
            accepted: c.accepted.load(Ordering::Relaxed),
            datagrams: c.datagrams.load(Ordering::Relaxed),
            datagrams_dropped: c.datagrams_dropped.load(Ordering::Relaxed),
            accept_errors: 0,
        };
        if let Some(s) = &self.socket {
            let o = s.counters();
            out.accepted = out.accepted.saturating_add(o.accepted);
            out.datagrams = out.datagrams.saturating_add(o.datagrams);
            out.datagrams_dropped = out.datagrams_dropped.saturating_add(o.datagrams_dropped);
            out.accept_errors = o.accept_errors;
        }
        out
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.shutdown.cancel();
            let hosts: Vec<HostRun> = self.hosts.lock().await.drain().map(|(_, h)| h).collect();
            for h in hosts {
                self.stop_host(h, "node stopping").await;
            }
            if let Some(s) = &self.socket {
                s.shutdown().await;
            }
            self.shared.hub().shutdown().await;
            self.bound.lock().clear();
            for t in self.tasks.lock().drain(..) {
                t.abort();
            }
        })
    }
}

/// Data listeners on tunnel addresses (ports of the address's own stack, see
/// [`host::TunnelDataSocket`]), and on kernel sockets for the other addresses when
/// `socket_for_unowned` is on.
struct TunnelDataBinder {
    shared: Arc<Shared>,
    socket: Option<SocketDataBinder>,
}

impl DataBinder for TunnelDataBinder {
    fn bind(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<Box<dyn DataSocket>>> {
        Box::pin(async move {
            let ip = local.ip();
            let base = self.shared.specs.read().get(&ip).cloned();
            let net = self.shared.nets.read().get(&ip).cloned();
            let (Some(base), Some(net)) = (base, net) else {
                return match &self.socket {
                    Some(b) => b.bind(local).await,
                    None => Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "address not served by the tunnel",
                    )),
                };
            };
            let port = local.port();
            if port == 0 || base.tcp.contains(&port) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "port in use"));
            }
            if !self.shared.data_reserved.lock().insert((ip, port)) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "port in use"));
            }
            self.shared.data_open.fetch_add(1, Ordering::Relaxed);
            // From here the guard frees the port (and closes it in the surface) on any exit.
            let guard = Arc::new(host::DataGuard {
                address: ip,
                port,
                shared: self.shared.clone(),
            });
            if let Err(e) = host::apply_surface(&self.shared, ip).await {
                return Err(io::Error::other(e));
            }
            let listener = match net.listen(port).await {
                Ok(l) => l,
                Err(e) => return Err(io::Error::other(e.to_string())),
            };
            TunnelMetrics::inc(&self.shared.metrics.data_listeners_opened);
            Ok(Box::new(host::TunnelDataSocket {
                logical: local,
                listener,
                guard,
            }) as Box<dyn DataSocket>)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rsh_base::SystemEnv;
    use rsh_edge::keys::PrivateKey;

    /// A `Shared` around a real hub on a loopback socket, with sensor `edge-a` owning
    /// 192.0.2.10 and a stack queue for it whose packets the test reads.
    async fn shared() -> (Arc<Shared>, mpsc::Receiver<Bytes>) {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let cfg = TunnelConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), "unused".into());
        let metrics = Arc::new(TunnelMetrics::default());
        let events = Arc::new(EventLog::new(16));
        let hub = Hub::new(
            PrivateKey::generate(env.as_ref()),
            HubConfig::default(),
            env.clone(),
            Arc::new(rsh_edge::event::NullObserver),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let (handle, _rx, _task) = rsh_edge::hub::spawn(hub, sock);
        let l = &cfg.limits;
        let flows = FlowTable::new(FlowLimits {
            max_sources: 64,
            max_pairs_per_source: l.max_pairs_per_flow,
            idle: Duration::from_millis(l.flow_idle_ms),
            amplification_ratio: l.amplification_ratio,
            allowance_bytes: l.amplification_allowance_bytes,
            sweep_every: HOUSEKEEPING,
        });
        let decoy = IpAddr::from([192, 0, 2, 10]);
        let mut routes = HashMap::new();
        routes.insert(decoy, Owner::Sensor(Arc::from("edge-a")));
        let (tx, rx) = mpsc::channel(4096);
        let mut queues = HashMap::new();
        queues.insert(QueueKey::Host(decoy), tx);
        let shared = Arc::new(Shared {
            env,
            metrics,
            events,
            hub: RwLock::new(handle),
            flows: Mutex::new(flows),
            routes: RwLock::new(routes),
            queues: RwLock::new(queues),
            specs: RwLock::new(HashMap::new()),
            nets: RwLock::new(HashMap::new()),
            surface_lock: tokio::sync::Mutex::new(()),
            data_reserved: Mutex::new(HashSet::new()),
            data_open: AtomicUsize::new(0),
            buckets: Mutex::new(HashMap::new()),
            not_owned_last: Mutex::new(HashMap::new()),
            hub_snapshot: Mutex::new(None),
            counters: Counters::default(),
            syns: Mutex::new(SynTable::default()),
            cfg,
        });
        (shared, rx)
    }

    fn packet(src: [u8; 4], dst: [u8; 4], rest: &[u8]) -> Bytes {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(rest);
        Bytes::from(p)
    }

    #[test]
    fn arbitrary_inner_and_outgoing_packets_never_panic_or_reflect() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("{e}"));
        let (shared, mut rx) = rt.block_on(shared());
        let decoy = IpAddr::from([192, 0, 2, 10]);
        let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
            cases: 512,
            failure_persistence: None,
            ..Default::default()
        });
        let strategy = (
            proptest::collection::vec(any::<u8>(), 0..1600),
            any::<bool>(),
            any::<[u8; 4]>(),
            any::<bool>(),
        );
        let result = runner.run(&strategy, |(bytes, headed, src, from_owner)| {
            let p = if headed {
                packet(src, [192, 0, 2, 10], &bytes)
            } else {
                Bytes::from(bytes.clone())
            };
            let sensor: Arc<str> = Arc::from(if from_owner { "edge-a" } else { "edge-b" });
            let _guard = rt.enter();
            shared.deliver(HubPacket {
                sensor,
                received_at: std::time::SystemTime::UNIX_EPOCH,
                packet: p,
                wrapped: false,
            });
            // Outgoing: arbitrary bytes, and a packet to a remote that never sent.
            shared.egress(decoy, &Bytes::from(bytes), headed);
            shared.egress(
                decoy,
                &packet([192, 0, 2, 10], [198, 51, 100, 200], &[0; 8]),
                from_owner,
            );
            Ok(())
        });
        assert!(result.is_ok(), "{result:?}");
        let mut delivered = 0usize;
        while let Ok(p) = rx.try_recv() {
            let (s, d) = flows::ip_addrs(&p).unwrap_or_else(|| panic!("unparsable queued"));
            assert_eq!(d, decoy);
            assert!(!flows::martian_source(s));
            delivered += 1;
        }
        let m = &shared.metrics;
        assert_eq!(m.get("packets_to_stack"), delivered as u64);
        // 198.51.100.200 never sent through a sensor: every packet to it was refused.
        assert!(m.get("egress_no_flow") >= 512);
        assert!(m.get("dropped_not_owned") > 0);
        assert!(shared.flows.lock().stats().sources <= 64);
    }
}
