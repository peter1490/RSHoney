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
//! revokes removed or re-keyed ones (their flows are forgotten at once). Hub events (up, down,
//! roamed, heartbeat) and the node's own decisions are [`TunnelEvent`]s.
//!
//! **Stacks**: one per decoy address; its open ports are the decoy's endpoints, the rest of
//! its surface comes from `frontend.tunnel.surface`, its persona from the catalogue
//! (`netstack` descriptors, chosen by [`sensors::stack_personas`]). Changing an address's
//! ports or persona rebuilds its stack (its live connections end).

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
use rsh_edge::hub::{HubCounters, SensorEntry, SensorStatus};
use rsh_edge::keys::PublicKey;
use rsh_edge::{EdgeEvent, EdgeObserver, Hub, HubConfig, HubHandle, HubPacket, HubReceiver};
use rsh_netstack::NetPersona;
use rsh_netstack::bridge::NetStack;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use config::TunnelConfig;
pub use events::{SensorOrigin, TunnelEvent, TunnelMetrics};

use self::events::EventLog;
use self::flows::{Bucket, EgressRefusal, FlowLimits, FlowStats, FlowTable};
use self::host::{QueueKey, StackSpec};
use self::sensors::{Owner, PlannedSensor};
use super::data::{DataBinder, DataSocket, SocketDataBinder};
use super::socket::SocketFrontend;
use super::{Endpoint, EndpointStatus, Frontend, FrontendCounters, Inbound};
use crate::catalog::Catalog;
use crate::config::FrontendConfig;
use crate::error::FarmError;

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
    hub: HubHandle,
    flows: Mutex<FlowTable>,
    routes: RwLock<HashMap<IpAddr, Owner>>,
    queues: RwLock<HashMap<QueueKey, mpsc::Sender<Bytes>>>,
    specs: RwLock<HashMap<IpAddr, StackSpec>>,
    data_reserved: Mutex<HashSet<(IpAddr, u16)>>,
    data_open: AtomicUsize,
    buckets: Mutex<HashMap<Arc<str>, Bucket>>,
    not_owned_last: Mutex<HashMap<Arc<str>, Duration>>,
    hub_snapshot: Mutex<Option<(HubCounters, u64)>>,
    counters: Counters,
}

impl Shared {
    fn event(&self, e: TunnelEvent) {
        self.events.push(e, &self.metrics);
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
        let queue = {
            let q = self.queues.read();
            flows::tcp_dst_port(&p.packet)
                .and_then(|port| q.get(&QueueKey::Data(dst, port)))
                .or_else(|| q.get(&QueueKey::Host(dst)))
                .cloned()
        };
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
            Ok(sensor) => match self.hub.send(&sensor, packet.clone()) {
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
}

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
            hub: handle,
            flows: Mutex::new(flows),
            routes: RwLock::new(HashMap::new()),
            queues: RwLock::new(HashMap::new()),
            specs: RwLock::new(HashMap::new()),
            data_reserved: Mutex::new(HashSet::new()),
            data_open: AtomicUsize::new(0),
            buckets: Mutex::new(HashMap::new()),
            not_owned_last: Mutex::new(HashMap::new()),
            hub_snapshot: Mutex::new(None),
            counters: Counters::default(),
            cfg,
        });
        let (tx, rx) = mpsc::channel(frontend.accept_queue.max(1));
        let (dtx, drx) = mpsc::channel(frontend.datagram_queue.max(1));
        let shutdown = CancellationToken::new();
        let mut tasks = vec![
            tokio::spawn(dispatch(receiver, shared.clone(), shutdown.clone())),
            tokio::spawn(async move {
                match hub_task.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::error!(target: "rsh_farm::tunnel", error = %e, "tunnel hub stopped")
                    }
                    Err(e) => {
                        tracing::error!(target: "rsh_farm::tunnel", error = %e, "tunnel hub task failed")
                    }
                }
            }),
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
            personas: Mutex::new(HashMap::new()),
            bound: Mutex::new(Vec::new()),
            shutdown,
            tasks: Mutex::new(tasks),
        });
        this.apply_sensors(None).await;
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
            .hub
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
        self.apply_sensors(Some(state)).await;
    }

    async fn apply_sensors(&self, state: Option<&DesiredState>) {
        let shared = &self.shared;
        let plan = sensors::plan(&shared.cfg, state);
        for (sensor, reason) in plan.refused {
            shared.event(TunnelEvent::SensorRefused { sensor, reason });
        }
        let mut applied = self.applied.lock().await;
        let gone: Vec<(String, &'static str)> = applied
            .iter()
            .filter_map(|(id, cur)| match plan.sensors.get(id) {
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
            shared.hub.revoke(&id).await;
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
            let entry = SensorEntry {
                id: id.clone(),
                public_key: p.public_key,
                preshared_key_file: p.preshared_key_file.clone(),
            };
            match shared.hub.add_sensor(entry).await {
                Ok(()) => {
                    shared.event(TunnelEvent::SensorAuthorised {
                        sensor: id.clone(),
                        addresses: p.addresses.len(),
                        origin: p.origin,
                    });
                    applied.insert(id, p);
                }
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
        h.net.shutdown().await;
        self.shared.event(TunnelEvent::HostStopped {
            address,
            reason: reason.into(),
        });
    }

    async fn start_host(&self, spec: StackSpec) -> Result<HostRun, String> {
        let address = spec.address;
        let run = host::start_stack(&self.shared, &spec, QueueKey::Host(address)).await?;
        let cancel = self.shutdown.child_token();
        for (port, l) in run.listeners {
            tokio::spawn(host::accept_loop(
                l,
                Endpoint::tcp(SocketAddr::new(address, port)),
                self.tx.clone(),
                cancel.clone(),
                self.shared.clone(),
            ));
        }
        for (port, s) in run.sockets {
            tokio::spawn(host::udp_loop(
                s,
                Endpoint::udp(SocketAddr::new(address, port)),
                self.dtx.clone(),
                cancel.clone(),
                self.shared.clone(),
                self.frontend_cfg.max_datagram_bytes,
            ));
        }
        self.shared.specs.write().insert(address, spec.clone());
        self.shared.event(TunnelEvent::HostStarted {
            address,
            persona: spec.persona_name.clone(),
            tcp: spec.tcp.iter().copied().collect(),
            udp: spec.udp.iter().copied().collect(),
        });
        Ok(HostRun {
            spec,
            net: run.net,
            cancel,
        })
    }

    /// Serves `address` with exactly these ports (starting or rebuilding its stack).
    async fn ensure_host(
        &self,
        hosts: &mut HashMap<IpAddr, HostRun>,
        address: IpAddr,
        tcp: BTreeSet<u16>,
        udp: BTreeSet<u16>,
        persona_name: Option<String>,
    ) -> Result<(), String> {
        if address.is_ipv6() {
            return Err("IPv6 decoy addresses are not served through the tunnel yet".into());
        }
        let Some(persona_name) = persona_name else {
            return Err(
                "no stack persona for this address (frontend.tunnel.stack_personas)".into(),
            );
        };
        // The persona document is read again every time, so an edit that keeps its name
        // restarts the address too.
        let loaded = self.load_persona(&persona_name);
        if let Some(h) = hosts.get(&address)
            && h.spec.persona_name == persona_name
            && h.spec.tcp == tcp
            && h.spec.udp == udp
        {
            match &loaded {
                Ok(p) if **p != *h.spec.persona => {}
                Ok(_) => return Ok(()),
                Err(e) => {
                    tracing::warn!(target: "rsh_farm::tunnel", %address, error = %e, "stack persona not re-read; the running one stays");
                    return Ok(());
                }
            }
        }
        if !hosts.contains_key(&address) && hosts.len() >= self.shared.cfg.limits.max_addresses {
            return Err("frontend.tunnel.limits.max_addresses reached".into());
        }
        let persona = loaded?;
        let previous = hosts.remove(&address);
        let u = &self.shared.cfg.uptime;
        let uptime = host::address_uptime(
            &self.catalog,
            self.shared.env.as_ref(),
            address,
            u.min_secs,
            u.max_secs,
        );
        if let Some(h) = previous {
            self.stop_host(h, "ports or stack persona changed").await;
        }
        let spec = StackSpec {
            address,
            persona_name,
            persona,
            uptime,
            tcp,
            udp,
        };
        let run = self.start_host(spec).await?;
        hosts.insert(address, run);
        Ok(())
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
                if let Some((_, c, dropped)) = shared.hub.status().await {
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
            for (address, (tcp, udp)) in wanted {
                let persona = sensors::persona_for(&self.shared.cfg, &personas, address);
                let r = self
                    .ensure_host(&mut hosts, address, tcp, udp, persona)
                    .await;
                if let Err(e) = &r {
                    TunnelMetrics::inc(&self.shared.metrics.host_failures);
                    tracing::error!(target: "rsh_farm::tunnel", %address, error = %e, "cannot serve decoy address");
                }
                results.insert(address, r);
            }
            drop(hosts);
            let mut out = Vec::with_capacity(tunnel.len().saturating_add(other.len()));
            let mut bound = Vec::new();
            for e in tunnel {
                let r = results
                    .get(&e.addr.ip())
                    .cloned()
                    .unwrap_or_else(|| Err("not served".into()));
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
            self.shared.hub.shutdown().await;
            self.bound.lock().clear();
            for t in self.tasks.lock().drain(..) {
                t.abort();
            }
        })
    }
}

/// Data listeners on tunnel addresses (a stack of their own, see [`host::TunnelDataSocket`]),
/// and on kernel sockets for the other addresses when `socket_for_unowned` is on.
struct TunnelDataBinder {
    shared: Arc<Shared>,
    socket: Option<SocketDataBinder>,
}

impl DataBinder for TunnelDataBinder {
    fn bind(&self, local: SocketAddr) -> BoxFuture<'_, io::Result<Box<dyn DataSocket>>> {
        Box::pin(async move {
            let ip = local.ip();
            let base = self.shared.specs.read().get(&ip).cloned();
            let Some(base) = base else {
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
            let key = QueueKey::Data(ip, port);
            let spec = StackSpec {
                tcp: BTreeSet::from([port]),
                udp: BTreeSet::new(),
                ..base
            };
            let mut run = match host::start_stack(&self.shared, &spec, key).await {
                Ok(r) => r,
                Err(e) => {
                    self.shared.data_reserved.lock().remove(&(ip, port));
                    return Err(io::Error::other(e));
                }
            };
            let Some((_, listener)) = run.listeners.pop() else {
                self.shared.queues.write().remove(&key);
                self.shared.data_reserved.lock().remove(&(ip, port));
                run.net.shutdown().await;
                return Err(io::Error::other("data listener did not start"));
            };
            self.shared.data_open.fetch_add(1, Ordering::Relaxed);
            TunnelMetrics::inc(&self.shared.metrics.data_listeners_opened);
            let guard = Arc::new(host::DataGuard {
                key,
                shared: self.shared.clone(),
                net: run.net,
            });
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
            hub: handle,
            flows: Mutex::new(flows),
            routes: RwLock::new(routes),
            queues: RwLock::new(queues),
            specs: RwLock::new(HashMap::new()),
            data_reserved: Mutex::new(HashSet::new()),
            data_open: AtomicUsize::new(0),
            buckets: Mutex::new(HashMap::new()),
            not_owned_last: Mutex::new(HashMap::new()),
            hub_snapshot: Mutex::new(None),
            counters: Counters::default(),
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
