//! Typed tunnel events and counters.
//!
//! Sensor state changes (up, down, roamed, revoked, heartbeat), authorisation decisions,
//! address conflicts and decoy addresses starting and stopping are [`TunnelEvent`]s: logged as
//! JSON (target `rsh_farm::tunnel`), kept in a bounded ring ([`EventLog`]) for status and
//! tests, counted, and published on the bus as dataset `rshoney.tunnel` ([`to_event`]) once
//! the node sets a sink. Every drop and guard decision of the tunnel is a counter of
//! [`TunnelMetrics`], rendered with the node's metrics as `rsh_farm_tunnel_*`.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::{Mutex, RwLock};
use rsh_base::Env;
use rsh_core::Timestamp;
use rsh_core::event::{
    Event, Payload, SensorHeartbeat, TunnelAction, TunnelActivity, TunnelDetail,
};
use rsh_edge::heartbeat::Heartbeat;
use rsh_netstack::NetEvent;
use rsh_netstack::events::LimitKind;
use serde::Serialize;
use tokio::sync::mpsc;

/// Where a sensor's authorisation came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorOrigin {
    /// The signed desired state.
    DesiredState,
    /// The node configuration.
    Config,
}

/// One tunnel event.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TunnelEvent {
    /// A sensor key was authorised on the hub.
    SensorAuthorised {
        /// Sensor id.
        sensor: String,
        /// Decoy addresses it carries.
        addresses: usize,
        /// Origin.
        origin: SensorOrigin,
    },
    /// A sensor could not be authorised (bad key, revoked key, too many sensors).
    SensorRefused {
        /// Sensor id.
        sensor: String,
        /// Why.
        reason: String,
    },
    /// A sensor completed a handshake.
    SensorUp {
        /// Sensor id.
        sensor: String,
        /// Its outer address.
        endpoint: SocketAddr,
    },
    /// A sensor sent nothing within the hub's liveness timeout.
    SensorDown {
        /// Sensor id.
        sensor: String,
    },
    /// A sensor's outer address changed.
    SensorRoamed {
        /// Sensor id.
        sensor: String,
        /// Previous address.
        from: SocketAddr,
        /// New address.
        to: SocketAddr,
    },
    /// A sensor was cut (removed or retired in the desired state, or its key changed).
    SensorRevoked {
        /// Sensor id.
        sensor: String,
        /// Why, when the node knows.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// A sensor's heartbeat.
    Heartbeat {
        /// Sensor id.
        sensor: String,
        /// Its content (counters, clock, queue depth; data, never instructions).
        heartbeat: Box<Heartbeat>,
    },
    /// Two sensors claim one decoy address: packets for it are dropped from both.
    AddressConflict {
        /// The address.
        address: IpAddr,
        /// The sensors claiming it.
        sensors: Vec<String>,
    },
    /// A sensor delivered packets for an address it does not carry (rate-limited; every drop
    /// is counted in `rsh_farm_tunnel_dropped_not_owned`).
    AddressNotOwned {
        /// Sensor id.
        sensor: String,
        /// The destination address.
        address: IpAddr,
    },
    /// A decoy address's userspace stack started.
    HostStarted {
        /// The address.
        address: IpAddr,
        /// Stack persona.
        persona: String,
        /// Open TCP ports.
        tcp: Vec<u16>,
        /// Open UDP ports.
        udp: Vec<u16>,
    },
    /// A decoy address's userspace stack stopped.
    HostStopped {
        /// The address.
        address: IpAddr,
        /// Why.
        reason: String,
    },
    /// The hub was restarted in place: every sensor's session ends and is handshaken again.
    /// No longer emitted by this node (a revoked key authorised again is reinstated on the
    /// running hub); kept for readers of earlier events.
    HubRestarted {
        /// Why.
        reason: String,
        /// Sensors authorised on the new hub.
        sensors: usize,
    },
}

impl TunnelEvent {
    /// The event name (`sensor_up`…).
    pub fn name(&self) -> &'static str {
        match self {
            TunnelEvent::SensorAuthorised { .. } => "sensor_authorised",
            TunnelEvent::SensorRefused { .. } => "sensor_refused",
            TunnelEvent::SensorUp { .. } => "sensor_up",
            TunnelEvent::SensorDown { .. } => "sensor_down",
            TunnelEvent::SensorRoamed { .. } => "sensor_roamed",
            TunnelEvent::SensorRevoked { .. } => "sensor_revoked",
            TunnelEvent::Heartbeat { .. } => "heartbeat",
            TunnelEvent::AddressConflict { .. } => "address_conflict",
            TunnelEvent::AddressNotOwned { .. } => "address_not_owned",
            TunnelEvent::HostStarted { .. } => "host_started",
            TunnelEvent::HostStopped { .. } => "host_stopped",
            TunnelEvent::HubRestarted { .. } => "hub_restarted",
        }
    }
}

/// Where tunnel events go on the bus (`rshoney.tunnel`, [`TunnelFrontend::publish_events`]).
///
/// [`TunnelFrontend::publish_events`]: super::TunnelFrontend::publish_events
#[derive(Clone)]
pub struct BusOut {
    /// Queue to the publishing task.
    pub tx: mpsc::Sender<Event>,
    /// Farm node name (`rshoney.tunnel.farm_node`).
    pub node: String,
    /// Clock and randomness (timestamps, event ids).
    pub env: Arc<dyn Env>,
}

impl std::fmt::Debug for BusOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BusOut").field("node", &self.node).finish()
    }
}

/// The bounded ring of recent events.
#[derive(Debug)]
pub struct EventLog {
    cap: usize,
    items: Mutex<VecDeque<TunnelEvent>>,
    dropped: AtomicU64,
    bus: RwLock<Option<BusOut>>,
}

/// The bus form of a tunnel event (dataset `rshoney.tunnel`).
pub fn to_event(e: &TunnelEvent, node: &str, env: &dyn Env) -> Event {
    let mut d = TunnelDetail {
        farm_node: Some(node.to_owned()),
        ..TunnelDetail::default()
    };
    let sensor = match e {
        TunnelEvent::SensorAuthorised {
            sensor,
            addresses,
            origin,
        } => {
            d.action = Some(TunnelAction::SensorAuthorised);
            d.addresses = Some(u64::try_from(*addresses).unwrap_or(u64::MAX));
            d.origin = Some(
                match origin {
                    SensorOrigin::DesiredState => "desired_state",
                    SensorOrigin::Config => "config",
                }
                .to_owned(),
            );
            Some(sensor)
        }
        TunnelEvent::SensorRefused { sensor, reason } => {
            d.action = Some(TunnelAction::SensorRefused);
            d.reason = Some(reason.clone());
            Some(sensor)
        }
        TunnelEvent::SensorUp { sensor, endpoint } => {
            d.action = Some(TunnelAction::SensorUp);
            d.endpoint = Some(endpoint.to_string());
            Some(sensor)
        }
        TunnelEvent::SensorDown { sensor } => {
            d.action = Some(TunnelAction::SensorDown);
            Some(sensor)
        }
        TunnelEvent::SensorRoamed { sensor, from, to } => {
            d.action = Some(TunnelAction::SensorRoamed);
            d.previous_endpoint = Some(from.to_string());
            d.endpoint = Some(to.to_string());
            Some(sensor)
        }
        TunnelEvent::SensorRevoked { sensor, reason } => {
            d.action = Some(TunnelAction::SensorRevoked);
            d.reason.clone_from(reason);
            Some(sensor)
        }
        TunnelEvent::Heartbeat { sensor, heartbeat } => {
            d.action = Some(TunnelAction::Heartbeat);
            d.heartbeat = Some(heartbeat_section(heartbeat));
            Some(sensor)
        }
        TunnelEvent::AddressConflict { address, sensors } => {
            d.action = Some(TunnelAction::AddressConflict);
            d.address = Some(*address);
            d.sensors = Some(sensors.clone());
            None
        }
        TunnelEvent::AddressNotOwned { sensor, address } => {
            d.action = Some(TunnelAction::AddressNotOwned);
            d.address = Some(*address);
            Some(sensor)
        }
        TunnelEvent::HostStarted {
            address,
            persona,
            tcp,
            udp,
        } => {
            d.action = Some(TunnelAction::HostStarted);
            d.address = Some(*address);
            d.persona = Some(persona.clone());
            d.tcp_ports = Some(tcp.clone());
            d.udp_ports = Some(udp.clone());
            None
        }
        TunnelEvent::HostStopped { address, reason } => {
            d.action = Some(TunnelAction::HostStopped);
            d.address = Some(*address);
            d.reason = Some(reason.clone());
            None
        }
        // How many sensors the new hub carries travels in `extra` (the core schema counts
        // addresses, not sensors).
        TunnelEvent::HubRestarted { reason, sensors } => {
            d.action = Some(TunnelAction::HubRestarted);
            d.reason = Some(reason.clone());
            d.extra.insert(
                "hub_restarted".into(),
                serde_json::json!({ "sensors": sensors }),
            );
            None
        }
    };
    let mut ev = Event::from_payload(
        Timestamp::now(env),
        Payload::Tunnel(TunnelActivity {
            sensor_id: sensor.cloned(),
            detail: d,
        }),
    );
    ev.event.id = Some(crate::events::event_id(env));
    ev
}

fn heartbeat_section(h: &Heartbeat) -> SensorHeartbeat {
    let state = serde_json::to_value(&h.tunnel)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned));
    let drops: std::collections::BTreeMap<String, u64> = serde_json::to_value(&h.drops)
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    SensorHeartbeat {
        version: Some(h.v),
        sequence: Some(h.seq),
        clock_unix_ms: Some(h.clock_unix_ms),
        uptime_ms: Some(h.uptime_ms),
        tunnel_state: state,
        captured: Some(h.captured),
        forwarded: Some(h.forwarded),
        injected: Some(h.injected),
        drops: Some(drops),
        queue_depth: Some(u64::from(h.queue_depth)),
        ..SensorHeartbeat::default()
    }
}

impl EventLog {
    /// A ring of `cap` events.
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            items: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            bus: RwLock::new(None),
        }
    }

    /// Publishes every later event on the bus too.
    pub fn set_bus(&self, out: BusOut) {
        *self.bus.write() = Some(out);
    }

    /// Records, logs and counts `e` (and queues it for the bus when one is set: never
    /// waits, a full queue is counted).
    pub fn push(&self, e: TunnelEvent, metrics: &TunnelMetrics) {
        metrics.count_event(&e);
        if let Some(out) = self.bus.read().as_ref() {
            let ev = to_event(&e, &out.node, out.env.as_ref());
            if out.tx.try_send(ev).is_err() {
                TunnelMetrics::inc(&metrics.events_unpublished);
            }
        }
        let json = serde_json::to_string(&e).unwrap_or_default();
        if matches!(e, TunnelEvent::Heartbeat { .. }) {
            // Periodic: kept and counted, logged only at debug.
            tracing::debug!(target: "rsh_farm::tunnel", event = %e.name(), detail = %json, "tunnel event");
        } else {
            tracing::info!(target: "rsh_farm::tunnel", event = %e.name(), detail = %json, "tunnel event");
        }
        let mut items = self.items.lock();
        if items.len() >= self.cap {
            items.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        items.push_back(e);
    }

    /// The events kept, oldest first.
    pub fn snapshot(&self) -> Vec<TunnelEvent> {
        self.items.lock().iter().cloned().collect()
    }
}

macro_rules! tunnel_counters {
    ($($name:ident: $help:literal),* $(,)?) => {
        /// Tunnel counters (`rsh_farm_tunnel_<name>`).
        #[derive(Debug, Default)]
        pub struct TunnelMetrics {
            $(#[doc = $help] pub $name: AtomicU64,)*
        }

        impl TunnelMetrics {
            /// Every counter with its name, for tests and status.
            pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name.load(Ordering::Relaxed)),)*]
            }

            /// Prometheus text of the counters.
            pub fn render(&self, out: &mut String) {
                $(
                    let _ = writeln!(out, "# HELP rsh_farm_tunnel_{} {}", stringify!($name), $help);
                    let _ = writeln!(out, "# TYPE rsh_farm_tunnel_{} counter", stringify!($name));
                    let _ = writeln!(out, "rsh_farm_tunnel_{} {}", stringify!($name), self.$name.load(Ordering::Relaxed));
                )*
            }
        }
    };
}

tunnel_counters! {
    packets_in: "Inner packets delivered by the hub.",
    packets_to_stack: "Inner packets handed to a decoy address's stack.",
    dropped_oversize: "Inner packets above limits.max_inner_packet.",
    dropped_sensor_rate: "Inner packets over the per-sensor rate.",
    dropped_unparsable: "Inner packets whose addresses could not be read.",
    dropped_not_owned: "Inner packets for an address the carrying sensor does not own.",
    dropped_conflict: "Inner packets for an address two sensors claim.",
    dropped_martian: "Inner packets from a source that can never be answered.",
    dropped_no_host: "Inner packets for an address with no stack (not served).",
    dropped_flow_table_full: "Inner packets refused because the reflection guard was full.",
    dropped_stack_queue: "Inner packets dropped because the address's stack queue was full.",
    packets_out: "Packets sent to sensors.",
    egress_no_flow: "Stack packets refused: the destination did not send through a sensor recently.",
    egress_amplification: "Stack packets refused by the amplification budget.",
    egress_predictable_isn: "Established-connection segments refused by the amplification budget because the address's stack persona has predictable initial sequence numbers (also counted in egress_amplification).",
    egress_bad_source: "Stack packets whose source is not the stack's address (dropped).",
    egress_unparsable: "Stack packets whose addresses could not be read (dropped).",
    egress_hub_refused: "Packets the hub refused (tunnel down, queue full, too large).",
    streams_accepted: "Connections handed to the node.",
    datagrams_received: "Datagrams handed to the node.",
    datagrams_dropped: "Datagrams dropped because the node's datagram queue was full.",
    datagram_replies_dropped: "Datagram replies dropped because the port's reply queue was full.",
    stack_client_syns: "Client SYNs seen by the stacks.",
    stack_anomalies: "Anomalies reported by the stacks.",
    stack_events_dropped: "Stack events dropped by the stacks themselves.",
    limit_connections: "Connection table limit reached (all hosts or per source).",
    limit_half_open: "Half-open connection limit reached (all hosts or per source).",
    limit_time_wait: "TIME-WAIT limit reached (oldest recycled).",
    limit_reassembly: "Reassembly limit reached (segments dropped).",
    limit_buffers: "Buffered bytes limit reached.",
    limit_backlog: "Accept backlog full.",
    limit_other: "Other stack limits reached.",
    hosts_started: "Decoy address stacks started.",
    hosts_stopped: "Decoy address stacks stopped.",
    host_failures: "Decoy addresses or ports that could not be served (persona, limits, listen errors).",
    sensors_authorised: "Sensor keys authorised on the hub.",
    sensors_refused: "Sensor keys the hub refused.",
    sensors_revoked: "Sensors cut.",
    sensor_up: "Sensor handshakes completed (sensor up).",
    sensor_down: "Sensors declared down.",
    sensor_roamed: "Sensor outer address changes.",
    heartbeats: "Sensor heartbeats.",
    address_conflicts: "Decoy addresses claimed by two sensors.",
    data_listeners_opened: "Data listeners opened on tunnel addresses.",
    hub_restarts: "Hub restarts in place (a revoked key authorised again).",
    events_published: "Tunnel events handed to the bus.",
    events_unpublished: "Tunnel events not published (bus queue full, or the sink refused them).",
    client_syns_kept: "Client SYNs kept for the connection-open event of their session.",
    client_syns_evicted: "Client SYNs forgotten before their connection reached the node.",
}

impl TunnelMetrics {
    /// Increments a counter.
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    fn count_event(&self, e: &TunnelEvent) {
        let c = match e {
            TunnelEvent::SensorAuthorised { .. } => &self.sensors_authorised,
            TunnelEvent::SensorRefused { .. } => &self.sensors_refused,
            TunnelEvent::SensorUp { .. } => &self.sensor_up,
            TunnelEvent::SensorDown { .. } => &self.sensor_down,
            TunnelEvent::SensorRoamed { .. } => &self.sensor_roamed,
            TunnelEvent::SensorRevoked { .. } => &self.sensors_revoked,
            TunnelEvent::Heartbeat { .. } => &self.heartbeats,
            TunnelEvent::AddressConflict { .. } => &self.address_conflicts,
            TunnelEvent::HostStarted { .. } => &self.hosts_started,
            TunnelEvent::HostStopped { .. } => &self.hosts_stopped,
            TunnelEvent::HubRestarted { .. } => &self.hub_restarts,
            TunnelEvent::AddressNotOwned { .. } => return,
        };
        Self::inc(c);
    }

    /// Counts what a stack reported.
    pub fn count_net_event(&self, e: &NetEvent) {
        match e {
            NetEvent::ClientSyn(_) => Self::inc(&self.stack_client_syns),
            NetEvent::Anomaly(_) => Self::inc(&self.stack_anomalies),
            NetEvent::EventsDropped { count } => {
                self.stack_events_dropped
                    .fetch_add(*count, Ordering::Relaxed);
            }
            NetEvent::Limit(l) => {
                let c = match l.kind {
                    LimitKind::Connections | LimitKind::ConnectionsPerSource => {
                        &self.limit_connections
                    }
                    LimitKind::HalfOpen | LimitKind::HalfOpenPerSource => &self.limit_half_open,
                    LimitKind::TimeWait => &self.limit_time_wait,
                    LimitKind::Reassembly => &self.limit_reassembly,
                    LimitKind::BufferedBytes => &self.limit_buffers,
                    LimitKind::Backlog => &self.limit_backlog,
                    LimitKind::IcmpRate | LimitKind::Transmit => &self.limit_other,
                };
                Self::inc(c);
            }
            _ => {}
        }
    }

    /// Reads a counter by name (tests).
    pub fn get(&self, name: &str) -> u64 {
        self.snapshot()
            .into_iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, v)| v)
    }
}
