//! The farm-side hub: terminates tunnels from many sensors.
//!
//! [`Hub`] is sans-IO: datagrams in through [`Hub::on_datagram`], packets out through
//! [`Hub::send`], timers through [`Hub::on_tick`], effects through [`HubIo`]. [`spawn`] wraps
//! it around a UDP socket **the caller provides** and exposes the interface the network
//! stack integration uses:
//!
//! * a stream of [`HubPacket`] `(sensor id, receive time, packet bytes)`;
//! * [`HubHandle::send`]`(sensor id, packet bytes)`;
//! * per-sensor state, liveness, counters ([`HubHandle::status`]), run-time revocation
//!   ([`HubHandle::revoke`]) and its reversal ([`HubHandle::unrevoke`],
//!   [`HubHandle::reinstate`]), so a revoked key can be authorised again without restarting
//!   the hub (the other sensors' sessions are untouched).
//!
//! Sensors are authenticated by their WireGuard key. A datagram from an unknown or revoked
//! key gets **no answer at all**: the hub never sends cookie replies (under handshake load it
//! drops instead) and never initiates a handshake, so nothing on the hub's port responds to
//! anybody who does not hold a configured sensor key.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn};
use bytes::Bytes;
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::event::{EdgeEvent, EdgeObserver};
use crate::frame::{self, Control, ENVELOPE_OVERHEAD, Kind, Origin};
use crate::heartbeat::Heartbeat;
use crate::keys::{PrivateKey, PublicKey};
use crate::revocation;
use crate::tunnel::{
    Emit, Role, SCRATCH_LEN, SessionOptions, TunnelCounters, TunnelSession, TunnelState,
    is_handshake_initiation, receiver_index,
};

/// One authorised sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorEntry {
    /// Identifier delivered with every packet from this sensor.
    pub id: String,
    pub public_key: PublicKey,
    #[serde(default)]
    pub preshared_key_file: Option<PathBuf>,
}

/// Hub limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HubLimits {
    pub max_sensors: usize,
    /// Handshake initiations per second (all sensors) before the hub drops new ones.
    pub handshake_rate: u64,
    /// A sensor is reported down after this long without an authenticated datagram.
    pub liveness_timeout_secs: u32,
    /// Packets buffered towards the caller; drop-newest when full.
    pub inbound_queue: usize,
    /// Packets buffered from the caller towards sensors; drop-newest when full.
    pub outbound_queue: usize,
    /// Largest path-probe reply the hub sends (never more than the probe itself).
    pub max_probe_reply: usize,
    /// Where revoked keys are kept across restarts (see [`crate::revocation`]). Unset: they
    /// are forgotten when the process ends. When set, a list that cannot be read, or a place
    /// that cannot be written, stops the hub from being built.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_file: Option<PathBuf>,
}

impl Default for HubLimits {
    fn default() -> Self {
        Self {
            max_sensors: 4096,
            handshake_rate: 100,
            liveness_timeout_secs: 35,
            inbound_queue: 8192,
            outbound_queue: 8192,
            max_probe_reply: 9000,
            revocation_file: None,
        }
    }
}

/// Hub configuration (the private key is passed separately).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    pub sensors: Vec<SensorEntry>,
    #[serde(default)]
    pub limits: HubLimits,
}

/// A packet from a sensor, as delivered to the caller.
#[derive(Clone, Copy, Debug)]
pub struct Inbound<'a> {
    pub sensor: &'a str,
    /// Hub wall-clock time at reception (from `Env`).
    pub received_at: SystemTime,
    /// The packet exactly as captured by the sensor.
    pub packet: &'a [u8],
    /// It travelled in a lossless envelope (its length field disagrees with its length).
    pub wrapped: bool,
}

/// Effects the hub asks for.
pub trait HubIo {
    /// Sends a datagram.
    fn send_to(&mut self, to: SocketAddr, datagram: &[u8]);
    /// Hands a sensor packet to the caller.
    fn deliver(&mut self, packet: Inbound<'_>);
}

/// Hub-wide counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCounters {
    pub datagrams: u64,
    /// Handshakes from keys that are not configured (ignored silently).
    pub unknown_keys: u64,
    /// Handshakes or data from revoked keys (ignored silently).
    pub revoked: u64,
    /// Datagrams whose receiver index matches no sensor.
    pub unroutable: u64,
    /// Handshakes dropped because of load or a bad MAC.
    pub handshakes_refused: u64,
    /// Datagrams that are not WireGuard messages.
    pub garbage: u64,
    pub delivered: u64,
    pub sent: u64,
    /// Packets the caller asked to send to a sensor whose tunnel is not up.
    pub send_not_up: u64,
    pub heartbeats: u64,
    pub probes_answered: u64,
    /// Control envelopes of an unknown kind.
    pub unexpected_control: u64,
}

/// Status of one sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorStatus {
    pub id: String,
    pub public_key: PublicKey,
    pub state: TunnelState,
    pub alive: bool,
    pub endpoint: Option<SocketAddr>,
    pub last_heartbeat: Option<Heartbeat>,
    pub delivered: u64,
    pub sent: u64,
    pub tunnel: TunnelCounters,
}

/// Errors sending to a sensor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HubSendError {
    #[error("unknown sensor")]
    UnknownSensor,
    #[error("tunnel to the sensor is not up")]
    NotUp,
    #[error("packet too large")]
    TooLarge,
    #[error("outbound queue full")]
    QueueFull,
    #[error("hub stopped")]
    Stopped,
}

/// Errors managing sensors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HubError {
    #[error("sensor id {0:?} already configured")]
    DuplicateId(String),
    #[error("public key already configured")]
    DuplicateKey,
    #[error("public key was revoked")]
    Revoked,
    #[error("too many sensors")]
    TooMany,
    #[error("pre-shared key: {0}")]
    Key(String),
    #[error("revocation list: {0}")]
    Revocations(String),
}

struct Peer {
    id: Arc<str>,
    key: PublicKey,
    session: TunnelSession,
    endpoint: Option<SocketAddr>,
    alive: bool,
    last_heartbeat: Option<Heartbeat>,
    delivered: u64,
    sent: u64,
    /// The sensor roamed and has not been told yet.
    path_changed: bool,
}

/// Time between attempts to write a revocation that could not be written.
const SAVE_RETRY: Duration = Duration::from_secs(10);

/// First byte of a WireGuard transport-data message.
const MSG_TRANSPORT_DATA: u8 = 4;

enum CtrlAction {
    HeartbeatAck(u64),
    ProbeReply {
        id: u32,
        received: usize,
        reply_len: usize,
    },
    PathChanged,
}

/// The sans-IO hub.
pub struct Hub {
    key: PrivateKey,
    static_secret: boringtun::x25519::StaticSecret,
    public: boringtun::x25519::PublicKey,
    limiter: Arc<RateLimiter>,
    peers: Vec<Option<Peer>>,
    by_key: HashMap<PublicKey, usize>,
    by_id: HashMap<String, usize>,
    revoked: HashSet<PublicKey>,
    /// A revocation is in force but not yet on disk; the time of the next attempt.
    unsaved: Option<Duration>,
    limits: HubLimits,
    scratch: Vec<u8>,
    frame_buf: Vec<u8>,
    env: Arc<dyn Env>,
    observer: Arc<dyn EdgeObserver>,
    counters: HubCounters,
    last_reset: Duration,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("sensors", &self.by_id.len())
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl Hub {
    /// A hub with the given private key and authorised sensors.
    pub fn new(
        key: PrivateKey,
        config: HubConfig,
        env: Arc<dyn Env>,
        observer: Arc<dyn EdgeObserver>,
    ) -> Result<Self, HubError> {
        let static_secret = key.to_static_secret();
        let public = boringtun::x25519::PublicKey::from(&static_secret);
        let limiter = Arc::new(RateLimiter::new(&public, config.limits.handshake_rate));
        let now = env.monotonic();
        let mut hub = Self {
            key,
            static_secret,
            public,
            limiter,
            peers: Vec::new(),
            by_key: HashMap::new(),
            by_id: HashMap::new(),
            revoked: HashSet::new(),
            unsaved: None,
            limits: config.limits,
            scratch: vec![0u8; SCRATCH_LEN],
            frame_buf: Vec::with_capacity(SCRATCH_LEN),
            env,
            observer,
            counters: HubCounters::default(),
            last_reset: now,
        };
        if let Some(path) = &hub.limits.revocation_file {
            let unusable = |e: revocation::RevocationError| HubError::Revocations(e.to_string());
            hub.revoked = revocation::load(path)
                .map_err(unusable)?
                .into_iter()
                .collect();
            // Proves now that a revocation can be kept, not at the first one.
            revocation::store(path, &hub.revoked_keys()).map_err(unusable)?;
        }
        for s in config.sensors {
            if hub.revoked.contains(&s.public_key) {
                // Still listed in the configuration: stays revoked, the others are served.
                hub.observer
                    .on_event(&EdgeEvent::SensorRevoked { sensor: s.id });
                continue;
            }
            hub.add_sensor(s)?;
        }
        Ok(hub)
    }

    /// The hub's public key (what sensors pin).
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.public.to_bytes())
    }

    /// Hub-wide counters.
    pub fn counters(&self) -> &HubCounters {
        &self.counters
    }

    fn options(&self) -> SessionOptions {
        SessionOptions {
            persistent_keepalive: None,
            dead_after: Duration::from_secs(u64::from(self.limits.liveness_timeout_secs)),
            ..SessionOptions::default()
        }
    }

    /// Authorises a sensor at run time.
    pub fn add_sensor(&mut self, entry: SensorEntry) -> Result<(), HubError> {
        if self.revoked.contains(&entry.public_key) {
            return Err(HubError::Revoked);
        }
        if self.by_id.contains_key(&entry.id) {
            return Err(HubError::DuplicateId(entry.id));
        }
        if self.by_key.contains_key(&entry.public_key) {
            return Err(HubError::DuplicateKey);
        }
        if self.by_id.len() >= self.limits.max_sensors {
            return Err(HubError::TooMany);
        }
        let psk = match &entry.preshared_key_file {
            Some(p) => Some(
                *crate::keys::load_preshared_key(p).map_err(|e| HubError::Key(e.to_string()))?,
            ),
            None => None,
        };
        let slot = match self.peers.iter().position(Option::is_none) {
            Some(s) => s,
            None => {
                self.peers.push(None);
                self.peers.len() - 1
            }
        };
        let session = TunnelSession::new(
            Role::Responder,
            &self.key,
            &entry.public_key,
            psk,
            u32::try_from(slot).unwrap_or(0),
            self.options(),
        );
        if let Some(cell) = self.peers.get_mut(slot) {
            *cell = Some(Peer {
                id: Arc::from(entry.id.as_str()),
                key: entry.public_key,
                session,
                path_changed: false,
                endpoint: None,
                alive: false,
                last_heartbeat: None,
                delivered: 0,
                sent: 0,
            });
        }
        self.by_key.insert(entry.public_key, slot);
        self.by_id.insert(entry.id, slot);
        Ok(())
    }

    /// Revokes a sensor by id: its session is destroyed at once and its key is refused from
    /// now on, until [`unrevoke`](Self::unrevoke) or [`reinstate`](Self::reinstate) lifts the
    /// revocation (or the process restarts with a configuration that lists it again).
    pub fn revoke(&mut self, id: &str) -> bool {
        let Some(slot) = self.by_id.remove(id) else {
            return false;
        };
        if let Some(cell) = self.peers.get_mut(slot)
            && let Some(mut peer) = cell.take()
        {
            peer.session.close();
            self.by_key.remove(&peer.key);
            self.revoked.insert(peer.key);
            // In force at once whether or not it can be written.
            if self.save_revocations().is_err() {
                self.unsaved = Some(self.env.monotonic().saturating_add(SAVE_RETRY));
            }
            self.observer.on_event(&EdgeEvent::SensorRevoked {
                sensor: peer.id.to_string(),
            });
        }
        true
    }

    /// Lifts the revocation of `key`: its handshakes are no longer refused as revoked and
    /// [`add_sensor`](Self::add_sensor) accepts it again. The key is *not* authorised by this
    /// call: until it is added, its handshakes are ignored as unknown, like any key that is
    /// not configured. Returns whether the revocation was lifted: `false` when the key was not
    /// revoked, or when the list on disk could not be updated, in which case the key stays
    /// revoked. Other sensors are untouched.
    pub fn unrevoke(&mut self, key: &PublicKey) -> bool {
        if !self.revoked.remove(key) {
            return false;
        }
        if self.save_revocations().is_err() {
            self.revoked.insert(*key);
            return false;
        }
        self.observer
            .on_event(&EdgeEvent::KeyUnrevoked { public_key: *key });
        true
    }

    /// Writes the revocation list, if one is kept.
    fn save_revocations(&mut self) -> Result<(), HubError> {
        let Some(path) = &self.limits.revocation_file else {
            return Ok(());
        };
        match revocation::store(path, &self.revoked_keys()) {
            Ok(()) => {
                self.unsaved = None;
                Ok(())
            }
            Err(e) => {
                let reason = e.to_string();
                self.observer.on_event(&EdgeEvent::RevocationsNotSaved {
                    reason: reason.clone(),
                });
                Err(HubError::Revocations(reason))
            }
        }
    }

    /// Authorises `entry` even if its key was revoked: the revocation is lifted and the sensor
    /// added, as one step. When the sensor cannot be added (duplicate id or key, too many
    /// sensors, unreadable pre-shared key) the revocation, if there was one, stays in force
    /// and the error is returned.
    pub fn reinstate(&mut self, entry: SensorEntry) -> Result<(), HubError> {
        let key = entry.public_key;
        let was = self.revoked.remove(&key);
        if was && let Err(e) = self.save_revocations() {
            self.revoked.insert(key);
            return Err(e);
        }
        match self.add_sensor(entry) {
            Ok(()) => {
                if was {
                    self.observer
                        .on_event(&EdgeEvent::KeyUnrevoked { public_key: key });
                }
                Ok(())
            }
            Err(e) => {
                if was {
                    self.revoked.insert(key);
                    if self.save_revocations().is_err() {
                        self.unsaved = Some(self.env.monotonic().saturating_add(SAVE_RETRY));
                    }
                }
                Err(e)
            }
        }
    }

    /// Whether `key` is revoked.
    pub fn is_revoked(&self, key: &PublicKey) -> bool {
        self.revoked.contains(key)
    }

    /// Every revoked key (unordered).
    pub fn revoked_keys(&self) -> Vec<PublicKey> {
        self.revoked.iter().copied().collect()
    }

    /// Status of every sensor.
    pub fn status(&self) -> Vec<SensorStatus> {
        self.peers
            .iter()
            .flatten()
            .map(|p| SensorStatus {
                id: p.id.to_string(),
                public_key: p.key,
                state: p.session.state(),
                alive: p.alive,
                endpoint: p.endpoint,
                last_heartbeat: p.last_heartbeat.clone(),
                delivered: p.delivered,
                sent: p.sent,
                tunnel: p.session.counters().clone(),
            })
            .collect()
    }

    fn slot_for_datagram(&mut self, datagram: &[u8]) -> Option<usize> {
        if is_handshake_initiation(datagram) {
            let mut cookie = [0u8; 64];
            // `None` as source address: under load boringtun then refuses instead of sending a
            // cookie reply, so the hub never answers before knowing the key.
            let packet = match self.limiter.verify_packet(None, datagram, &mut cookie) {
                Ok(p) => p,
                Err(_) => {
                    self.counters.handshakes_refused += 1;
                    return None;
                }
            };
            let Packet::HandshakeInit(init) = packet else {
                self.counters.garbage += 1;
                return None;
            };
            let Ok(half) = parse_handshake_anon(&self.static_secret, &self.public, &init) else {
                self.counters.handshakes_refused += 1;
                return None;
            };
            let key = PublicKey(half.peer_static_public);
            if self.revoked.contains(&key) {
                self.counters.revoked += 1;
                return None;
            }
            match self.by_key.get(&key) {
                Some(slot) => Some(*slot),
                None => {
                    self.counters.unknown_keys += 1;
                    None
                }
            }
        } else if Tunn::parse_incoming_packet(datagram).is_ok() {
            let idx = receiver_index(datagram)?;
            let slot = usize::try_from(idx >> 8).ok()?;
            if self.peers.get(slot).is_some_and(Option::is_some) {
                Some(slot)
            } else {
                self.counters.unroutable += 1;
                None
            }
        } else {
            self.counters.garbage += 1;
            None
        }
    }

    /// Processes one datagram from `from`.
    pub fn on_datagram(&mut self, from: SocketAddr, datagram: &[u8], io: &mut dyn HubIo) {
        let now = self.env.monotonic();
        self.counters.datagrams += 1;
        let Some(slot) = self.slot_for_datagram(datagram) else {
            return;
        };
        let received_at = self.env.now();
        let max_probe = self.limits.max_probe_reply;
        let mut actions: Vec<CtrlAction> = Vec::new();
        let mut delivered = 0u64;
        let mut unexpected = 0u64;
        let Some(Some(peer)) = self.peers.get_mut(slot) else {
            return;
        };
        let id = peer.id.clone();
        let mut heartbeat: Option<Heartbeat> = None;
        let r = peer
            .session
            .decapsulate(now, datagram, &mut self.scratch, &mut |e| match e {
                Emit::Network(d) => io.send_to(from, d),
                Emit::Packet(p) => match frame::decode(p, Origin::Sensor) {
                    None => {
                        delivered += 1;
                        io.deliver(Inbound {
                            sensor: &id,
                            received_at,
                            packet: p,
                            wrapped: false,
                        });
                    }
                    Some(Control::Wrapped(raw)) => {
                        delivered += 1;
                        io.deliver(Inbound {
                            sensor: &id,
                            received_at,
                            packet: raw,
                            wrapped: true,
                        });
                    }
                    Some(Control::Heartbeat(body)) => {
                        if let Some(hb) = Heartbeat::decode(body) {
                            actions.push(CtrlAction::HeartbeatAck(hb.seq));
                            heartbeat = Some(hb);
                        } else {
                            unexpected += 1;
                        }
                    }
                    Some(Control::ProbeRequest {
                        id: probe_id,
                        reply_len,
                        total_len,
                    }) => {
                        // Never larger than the probe itself: no amplification.
                        let reply_len = usize::from(reply_len).min(total_len).min(max_probe);
                        actions.push(CtrlAction::ProbeReply {
                            id: probe_id,
                            received: total_len,
                            reply_len,
                        });
                    }
                    Some(_) => unexpected += 1,
                },
            });
        peer.delivered += delivered;
        self.counters.delivered += delivered;
        self.counters.unexpected_control += unexpected;
        if r.authenticated
            && let Some(Some(old)) = crate::tunnel::roamed(&mut peer.endpoint, from)
        {
            self.observer.on_event(&EdgeEvent::SensorRoamed {
                sensor: id.to_string(),
                from: old,
                to: from,
            });
            peer.path_changed = true;
        }
        // Told over an established session only (a transport datagram), to the address that
        // was just authenticated.
        if peer.path_changed && r.authenticated && datagram.first() == Some(&MSG_TRANSPORT_DATA) {
            peer.path_changed = false;
            actions.push(CtrlAction::PathChanged);
        }
        if r.changed == Some(TunnelState::Up) && !peer.alive {
            peer.alive = true;
            self.observer.on_event(&EdgeEvent::SensorUp {
                sensor: id.to_string(),
                endpoint: from,
            });
        }
        if let Some(hb) = heartbeat {
            self.counters.heartbeats += 1;
            peer.last_heartbeat = Some(hb.clone());
            self.observer.on_event(&EdgeEvent::Heartbeat {
                sensor: id.to_string(),
                heartbeat: Box::new(hb),
            });
        }
        for action in actions {
            let built = match action {
                CtrlAction::HeartbeatAck(seq) => frame::encode(
                    Origin::Hub,
                    Kind::HeartbeatAck,
                    &seq.to_be_bytes(),
                    &mut self.frame_buf,
                ),
                CtrlAction::ProbeReply {
                    id,
                    received,
                    reply_len,
                } => {
                    self.counters.probes_answered += 1;
                    frame::encode_probe(
                        Origin::Hub,
                        Kind::ProbeReply,
                        id,
                        u16::try_from(received).unwrap_or(u16::MAX),
                        reply_len.max(ENVELOPE_OVERHEAD + 6),
                        &mut self.frame_buf,
                    )
                }
                CtrlAction::PathChanged => {
                    frame::encode(Origin::Hub, Kind::PathChanged, &[], &mut self.frame_buf)
                }
            };
            if built.is_ok() {
                let _ = peer
                    .session
                    .encapsulate(&self.frame_buf, &mut self.scratch, &mut |e| {
                        if let Emit::Network(d) = e {
                            io.send_to(from, d);
                        }
                    });
            }
        }
    }

    /// Sends `packet` to sensor `sensor`, bare when it is wire-safe, else in a lossless
    /// envelope. Never queues: if the tunnel is not up the packet is refused.
    pub fn send(
        &mut self,
        sensor: &str,
        packet: &[u8],
        io: &mut dyn HubIo,
    ) -> Result<(), HubSendError> {
        let slot = *self.by_id.get(sensor).ok_or(HubSendError::UnknownSensor)?;
        let Some(Some(peer)) = self.peers.get_mut(slot) else {
            return Err(HubSendError::UnknownSensor);
        };
        let Some(endpoint) = peer.endpoint else {
            self.counters.send_not_up += 1;
            return Err(HubSendError::NotUp);
        };
        if frame::frame_packet(Origin::Hub, packet, &mut self.frame_buf).is_err() {
            return Err(HubSendError::TooLarge);
        }
        let r = peer
            .session
            .encapsulate(&self.frame_buf, &mut self.scratch, &mut |e| {
                if let Emit::Network(d) = e {
                    io.send_to(endpoint, d);
                }
            });
        match r {
            Ok(()) => {
                peer.sent += 1;
                self.counters.sent += 1;
                Ok(())
            }
            Err(crate::tunnel::SendError::TooLarge(_)) => Err(HubSendError::TooLarge),
            Err(_) => {
                self.counters.send_not_up += 1;
                Err(HubSendError::NotUp)
            }
        }
    }

    /// Drives timers (keepalives, session expiry, liveness). Call every 100–250 ms.
    pub fn on_tick(&mut self, io: &mut dyn HubIo) {
        let now = self.env.monotonic();
        if now.saturating_sub(self.last_reset) >= Duration::from_secs(1) {
            self.limiter.reset_count();
            self.last_reset = now;
        }
        if self.unsaved.is_some_and(|at| now >= at) && self.save_revocations().is_err() {
            self.unsaved = Some(now.saturating_add(SAVE_RETRY));
        }
        for peer in self.peers.iter_mut().flatten() {
            let endpoint = peer.endpoint;
            let changed = peer.session.tick(now, 0, &mut self.scratch, &mut |e| {
                if let (Emit::Network(d), Some(to)) = (e, endpoint) {
                    io.send_to(to, d);
                }
            });
            if changed == Some(TunnelState::Down) && peer.alive {
                peer.alive = false;
                self.observer.on_event(&EdgeEvent::SensorDown {
                    sensor: peer.id.to_string(),
                });
            }
        }
    }
}

/// A packet delivered by a running hub.
#[derive(Clone, Debug)]
pub struct HubPacket {
    pub sensor: Arc<str>,
    pub received_at: SystemTime,
    pub packet: Bytes,
    pub wrapped: bool,
}

enum Command {
    Send(String, Bytes),
    Revoke(String, oneshot::Sender<bool>),
    Unrevoke(PublicKey, oneshot::Sender<bool>),
    Add(SensorEntry, oneshot::Sender<Result<(), HubError>>),
    Reinstate(SensorEntry, oneshot::Sender<Result<(), HubError>>),
    Status(oneshot::Sender<(Vec<SensorStatus>, HubCounters, u64)>),
    Shutdown,
}

/// Control of a running hub. Cheap to clone.
#[derive(Clone, Debug)]
pub struct HubHandle {
    cmd: mpsc::Sender<Command>,
}

impl HubHandle {
    /// Queues `packet` for `sensor`. Never waits: when the outbound queue is full the packet
    /// is refused (drop-newest).
    pub fn send(&self, sensor: &str, packet: Bytes) -> Result<(), HubSendError> {
        self.cmd
            .try_send(Command::Send(sensor.to_owned(), packet))
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => HubSendError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => HubSendError::Stopped,
            })
    }

    /// Revokes a sensor key at run time.
    pub async fn revoke(&self, sensor: &str) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd
            .send(Command::Revoke(sensor.to_owned(), tx))
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Lifts the revocation of `key` at run time ([`Hub::unrevoke`]). Returns whether the key
    /// was revoked (`false` too when the hub stopped).
    pub async fn unrevoke(&self, key: PublicKey) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(Command::Unrevoke(key, tx)).await.is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Authorises a sensor at run time even if its key was revoked ([`Hub::reinstate`]):
    /// re-adding a revoked key needs no hub restart.
    pub async fn reinstate(&self, entry: SensorEntry) -> Result<(), HubError> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(Command::Reinstate(entry, tx))
            .await
            .map_err(|_| HubError::Key("hub stopped".into()))?;
        rx.await
            .unwrap_or_else(|_| Err(HubError::Key("hub stopped".into())))
    }

    /// Authorises a sensor at run time.
    pub async fn add_sensor(&self, entry: SensorEntry) -> Result<(), HubError> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(Command::Add(entry, tx))
            .await
            .map_err(|_| HubError::Key("hub stopped".into()))?;
        rx.await
            .unwrap_or_else(|_| Err(HubError::Key("hub stopped".into())))
    }

    /// Sensor status, hub counters, and packets dropped because the inbound queue was full.
    pub async fn status(&self) -> Option<(Vec<SensorStatus>, HubCounters, u64)> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Command::Status(tx)).await.ok()?;
        rx.await.ok()
    }

    /// Stops the hub task.
    pub async fn shutdown(&self) {
        let _ = self.cmd.send(Command::Shutdown).await;
    }
}

/// The stream of packets from sensors.
#[derive(Debug)]
pub struct HubReceiver {
    rx: mpsc::Receiver<HubPacket>,
}

impl HubReceiver {
    /// The next packet, or `None` once the hub stopped.
    pub async fn recv(&mut self) -> Option<HubPacket> {
        self.rx.recv().await
    }
}

struct RunnerIo<'a> {
    socket: &'a tokio::net::UdpSocket,
    inbound: &'a mpsc::Sender<HubPacket>,
    inbound_dropped: &'a mut u64,
}

impl HubIo for RunnerIo<'_> {
    fn send_to(&mut self, to: SocketAddr, datagram: &[u8]) {
        // Non-blocking: a full socket buffer drops the datagram (drop-newest).
        let _ = self.socket.try_send_to(datagram, to);
    }

    fn deliver(&mut self, p: Inbound<'_>) {
        let packet = HubPacket {
            sensor: Arc::from(p.sensor),
            received_at: p.received_at,
            packet: Bytes::copy_from_slice(p.packet),
            wrapped: p.wrapped,
        };
        if self.inbound.try_send(packet).is_err() {
            *self.inbound_dropped += 1;
        }
    }
}

/// Runs `hub` on `socket` (bound by the caller) in a tokio task. Returns the control handle,
/// the packet stream and the task.
pub fn spawn(
    mut hub: Hub,
    socket: tokio::net::UdpSocket,
) -> (
    HubHandle,
    HubReceiver,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (cmd_tx, mut cmd_rx) = mpsc::channel(hub.limits.outbound_queue.max(1));
    let (in_tx, in_rx) = mpsc::channel(hub.limits.inbound_queue.max(1));
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        let mut ticker = tokio::time::interval(Duration::from_millis(100));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut inbound_dropped = 0u64;
        loop {
            tokio::select! {
                r = socket.recv_from(&mut buf) => {
                    let (n, from) = match r {
                        Ok(v) => v,
                        // ICMP errors surface as recv errors on some platforms: not fatal.
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                        Err(e) => return Err(e),
                    };
                    let mut io = RunnerIo { socket: &socket, inbound: &in_tx, inbound_dropped: &mut inbound_dropped };
                    hub.on_datagram(from, buf.get(..n).unwrap_or_default(), &mut io);
                }
                cmd = cmd_rx.recv() => {
                    let mut io = RunnerIo { socket: &socket, inbound: &in_tx, inbound_dropped: &mut inbound_dropped };
                    match cmd {
                        Some(Command::Send(sensor, packet)) => { let _ = hub.send(&sensor, &packet, &mut io); }
                        Some(Command::Revoke(sensor, tx)) => { let _ = tx.send(hub.revoke(&sensor)); }
                        Some(Command::Unrevoke(key, tx)) => { let _ = tx.send(hub.unrevoke(&key)); }
                        Some(Command::Add(entry, tx)) => { let _ = tx.send(hub.add_sensor(entry)); }
                        Some(Command::Reinstate(entry, tx)) => { let _ = tx.send(hub.reinstate(entry)); }
                        Some(Command::Status(tx)) => { let _ = tx.send((hub.status(), hub.counters().clone(), inbound_dropped)); }
                        Some(Command::Shutdown) | None => return Ok(()),
                    }
                }
                _ = ticker.tick() => {
                    let mut io = RunnerIo { socket: &socket, inbound: &in_tx, inbound_dropped: &mut inbound_dropped };
                    hub.on_tick(&mut io);
                }
            }
        }
    });
    (HubHandle { cmd: cmd_tx }, HubReceiver { rx: in_rx }, task)
}
