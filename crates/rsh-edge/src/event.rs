//! Typed events, counters and the observer trait.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::path::PathReport;

/// Why a packet was dropped. Every drop is counted under exactly one reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Captured bytes whose destination could not be read.
    Unreadable,
    /// Captured packet larger than the configured inner limit (often receive offload).
    Oversize,
    /// Captured packet whose source is a decoy, a farm address or the control prefix.
    SpoofedSource,
    /// Per-source cap.
    SourceCap,
    /// Source blocked after exceeding its cap.
    SourceBlocked,
    /// Global capture cap.
    GlobalCap,
    /// No farm node is configured or eligible and the pending queue cannot take it.
    NoNode,
    /// Pending queue full while the tunnel came up (oldest dropped).
    PendingOverflow,
    /// Waited in the pending queue longer than allowed.
    Stale,
    /// The tunnel library refused the packet or the outer send failed.
    TunnelSend,
    /// A reply whose source is not a decoy address.
    BadReplySource,
    /// A reply addressed to a decoy, a farm address or the control prefix.
    BadReplyDestination,
    /// A reply whose destination could not be read.
    ReplyUnreadable,
    /// Reply cap.
    ReplyCap,
    /// Injection on the wire failed.
    InjectFailed,
    /// Datagram from the tunnel that failed authentication or decoding.
    TunnelAuth,
    /// Handshake initiation received by a sensor (sensors never accept one).
    UnexpectedHandshake,
    /// Control envelope of an unknown or unexpected kind.
    UnexpectedControl,
}

/// Number of [`DropReason`] variants.
pub const DROP_REASONS: usize = 18;

impl DropReason {
    /// All reasons, in counter order.
    pub const ALL: [DropReason; DROP_REASONS] = [
        DropReason::Unreadable,
        DropReason::Oversize,
        DropReason::SpoofedSource,
        DropReason::SourceCap,
        DropReason::SourceBlocked,
        DropReason::GlobalCap,
        DropReason::NoNode,
        DropReason::PendingOverflow,
        DropReason::Stale,
        DropReason::TunnelSend,
        DropReason::BadReplySource,
        DropReason::BadReplyDestination,
        DropReason::ReplyUnreadable,
        DropReason::ReplyCap,
        DropReason::InjectFailed,
        DropReason::TunnelAuth,
        DropReason::UnexpectedHandshake,
        DropReason::UnexpectedControl,
    ];

    fn index(self) -> usize {
        DropReason::ALL.iter().position(|r| *r == self).unwrap_or(0)
    }
}

/// Drop counters by reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropCounters([u64; DROP_REASONS]);

impl DropCounters {
    /// Adds one drop.
    pub fn add(&mut self, reason: DropReason) {
        if let Some(c) = self.0.get_mut(reason.index()) {
            *c = c.saturating_add(1);
        }
    }

    /// Count for `reason`.
    pub fn get(&self, reason: DropReason) -> u64 {
        self.0.get(reason.index()).copied().unwrap_or(0)
    }

    /// Sum of all drops.
    pub fn total(&self) -> u64 {
        self.0.iter().fold(0u64, |a, b| a.saturating_add(*b))
    }

    /// Non-zero counters as a map (the serialised form).
    pub fn to_map(&self) -> BTreeMap<DropReason, u64> {
        DropReason::ALL
            .iter()
            .filter_map(|r| {
                let v = self.get(*r);
                (v > 0).then_some((*r, v))
            })
            .collect()
    }
}

impl Serialize for DropCounters {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_map().serialize(s)
    }
}

impl<'de> Deserialize<'de> for DropCounters {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let map = BTreeMap::<DropReason, u64>::deserialize(d)?;
        let mut c = DropCounters::default();
        for (r, v) in map {
            if let Some(slot) = c.0.get_mut(r.index()) {
                *slot = v;
            }
        }
        Ok(c)
    }
}

/// Sensor packet counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorCounters {
    /// IP packets handed to the core by the capture path.
    pub captured: u64,
    /// Captured packets not addressed to a decoy (ignored, not drops).
    pub not_decoy: u64,
    /// Packets sent into a tunnel.
    pub forwarded: u64,
    /// Of which carried in a lossless envelope.
    pub forwarded_wrapped: u64,
    /// Link-layer padding removed from short frames.
    pub link_padding_stripped: u64,
    /// Captured packets with at least one anomaly (forwarded anyway).
    pub anomalous: u64,
    /// Captured fragments (forwarded as fragments).
    pub fragments: u64,
    /// Replies handed to the injection path.
    pub injected: u64,
    /// Heartbeats sent.
    pub heartbeats: u64,
    pub drops: DropCounters,
}

/// Scope of a cap that was reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum CapScope {
    Source { source: IpAddr },
    Global,
    Reply,
}

/// Phase in which an address conflict was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPhase {
    /// During the probe before claiming: the address is not claimed.
    Probe,
    /// After the claim: another host answers for the address.
    Runtime,
}

/// Where a configuration came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    File,
    ControlPlane,
}

/// Something wrong with a sensor, reported in its heartbeat while it lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorProblem {
    /// Captures nothing: a switch covers it, or it cannot know whether one does.
    Dark,
    /// Some decoy is withheld by a kill switch.
    Killed,
    /// No current kill list for `kill_warn_secs`, or the control plane's is behind the one
    /// applied.
    KillList,
    /// The kill list published is larger than `max_document_bytes`: it cannot be read.
    KillListTooLarge,
    /// The newest desired state was rolled back: no node acknowledged a heartbeat sent with
    /// it within the grace period. It is tried again, later each time.
    ConfigRolledBack,
    /// The applied desired state could not be written: a restart would not know it.
    StateNotSaved,
    /// The kill list could not be written: a restart would not know it.
    KillStateNotSaved,
    /// Hub: a problem a newer sensor reports and this hub does not know. The heartbeat is
    /// good all the same: unacknowledged, the sensor would undo every change it applies.
    #[serde(other)]
    Unknown,
}

/// Every event the sensor or hub reports.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EdgeEvent {
    /// The sensor started forwarding.
    SensorStarted {
        sensor_id: String,
        decoys: usize,
        nodes: usize,
    },
    /// The sensor stopped; `clean` is false when some installed state could not be removed.
    SensorStopped { sensor_id: String, clean: bool },
    /// A tunnel to a farm node completed its handshake.
    TunnelUp { node: String, endpoint: SocketAddr },
    /// A tunnel stopped carrying traffic.
    TunnelDown { node: String, reason: String },
    /// The set of nodes eligible for new traffic changed.
    NodeChange { eligible: Vec<String> },
    /// Result of the path-capacity probe towards a node.
    PathReport(PathReport),
    /// An on-link address is now answered for by the sensor.
    AddressClaimed { address: IpAddr },
    /// Another host answers for an address the sensor claims or wanted to claim.
    AddressConflict {
        address: IpAddr,
        other_mac: String,
        phase: ConflictPhase,
    },
    /// A rate cap was reached (reported at most every 10 s per scope).
    CapReached(CapScope),
    /// Captured packets larger than the interface MTU: receive offload is coalescing
    /// segments and must be disabled (`ethtool -K <if> gro off lro off`).
    OffloadSuspected { captured_len: usize, limit: usize },
    /// A configuration was applied.
    ConfigApplied { version: u64, source: ConfigSource },
    /// A configuration was refused; the running one is kept.
    ConfigRejected {
        version: u64,
        source: ConfigSource,
        reasons: Vec<String>,
    },
    /// An applied configuration failed its post-apply health check and was reverted.
    ConfigRolledBack {
        version: u64,
        restored: u64,
        reason: String,
    },
    /// What kill switches keep the sensor from capturing changed: everything (`dark`, with
    /// the reason) or single addresses. Both empty: nothing is withheld any more.
    CaptureWithheld {
        dark: Option<String>,
        addresses: Vec<IpAddr>,
    },
    /// The sensor's problems changed.
    HealthChanged { problems: Vec<SensorProblem> },
    /// Hub: a sensor completed a handshake.
    SensorUp {
        sensor: String,
        endpoint: SocketAddr,
    },
    /// Hub: no authenticated packet from a sensor within the liveness timeout.
    SensorDown { sensor: String },
    /// Hub: a sensor's endpoint changed (WireGuard roaming).
    SensorRoamed {
        sensor: String,
        from: SocketAddr,
        to: SocketAddr,
    },
    /// Hub: a sensor key was revoked.
    SensorRevoked { sensor: String },
    /// Hub: the revocation of a key was lifted at run time; the key may be authorised again.
    KeyUnrevoked { public_key: crate::keys::PublicKey },
    /// Hub: the revocation list could not be written. A revocation is in force in this
    /// process all the same and the write is retried; a lifted one is not applied.
    RevocationsNotSaved { reason: String },
    /// Hub: a heartbeat arrived.
    Heartbeat {
        sensor: String,
        heartbeat: Box<crate::heartbeat::Heartbeat>,
    },
}

/// Receives events. Implementations must be cheap and non-blocking: they are called on the
/// packet path (rarely: events are state changes, not per-packet).
pub trait EdgeObserver: Send + Sync {
    fn on_event(&self, event: &EdgeEvent);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl EdgeObserver for NullObserver {
    fn on_event(&self, _event: &EdgeEvent) {}
}

/// Logs events as JSON through `tracing` (target `rsh_edge::event`).
#[derive(Clone, Copy, Debug, Default)]
pub struct TracingObserver;

impl EdgeObserver for TracingObserver {
    fn on_event(&self, event: &EdgeEvent) {
        let json = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_owned());
        tracing::info!(target: "rsh_edge::event", event = %json);
    }
}

/// Keeps events in memory (tests and diagnostics). Bounded: beyond `max`, the oldest go.
#[derive(Debug)]
pub struct CollectingObserver {
    events: Mutex<Vec<EdgeEvent>>,
    max: usize,
}

impl CollectingObserver {
    /// Keeps at most `max` events.
    pub fn new(max: usize) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            max,
        }
    }

    /// A copy of the events so far.
    pub fn events(&self) -> Vec<EdgeEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }
}

impl Default for CollectingObserver {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl EdgeObserver for CollectingObserver {
    fn on_event(&self, event: &EdgeEvent) {
        if let Ok(mut e) = self.events.lock() {
            if e.len() >= self.max && !e.is_empty() {
                e.remove(0);
            }
            e.push(event.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_counters_round_trip() {
        let mut d = DropCounters::default();
        d.add(DropReason::ReplyCap);
        d.add(DropReason::ReplyCap);
        d.add(DropReason::Unreadable);
        assert_eq!(d.total(), 3);
        let json = serde_json::to_string(&d).expect("serialises");
        assert_eq!(json, r#"{"unreadable":1,"reply_cap":2}"#);
        let back: DropCounters = serde_json::from_str(&json).expect("parses");
        assert_eq!(back, d);
        assert_eq!(DropReason::ALL.len(), DROP_REASONS);
    }

    #[test]
    fn events_serialise_with_a_tag() {
        let e = EdgeEvent::CapReached(CapScope::Global);
        let json = serde_json::to_string(&e).expect("serialises");
        assert_eq!(json, r#"{"event":"cap_reached","scope":"global"}"#);
        let obs = CollectingObserver::new(1);
        obs.on_event(&e);
        obs.on_event(&EdgeEvent::NodeChange { eligible: vec![] });
        assert_eq!(obs.events().len(), 1);
    }
}
