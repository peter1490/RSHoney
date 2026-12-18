//! The heartbeat a sensor sends to each farm node inside the tunnel.
//!
//! It carries counters, queue depth, tunnel state and the sensor clock — nothing else (no
//! configuration, no addresses of other nodes, no host details). It is JSON inside a control
//! envelope; the hub parses it with a size bound and `deny_unknown_fields` (a sensor is
//! untrusted: its heartbeat is data, never instructions).

use serde::{Deserialize, Serialize};

use crate::event::DropCounters;
use crate::tunnel::TunnelState;

/// Largest heartbeat body accepted by the hub.
pub const MAX_HEARTBEAT_BYTES: usize = 1200;

/// Heartbeat format version.
pub const HEARTBEAT_VERSION: u8 = 1;

/// Sensor health, sent every `heartbeat.interval_secs` to every node with a tunnel up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    /// Format version.
    pub v: u8,
    /// Sequence number (per sensor process, all nodes share it).
    pub seq: u64,
    /// Sensor wall clock, milliseconds since the Unix epoch.
    pub clock_unix_ms: u64,
    /// Sensor monotonic clock, milliseconds since start (uptime of the process).
    pub uptime_ms: u64,
    /// State of the tunnel this heartbeat travels in.
    pub tunnel: TunnelState,
    /// Captured IP packets.
    pub captured: u64,
    /// Packets forwarded into tunnels (all nodes).
    pub forwarded: u64,
    /// Replies injected.
    pub injected: u64,
    /// Drops by reason (non-zero only).
    pub drops: DropCounters,
    /// Packets waiting in pending queues (all nodes).
    pub queue_depth: u32,
}

impl Heartbeat {
    /// JSON body.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Parses a body, refusing anything larger than [`MAX_HEARTBEAT_BYTES`].
    pub fn decode(body: &[u8]) -> Option<Heartbeat> {
        if body.len() > MAX_HEARTBEAT_BYTES {
            return None;
        }
        let hb: Heartbeat = serde_json::from_slice(body).ok()?;
        (hb.v == HEARTBEAT_VERSION).then_some(hb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::DropReason;

    #[test]
    fn round_trip_and_bounds() {
        let mut drops = DropCounters::default();
        for r in DropReason::ALL {
            drops.add(r);
        }
        let hb = Heartbeat {
            v: HEARTBEAT_VERSION,
            seq: u64::MAX,
            clock_unix_ms: u64::MAX,
            uptime_ms: u64::MAX,
            tunnel: TunnelState::Up,
            captured: u64::MAX,
            forwarded: u64::MAX,
            injected: u64::MAX,
            drops,
            queue_depth: u32::MAX,
        };
        let body = hb.encode();
        // Even with every counter at its maximum the heartbeat fits in one small packet.
        assert!(body.len() <= MAX_HEARTBEAT_BYTES, "{} bytes", body.len());
        assert_eq!(Heartbeat::decode(&body), Some(hb));
        assert_eq!(Heartbeat::decode(b"{\"v\":1,\"extra\":true}"), None);
        assert_eq!(Heartbeat::decode(&vec![b' '; 5000]), None);
    }
}
