//! Resource limits of a stack. Operational safety bounds, not persona behaviour.

use serde::{Deserialize, Serialize};

/// Explicit bounds on memory and work. Every table the stack keeps is limited by one of these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StackLimits {
    /// Connections in any state, all hosts together.
    pub max_connections: usize,
    /// Half-open (SYN-RECEIVED) connections, all hosts together.
    pub max_half_open: usize,
    /// Half-open connections from one source address.
    pub max_half_open_per_source: usize,
    /// Connections in any state from one source address.
    pub max_connections_per_source: usize,
    /// Connections in TIME-WAIT; beyond this the oldest is recycled.
    pub max_time_wait: usize,
    /// Out-of-order segments held per connection.
    pub max_reassembly_segments: usize,
    /// Bytes held in send, receive and reassembly buffers, all connections together.
    pub max_buffered_bytes: usize,
    /// Telemetry events returned by one call; further events are counted and dropped.
    pub max_events_per_call: usize,
    /// Hash buckets of per-destination rate limiters and counters.
    pub rate_limit_buckets: usize,
    /// Packets returned by one call (a backstop against runaway output).
    pub max_transmit_per_call: usize,
}

impl Default for StackLimits {
    fn default() -> Self {
        StackLimits {
            max_connections: 4096,
            max_half_open: 1024,
            max_half_open_per_source: 64,
            max_connections_per_source: 256,
            max_time_wait: 1024,
            max_reassembly_segments: 64,
            max_buffered_bytes: 64 * 1024 * 1024,
            max_events_per_call: 1024,
            rate_limit_buckets: 1024,
            max_transmit_per_call: 4096,
        }
    }
}

/// Bounds added after [`StackLimits`] was frozen (it is built field by field by its users, so
/// it cannot grow). Pass them with [`crate::Stack::new_extended`] or
/// [`crate::Stack::set_extended_limits`]; [`crate::Stack::new`] uses the defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExtendedLimits {
    /// Datagrams being reassembled from fragments, all hosts together; beyond, the oldest is
    /// dropped.
    pub max_fragment_queues: usize,
    /// Fragments (pieces) held for one datagram; beyond, the datagram is dropped.
    pub max_fragments_per_datagram: usize,
    /// Bytes held by fragment reassembly, all datagrams together.
    pub max_fragment_bytes: usize,
    /// Client SYNs remembered for connections opened through SYN cookies (so that they can
    /// be attached to the accepted connection); beyond, the oldest is forgotten.
    pub max_cookie_syns: usize,
    /// IPv6 extension headers walked per packet; more makes the packet malformed.
    pub max_ipv6_extension_headers: usize,
    /// SACK ranges remembered per connection (the scoreboard of `sack_recovery`).
    pub max_sack_ranges: usize,
    /// Path MTUs remembered per host (`ip.path_mtu`); beyond, the oldest is forgotten.
    pub max_path_mtus: usize,
}

impl Default for ExtendedLimits {
    fn default() -> Self {
        ExtendedLimits {
            max_fragment_queues: 64,
            max_fragments_per_datagram: 64,
            max_fragment_bytes: 2 * 1024 * 1024,
            max_cookie_syns: 256,
            max_ipv6_extension_headers: 8,
            max_sack_ranges: 16,
            max_path_mtus: 1024,
        }
    }
}
