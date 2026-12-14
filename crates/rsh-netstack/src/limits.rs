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
