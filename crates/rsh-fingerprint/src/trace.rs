//! Packet traces: captured packets with their capture times, the material of the
//! connection-level fingerprints (JA4SSH, JA4L/JA4LS).

use serde::{Deserialize, Serialize};

/// One captured packet, starting at the IP header, with its capture time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedPacket {
    /// Capture time in nanoseconds since the Unix epoch (any fixed origin works for
    /// latencies; JA4N needs the Unix epoch).
    pub time_ns: u64,
    /// The packet, from the IP header.
    pub bytes: Vec<u8>,
}

/// Largest number of packets a trace-based fingerprint reads.
pub const MAX_TRACE_PACKETS: usize = 100_000;
