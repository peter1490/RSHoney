//! The limits of what one twin's traffic may cost the node (`outbound` in the node
//! configuration). A twin can make thousands of connections a second: events are written in
//! full for the first ones of a window and counted after that, the queue between the fake
//! internet and the events is bounded in entries and bytes, and the bytes kept per session
//! are bounded too. Everything that is left out is counted and said.

use serde::{Deserialize, Serialize};

/// Bounds of the record of twins' traffic.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutboundLimits {
    /// Length of an aggregation window of one twin, in milliseconds.
    pub window_ms: u64,
    /// Events one twin may have written in full in one window. Later ones are counted per
    /// destination and summarised when the window ends.
    pub events_per_window: u32,
    /// Credential events one twin may have written in full in one window, on top of
    /// [`Self::events_per_window`]: a flood of connections does not hide the passwords.
    pub credentials_per_window: u32,
    /// Distinct destinations a window counts apart. Others are counted together.
    pub destinations_per_window: usize,
    /// Events the whole node writes a second for twins' traffic.
    pub node_events_per_second: u32,
    /// Events the node may write at once before that rate applies.
    pub node_event_burst: u32,
    /// Windows open at once. Traffic of more twins than this shares one window.
    pub max_windows: usize,
    /// Events and objects waiting to be written.
    pub queue_entries: usize,
    /// Bytes waiting to be written.
    pub queue_bytes: u64,
    /// Objects kept for one session, or for the recording made after it.
    pub session_objects: u32,
    /// Bytes kept for one session, or for the recording made after it.
    pub session_object_bytes: u64,
    /// A recording made after its session is sealed this long after its last object.
    pub late_quiet_ms: u64,
    /// ... or this long after it was opened, whatever arrives.
    pub late_max_age_ms: u64,
    /// Recordings made after their session that are open at once.
    pub max_late_recordings: usize,
    /// Time one object may take to be stored, in milliseconds.
    pub store_timeout_ms: u64,
    /// Time the node waits at shutdown for what is queued to be written, in milliseconds.
    pub drain_ms: u64,
}

impl Default for OutboundLimits {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            events_per_window: 100,
            credentials_per_window: 50,
            destinations_per_window: 32,
            node_events_per_second: 200,
            node_event_burst: 2_000,
            max_windows: 1_024,
            queue_entries: 4_096,
            queue_bytes: 64 * 1024 * 1024,
            session_objects: 256,
            session_object_bytes: 64 * 1024 * 1024,
            late_quiet_ms: 30_000,
            late_max_age_ms: 300_000,
            max_late_recordings: 32,
            store_timeout_ms: 30_000,
            drain_ms: 10_000,
        }
    }
}

impl OutboundLimits {
    /// What would make the limits useless, as a message naming the setting.
    pub fn validate(&self) -> Result<(), String> {
        let zero = [
            ("window_ms", self.window_ms == 0),
            ("events_per_window", self.events_per_window == 0),
            ("destinations_per_window", self.destinations_per_window == 0),
            ("node_events_per_second", self.node_events_per_second == 0),
            ("node_event_burst", self.node_event_burst == 0),
            ("max_windows", self.max_windows == 0),
            ("queue_entries", self.queue_entries == 0),
            ("queue_bytes", self.queue_bytes == 0),
            ("max_late_recordings", self.max_late_recordings == 0),
            ("store_timeout_ms", self.store_timeout_ms == 0),
        ];
        match zero.iter().find(|(_, z)| *z) {
            Some((name, _)) => Err(format!("outbound.{name} must not be 0")),
            None => Ok(()),
        }
    }
}
