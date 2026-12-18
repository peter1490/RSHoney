//! Recorder configuration: limits, failure policy and packet-synthesis parameters.
//!
//! Nothing here is visible to the attacker — the recorder never changes the bytes on the wire —
//! but every limit and every parameter of the synthesised packets is still data, not code, so
//! that an analyst can see in the manifest exactly what was configured.

use serde::{Deserialize, Serialize};

/// What to do when the recorder cannot store something.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailurePolicy {
    /// Keep serving; the session is recorded as far as possible and the failure is reported.
    /// Suitable for Replica traffic.
    #[default]
    ContinueUnrecorded,
    /// Signal the caller to stop and make every wrapped stream fail its next read or write.
    /// Required for twin sessions (the plan's fail-closed rule).
    FailClosed,
}

/// Recording limits. Memory held by a session is bounded by `max_session_bytes`, and by
/// `max_total_bytes` across all sessions of one [`crate::Recorder`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecordingLimits {
    /// Bytes of stream data, datagrams and raw packets kept in memory for one session, each
    /// chunk counting `chunk_overhead_bytes` extra. Past it, recording stops and the
    /// truncation is recorded.
    pub max_session_bytes: u64,
    /// The same budget shared by every session of one recorder.
    pub max_total_bytes: u64,
    /// Accounting cost of one recorded chunk's metadata (transcript entry and arena slack).
    pub chunk_overhead_bytes: u64,
    /// Largest body or file stored; longer ones are stored truncated and flagged.
    pub max_object_bytes: u64,
    /// Bodies and files per session.
    pub max_bodies_per_session: u32,
    /// Streams per session.
    pub max_streams_per_session: u32,
    /// Bytes of semantic notes per session (serialised as JSON lines).
    pub max_notes_bytes: u64,
    /// Bytes of TLS key-log lines per session.
    pub max_key_log_bytes: u64,
    /// Longest single key-log line accepted.
    pub max_key_log_line: u32,
    /// Raw packets longer than this are cut (the original length is kept).
    pub max_raw_packet_bytes: u32,
    /// Raw-packet interfaces per session.
    pub max_raw_interfaces: u32,
}

impl Default for RecordingLimits {
    fn default() -> Self {
        Self {
            max_session_bytes: 32 * 1024 * 1024,
            max_total_bytes: 1024 * 1024 * 1024,
            chunk_overhead_bytes: 128,
            max_object_bytes: 256 * 1024 * 1024,
            max_bodies_per_session: 4096,
            max_streams_per_session: 64,
            max_notes_bytes: 1024 * 1024,
            max_key_log_bytes: 64 * 1024,
            max_key_log_line: 1024,
            max_raw_packet_bytes: 262_144,
            max_raw_interfaces: 8,
        }
    }
}

/// What the synthesiser emits when a stream ended without an observed FIN or RST.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseAction {
    /// Nothing: the capture ends with the connection open.
    None,
    /// A FIN from the decoy, acknowledged by the peer.
    Fin,
    /// A RST from the decoy.
    Rst,
}

/// Parameters of synthesised TCP/IP and UDP/IP headers. These packets are labelled as
/// synthesised in the capture; the values only need to be plausible and consistent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SynthesisConfig {
    /// Maximum segment size over IPv4.
    pub mss_ipv4: u16,
    /// Maximum segment size over IPv6.
    pub mss_ipv6: u16,
    /// Advertised receive window (unscaled).
    pub window: u16,
    /// IPv4 TTL and IPv6 hop limit.
    pub ttl: u8,
    /// The receiver acknowledges after this many full segments (delayed ACK), and always at the
    /// end of a chunk unless the reply carries the acknowledgement.
    pub ack_every_segments: u32,
    /// Close emitted after a timeout.
    pub on_timeout: CloseAction,
    /// Close emitted after an I/O error other than a reset.
    pub on_error: CloseAction,
    /// Close emitted when the stream was dropped without being shut down.
    pub on_drop: CloseAction,
}

impl Default for SynthesisConfig {
    fn default() -> Self {
        Self {
            mss_ipv4: 1460,
            mss_ipv6: 1440,
            window: 65535,
            ttl: 64,
            ack_every_segments: 2,
            on_timeout: CloseAction::Fin,
            on_error: CloseAction::Rst,
            on_drop: CloseAction::Fin,
        }
    }
}

/// Writing captures to the sink while the session runs, instead of only at finish.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpillConfig {
    /// When the material a session holds in memory reaches this many bytes, what was recorded
    /// so far is synthesised and appended to the session's open capture uploads, and its memory
    /// is released. 0 (the default) never spills: captures are written at finish. A failed
    /// spill write is a storage failure, so under `fail_closed` it stops the session.
    pub threshold_bytes: u64,
}

/// Complete recorder configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecorderConfig {
    pub limits: RecordingLimits,
    pub failure_policy: FailurePolicy,
    pub synthesis: SynthesisConfig,
    /// Size of the pieces in which objects are streamed to the sink.
    pub upload_chunk_bytes: u32,
    /// Incremental capture writing.
    pub spill: SpillConfig,
    /// How long `finish` waits for bodies still being written before sealing the manifest
    /// (0: no wait). Bodies that complete in time are listed as artifacts; the others are
    /// listed as `bodies_in_progress`.
    pub body_finish_wait_ms: u32,
    /// Bounds on the decoded companions of streams marked compressed.
    pub inflate: crate::inflate::InflateConfig,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            limits: RecordingLimits::default(),
            failure_policy: FailurePolicy::default(),
            synthesis: SynthesisConfig::default(),
            upload_chunk_bytes: 64 * 1024,
            spill: SpillConfig::default(),
            body_finish_wait_ms: 0,
            inflate: crate::inflate::InflateConfig::default(),
        }
    }
}

impl RecorderConfig {
    pub(crate) fn upload_chunk(&self) -> usize {
        usize::try_from(self.upload_chunk_bytes)
            .unwrap_or(64 * 1024)
            .clamp(4 * 1024, 8 * 1024 * 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_deserialise_from_empty_object() {
        let c: RecorderConfig = serde_json::from_str("{}").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c, RecorderConfig::default());
        assert_eq!(c.upload_chunk(), 64 * 1024);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let r: Result<RecorderConfig, _> = serde_json::from_str(r#"{"limits":{"nope":1}}"#);
        assert!(r.is_err());
    }
}
