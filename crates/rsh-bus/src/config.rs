//! Declarative topology: streams, durable consumers and key-value buckets.
//!
//! A [`Topology`] is applied by a privileged [`crate::Provisioner`]. Publishers never need
//! it. Every field is serde-deserialisable so the topology can live in versioned desired
//! state.

use serde::{Deserialize, Serialize};

use crate::error::BusError;
use crate::subject::{patterns_overlap, validate_name, validate_pattern, validate_subject};

/// Where a stream or bucket keeps its data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    /// On disk (default).
    #[default]
    File,
    /// In memory only.
    Memory,
}

/// A stream: a persistent, ordered log of every message published to its subjects.
///
/// Retention is by limits: the oldest messages are discarded first when the age, byte or
/// count limit is reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSpec {
    /// Stream name, `[A-Za-z0-9_-]{1,64}`.
    pub name: String,
    /// Subject patterns captured by the stream.
    pub subjects: Vec<String>,
    /// Maximum age of a message, in seconds (0 = unlimited).
    #[serde(default)]
    pub max_age_secs: u64,
    /// Maximum total size, in bytes (0 = unlimited).
    #[serde(default)]
    pub max_bytes: u64,
    /// Maximum number of messages (0 = unlimited).
    #[serde(default)]
    pub max_messages: u64,
    /// Maximum size of one message payload, in bytes (0 = server default).
    #[serde(default)]
    pub max_message_bytes: u32,
    /// Number of replicas (1 to 5).
    #[serde(default = "default_replicas")]
    pub replicas: u8,
    /// Deduplication window keyed by the idempotency header, in seconds. Must not exceed
    /// `max_age_secs` when that is set.
    #[serde(default = "default_duplicate_window")]
    pub duplicate_window_secs: u64,
    /// Storage backend.
    #[serde(default)]
    pub storage: StorageKind,
}

fn default_replicas() -> u8 {
    1
}

fn default_duplicate_window() -> u64 {
    120
}

/// A durable pull consumer on a stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerSpec {
    /// Stream the consumer reads.
    pub stream: String,
    /// Durable name, `[A-Za-z0-9_-]{1,64}`.
    pub name: String,
    /// Only messages matching one of these patterns are delivered (empty = all).
    #[serde(default)]
    pub filter_subjects: Vec<String>,
    /// How long a delivered message may stay unacknowledged before it is redelivered, in
    /// milliseconds.
    #[serde(default = "default_ack_wait")]
    pub ack_wait_ms: u64,
    /// How many deliveries a message gets before it is dead-lettered (at least 1).
    #[serde(default = "default_max_deliveries")]
    pub max_deliveries: u32,
    /// Where dead-lettered messages are published. `None` drops them (counted).
    #[serde(default)]
    pub dead_letter_subject: Option<String>,
    /// Most messages delivered and not yet acknowledged at once.
    #[serde(default = "default_max_ack_pending")]
    pub max_ack_pending: u32,
}

fn default_ack_wait() -> u64 {
    30_000
}

fn default_max_deliveries() -> u32 {
    5
}

fn default_max_ack_pending() -> u32 {
    1_000
}

/// An ephemeral pull consumer that starts at a point in time instead of at the start of the
/// stream (replays). The server assigns its name and removes it after
/// `inactive_threshold_ms` without a fetch; dropping the handle of an in-memory one removes
/// it at once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartTimeSpec {
    /// Stream the consumer reads.
    pub stream: String,
    /// First message delivered: the first one the stream stored at or after this time.
    pub start: std::time::SystemTime,
    /// Only messages matching one of these patterns are delivered (empty = all).
    #[serde(default)]
    pub filter_subjects: Vec<String>,
    /// Acknowledgement wait, in milliseconds.
    #[serde(default = "default_ack_wait")]
    pub ack_wait_ms: u64,
    /// Deliveries before a message is dead-lettered (at least 1).
    #[serde(default = "default_max_deliveries")]
    pub max_deliveries: u32,
    /// Where dead-lettered messages are published. `None` drops them (counted).
    #[serde(default)]
    pub dead_letter_subject: Option<String>,
    /// Most messages delivered and not yet acknowledged at once.
    #[serde(default = "default_max_ack_pending")]
    pub max_ack_pending: u32,
    /// The server deletes the consumer after this long without activity, in milliseconds.
    #[serde(default = "default_inactive_threshold")]
    pub inactive_threshold_ms: u64,
}

fn default_inactive_threshold() -> u64 {
    300_000
}

impl StartTimeSpec {
    /// A consumer of every subject of `stream` from `start`, with the default limits.
    pub fn new(stream: impl Into<String>, start: std::time::SystemTime) -> Self {
        Self {
            stream: stream.into(),
            start,
            filter_subjects: Vec::new(),
            ack_wait_ms: default_ack_wait(),
            max_deliveries: default_max_deliveries(),
            dead_letter_subject: None,
            max_ack_pending: default_max_ack_pending(),
            inactive_threshold_ms: default_inactive_threshold(),
        }
    }

    /// Checks the stream name, patterns and limits.
    pub fn validate(&self) -> Result<(), BusError> {
        validate_name(&self.stream)?;
        for s in &self.filter_subjects {
            validate_pattern(s)?;
        }
        if let Some(d) = &self.dead_letter_subject {
            validate_subject(d)?;
        }
        if self.max_deliveries == 0 || self.ack_wait_ms == 0 || self.max_ack_pending == 0 {
            return Err(invalid(format!(
                "start-time consumer on {}: max_deliveries, ack_wait_ms and max_ack_pending must be > 0",
                self.stream
            )));
        }
        if self.inactive_threshold_ms < 1_000 {
            return Err(invalid(format!(
                "start-time consumer on {}: inactive_threshold_ms must be >= 1000",
                self.stream
            )));
        }
        Ok(())
    }
}

/// A key-value bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvBucketSpec {
    /// Bucket name, `[A-Za-z0-9_-]{1,64}`.
    pub bucket: String,
    /// Age after which every entry expires, in seconds (0 = never).
    #[serde(default)]
    pub max_age_secs: u64,
    /// Whether `put` and `compare_and_set` may carry a per-key TTL (NATS server 2.11 or
    /// later).
    #[serde(default)]
    pub per_key_ttl: bool,
    /// Maximum total size, in bytes (0 = unlimited).
    #[serde(default)]
    pub max_bytes: u64,
    /// Maximum size of one value, in bytes (0 = unlimited).
    #[serde(default)]
    pub max_value_bytes: u32,
    /// Number of replicas (1 to 5).
    #[serde(default = "default_replicas")]
    pub replicas: u8,
    /// Storage backend.
    #[serde(default)]
    pub storage: StorageKind,
}

/// Everything a privileged provisioner creates or updates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Topology {
    /// Streams.
    #[serde(default)]
    pub streams: Vec<StreamSpec>,
    /// Durable consumers.
    #[serde(default)]
    pub consumers: Vec<ConsumerSpec>,
    /// Key-value buckets.
    #[serde(default)]
    pub kv_buckets: Vec<KvBucketSpec>,
}

fn invalid(msg: String) -> BusError {
    BusError::InvalidConfig(msg)
}

impl StreamSpec {
    /// Checks names, subjects and limits.
    pub fn validate(&self) -> Result<(), BusError> {
        validate_name(&self.name)?;
        if self.subjects.is_empty() {
            return Err(invalid(format!("stream {} has no subject", self.name)));
        }
        for s in &self.subjects {
            validate_pattern(s)?;
        }
        if !(1..=5).contains(&self.replicas) {
            return Err(invalid(format!(
                "stream {}: replicas must be 1..=5",
                self.name
            )));
        }
        if self.max_age_secs > 0 && self.duplicate_window_secs > self.max_age_secs {
            return Err(invalid(format!(
                "stream {}: duplicate window exceeds max age",
                self.name
            )));
        }
        Ok(())
    }
}

impl ConsumerSpec {
    /// Checks names, filters and limits.
    pub fn validate(&self) -> Result<(), BusError> {
        validate_name(&self.stream)?;
        validate_name(&self.name)?;
        for s in &self.filter_subjects {
            validate_pattern(s)?;
        }
        if let Some(d) = &self.dead_letter_subject {
            validate_subject(d)?;
        }
        if self.max_deliveries == 0 {
            return Err(invalid(format!(
                "consumer {}: max_deliveries must be >= 1",
                self.name
            )));
        }
        if self.ack_wait_ms == 0 {
            return Err(invalid(format!(
                "consumer {}: ack_wait_ms must be > 0",
                self.name
            )));
        }
        if self.max_ack_pending == 0 {
            return Err(invalid(format!(
                "consumer {}: max_ack_pending must be > 0",
                self.name
            )));
        }
        Ok(())
    }
}

impl KvBucketSpec {
    /// Checks the name and limits.
    pub fn validate(&self) -> Result<(), BusError> {
        validate_name(&self.bucket)?;
        if !(1..=5).contains(&self.replicas) {
            return Err(invalid(format!(
                "bucket {}: replicas must be 1..=5",
                self.bucket
            )));
        }
        Ok(())
    }
}

impl Topology {
    /// Checks every item, that names are unique, that streams do not overlap, that every
    /// consumer names an existing stream, and that every dead-letter subject is captured by
    /// a stream other than the consumer's own.
    pub fn validate(&self) -> Result<(), BusError> {
        for s in &self.streams {
            s.validate()?;
        }
        for (i, a) in self.streams.iter().enumerate() {
            for b in self.streams.iter().skip(i.saturating_add(1)) {
                if a.name == b.name {
                    return Err(invalid(format!("duplicate stream {}", a.name)));
                }
                for sa in &a.subjects {
                    for sb in &b.subjects {
                        if patterns_overlap(sa, sb) {
                            return Err(invalid(format!(
                                "streams {} and {} overlap on {sa} / {sb}",
                                a.name, b.name
                            )));
                        }
                    }
                }
            }
        }
        for (i, c) in self.consumers.iter().enumerate() {
            c.validate()?;
            if self
                .consumers
                .iter()
                .skip(i.saturating_add(1))
                .any(|o| o.stream == c.stream && o.name == c.name)
            {
                return Err(invalid(format!(
                    "duplicate consumer {}/{}",
                    c.stream, c.name
                )));
            }
            if !self.streams.iter().any(|s| s.name == c.stream) {
                return Err(invalid(format!(
                    "consumer {} names unknown stream {}",
                    c.name, c.stream
                )));
            }
            if let Some(d) = &c.dead_letter_subject {
                let target = self.streams.iter().find(|s| {
                    s.subjects
                        .iter()
                        .any(|p| crate::subject::subject_matches(p, d))
                });
                match target {
                    None => {
                        return Err(invalid(format!(
                            "dead-letter subject {d} of consumer {} is captured by no stream",
                            c.name
                        )));
                    }
                    Some(t) if t.name == c.stream => {
                        return Err(invalid(format!(
                            "dead-letter subject {d} of consumer {} loops into its own stream",
                            c.name
                        )));
                    }
                    Some(_) => {}
                }
            }
        }
        for (i, b) in self.kv_buckets.iter().enumerate() {
            b.validate()?;
            if self
                .kv_buckets
                .iter()
                .skip(i.saturating_add(1))
                .any(|o| o.bucket == b.bucket)
            {
                return Err(invalid(format!("duplicate bucket {}", b.bucket)));
            }
        }
        Ok(())
    }
}

/// What a provisioning run created or updated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionReport {
    /// Streams created or updated.
    pub streams: Vec<String>,
    /// Consumers created or updated, as `stream/name`.
    pub consumers: Vec<String>,
    /// Buckets created or updated.
    pub kv_buckets: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(name: &str, subj: &str) -> StreamSpec {
        StreamSpec {
            name: name.into(),
            subjects: vec![subj.into()],
            max_age_secs: 0,
            max_bytes: 0,
            max_messages: 0,
            max_message_bytes: 0,
            replicas: 1,
            duplicate_window_secs: 120,
            storage: StorageKind::File,
        }
    }

    #[test]
    fn deserialises_with_defaults() {
        let t: Topology = serde_json::from_str(
            r#"{"streams":[{"name":"EV","subjects":["ev.>"]},{"name":"DLQ","subjects":["dlq.>"]}],
                "consumers":[{"stream":"EV","name":"ingest","dead_letter_subject":"dlq.ingest"}]}"#,
        )
        .expect("parse");
        assert_eq!(t.streams[0].replicas, 1);
        assert_eq!(t.consumers[0].max_deliveries, 5);
        assert!(t.validate().is_ok());
    }

    #[test]
    fn rejects_overlap_and_loops() {
        let t = Topology {
            streams: vec![stream("A", "ev.>"), stream("B", "ev.x")],
            ..Default::default()
        };
        assert!(t.validate().is_err());
        let t = Topology {
            streams: vec![stream("A", "ev.>")],
            consumers: vec![ConsumerSpec {
                stream: "A".into(),
                name: "c".into(),
                filter_subjects: vec![],
                ack_wait_ms: 1000,
                max_deliveries: 1,
                dead_letter_subject: Some("ev.dlq".into()),
                max_ack_pending: 10,
            }],
            ..Default::default()
        };
        assert!(t.validate().is_err());
    }
}
