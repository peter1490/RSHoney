//! Ingest: the first stage. Treats every message as hostile.
//!
//! Order of checks: limits first (size, emptiness, schema-version header), then parsing with
//! rsh-core's bounded reader, then rsh-core's validation. Anything that fails is quarantined
//! with a reason code; the raw bytes are never altered (their digest stays on the item and the
//! bus dead-letters the original message).
//!
//! For accepted events: the idempotency key, the routing hints, producer sequence tracking
//! (gaps, late arrivals, duplicates), clock sanity (an event time far in the future or the past
//! is kept as is and flagged, never re-timed), `event.ingested`, and removal of any
//! `rshoney.pipeline` block a producer tried to supply.

mod sequence;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_core::event::{EventError, EventLimits, IssueSeverity};
use rsh_core::{Event, Timestamp};
use serde::{Deserialize, Serialize};

pub use sequence::{ProducerSeq, SeqVerdict, SequenceState};

use crate::annotations::IngestInfo;
use crate::error::WorkerError;
use crate::idempotency::event_key;
use crate::item::{Disposition, WorkItem, caps};
use crate::partition::{Partition, stable_hash};
use crate::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};

/// Stage name.
pub const NAME: &str = "ingest";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "limits, parsing and validation; keys, routing, producer sequences, clocks",
    needs: &[],
    produces: &[caps::EVENT, caps::INGEST],
    after: &[],
    before: &[],
    partition: Partition::Producer,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::QUARANTINE,
    sees_carriers: false,
    placeholder: false,
};

/// Quarantine reason codes of this stage.
pub mod codes {
    /// Larger than `max_event_bytes`.
    pub const OVERSIZE: &str = "oversize";
    /// Zero bytes.
    pub const EMPTY: &str = "empty";
    /// Not JSON.
    pub const MALFORMED_JSON: &str = "malformed_json";
    /// JSON, but not an event (wrong type or missing field).
    pub const SCHEMA_MISMATCH: &str = "schema_mismatch";
    /// `event.dataset` is not a known dataset.
    pub const UNKNOWN_DATASET: &str = "unknown_dataset";
    /// Parsed, but validation found an error.
    pub const INVALID_VALUE: &str = "invalid_value";
    /// The `Rsh-Schema-Version` header names a version this build does not read.
    pub const UNSUPPORTED_SCHEMA_VERSION: &str = "unsupported_schema_version";
}

/// `stages.ingest` configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IngestConfig {
    /// Largest accepted message, bytes.
    pub max_event_bytes: usize,
    /// Accepted `Rsh-Schema-Version` header values (a missing header is accepted).
    pub schema_versions: Vec<String>,
    /// An event time more than this ahead of the reference clock is flagged `clock_future`.
    pub clock_future_secs: u64,
    /// An event time more than this behind the reference clock is flagged `clock_past`.
    pub clock_past_secs: u64,
    /// Producer sequence numbers remembered per producer.
    pub sequence_window: usize,
    /// Producers tracked per lane.
    pub max_producers: usize,
    /// Recent event keys remembered per lane (duplicates of events without a sequence).
    pub recent_keys: usize,
    /// Most validation warnings kept on an item.
    pub max_warnings: usize,
    /// Trust a `rshoney.pipeline.key` already in the event (replay of the event store's own
    /// output). Never for live traffic.
    pub trust_pipeline_key: bool,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            max_event_bytes: EventLimits::default().max_json_bytes,
            schema_versions: vec!["1".to_owned()],
            clock_future_secs: 300,
            clock_past_secs: 7 * 24 * 3600,
            sequence_window: 4096,
            max_producers: 4096,
            recent_keys: 65_536,
            max_warnings: 16,
            trust_pipeline_key: false,
        }
    }
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: IngestConfig = setup.parse_config()?;
        if cfg.max_event_bytes == 0 || cfg.max_event_bytes > 64 * 1024 * 1024 {
            return Err(WorkerError::setup(
                NAME,
                "max_event_bytes must be within 1..=67108864",
            ));
        }
        let cfg = Arc::new(cfg);
        Ok(Arc::new(
            move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
                Ok(Box::new(Ingest::new(cfg.clone())))
            },
        ) as Arc<dyn crate::stage::LaneFactory>)
    })
}

/// The ingest stage (one per lane).
pub struct Ingest {
    cfg: Arc<IngestConfig>,
    state: SequenceState,
}

impl Ingest {
    /// A lane instance.
    pub fn new(cfg: Arc<IngestConfig>) -> Self {
        Self {
            cfg,
            state: SequenceState::default(),
        }
    }

    fn classify(bytes: &[u8], err: &EventError) -> (&'static str, String) {
        match err {
            EventError::TooLarge { size, limit } => {
                (codes::OVERSIZE, format!("{size} bytes, limit {limit}"))
            }
            EventError::Json { path, message } => {
                if serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_err() {
                    (codes::MALFORMED_JSON, message.to_string())
                } else if path == "event.dataset" {
                    (codes::UNKNOWN_DATASET, format!("at {path}: {message}"))
                } else {
                    (codes::SCHEMA_MISMATCH, format!("at {path}: {message}"))
                }
            }
        }
    }
}

fn excerpt(s: &str) -> String {
    crate::item::sanitize_detail(s).chars().take(200).collect()
}

/// Canonical text of the source address (routing key).
pub fn source_key(event: &Event) -> Option<String> {
    let src = event.source.as_ref()?;
    if let Some(ip) = src.ip {
        return Some(ip.to_string());
    }
    src.address.clone()
}

#[async_trait]
impl Stage for Ingest {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if item.event.is_some() {
            return Ok(());
        }
        let bytes = item.raw.bytes().clone();
        // 1. Limits.
        if bytes.is_empty() {
            item.quarantine(NAME, codes::EMPTY, "empty payload");
            return Ok(());
        }
        if bytes.len() > self.cfg.max_event_bytes {
            item.quarantine(
                NAME,
                codes::OVERSIZE,
                format!("{} bytes, limit {}", bytes.len(), self.cfg.max_event_bytes),
            );
            return Ok(());
        }
        let version = item
            .origin
            .as_ref()
            .and_then(|o| o.headers.get(rsh_bus::header::SCHEMA_VERSION))
            .map(str::to_owned);
        if let Some(v) = version
            && !self.cfg.schema_versions.contains(&v)
        {
            item.quarantine(
                NAME,
                codes::UNSUPPORTED_SCHEMA_VERSION,
                format!("schema version {:?}", excerpt(&v)),
            );
            return Ok(());
        }
        // 2. Parse.
        let limits = EventLimits {
            max_json_bytes: self.cfg.max_event_bytes,
        };
        let mut event = match Event::from_json_slice(&bytes, &limits) {
            Ok(e) => e,
            Err(e) => {
                let (code, detail) = Self::classify(&bytes, &e);
                item.quarantine(NAME, code, excerpt(&detail));
                return Ok(());
            }
        };
        // 3. Validate.
        let issues = event.validate();
        if let Some(err) = issues.iter().find(|i| i.severity == IssueSeverity::Error) {
            item.quarantine(
                NAME,
                codes::INVALID_VALUE,
                excerpt(&format!("at {}: {}", err.path, err.message)),
            );
            return Ok(());
        }
        let warnings: Vec<String> = issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Warning)
            .take(self.cfg.max_warnings)
            .map(|i| excerpt(&format!("{}: {}", i.path, i.message)))
            .collect();
        if !warnings.is_empty() {
            item.annotations.flag(
                NAME,
                "validation_warning",
                Some(format!("{} warnings", warnings.len())),
            );
        }

        // A producer may not supply the pipeline's own block.
        let supplied = event.rshoney.extra.remove("pipeline");
        let trusted_key = if self.cfg.trust_pipeline_key {
            supplied
                .as_ref()
                .and_then(|b| b.get("key"))
                .and_then(|k| k.as_str())
                .filter(|k| k.starts_with("evt:") && k.len() <= 200)
                .map(str::to_owned)
        } else {
            None
        };
        if supplied.is_some() && trusted_key.is_none() {
            item.annotations.flag(NAME, "pipeline_block_removed", None);
        }

        // Key and routing.
        item.key =
            trusted_key.unwrap_or_else(|| event_key(event.event.id.as_deref(), item.raw.sha256()));
        item.hints.source = source_key(&event);
        item.hints.session = event
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.clone())
            .filter(|s| !s.is_empty());
        item.hints.decoy = event
            .rshoney
            .decoy
            .as_ref()
            .and_then(|d| d.id.clone())
            .filter(|s| !s.is_empty());

        // Duplicates and producer sequences.
        let producer = item.producer().to_owned();
        let digest = stable_hash(0, item.raw.sha256());
        let seq = event.event.sequence;
        let duplicate = match seq {
            Some(s) => {
                let window = self.cfg.sequence_window;
                let verdict = self
                    .state
                    .producer(&producer, self.cfg.max_producers)
                    .observe(s, digest, window);
                match verdict {
                    SeqVerdict::InOrder => false,
                    SeqVerdict::Gap { missing } => {
                        cx.metrics().producer_gaps.add(&[&producer], 1);
                        item.annotations.flag(
                            NAME,
                            "producer_gap",
                            Some(format!("{missing} sequence numbers missing before {s}")),
                        );
                        false
                    }
                    SeqVerdict::Filled => {
                        cx.metrics().producer_gaps_filled.add(&[&producer], 1);
                        item.annotations.flag(NAME, "out_of_order_arrival", None);
                        false
                    }
                    SeqVerdict::TooOld => {
                        item.annotations.flag(NAME, "sequence_outside_window", None);
                        false
                    }
                    SeqVerdict::Duplicate => true,
                    SeqVerdict::Reused => {
                        item.annotations.flag(
                            NAME,
                            "producer_sequence_reused",
                            Some(format!("sequence {s} seen with another payload")),
                        );
                        false
                    }
                }
            }
            None => {
                let kd = stable_hash(1, item.key.as_bytes());
                self.state.seen_key(kd, self.cfg.recent_keys)
            }
        };
        if duplicate {
            item.disposition = Disposition::Duplicate {
                of: item.key.clone(),
            };
            return Ok(());
        }

        // Clock sanity against the bus's storage time (or the pipeline clock).
        let published = item.origin.as_ref().and_then(|o| o.published);
        let reference = published.unwrap_or_else(|| cx.env().now());
        let event_time = event.timestamp.to_system_time();
        let mut skew: Option<i64> = None;
        match event_time.duration_since(reference) {
            Ok(ahead) if ahead > Duration::from_secs(self.cfg.clock_future_secs) => {
                skew = Some(i64::try_from(ahead.as_secs()).unwrap_or(i64::MAX));
                item.annotations.flag(
                    NAME,
                    "clock_future",
                    Some(format!("{}s ahead", ahead.as_secs())),
                );
            }
            Ok(_) => {}
            Err(e) => {
                let behind = e.duration();
                if behind > Duration::from_secs(self.cfg.clock_past_secs) {
                    skew = Some(-i64::try_from(behind.as_secs()).unwrap_or(i64::MAX));
                    item.annotations.flag(
                        NAME,
                        "clock_past",
                        Some(format!("{}s behind", behind.as_secs())),
                    );
                }
            }
        }
        let ingested = published
            .and_then(Timestamp::from_system_time)
            .unwrap_or_else(|| cx.now());
        event.event.ingested = Some(ingested);

        item.annotations.ingest = Some(IngestInfo {
            producer,
            producer_sequence: seq,
            bytes: item.raw.len(),
            warnings,
            clock_skew_secs: skew,
        });
        item.event = Some(event);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        serde_json::to_vec(&self.state)
            .map(Some)
            .map_err(|e| StageError::State(e.to_string()))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let mut s: SequenceState =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        s.reindex();
        self.state = s;
        Ok(())
    }
}
