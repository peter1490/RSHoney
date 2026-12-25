//! The work item: one event (or one carrier of derived records) crossing the pipeline.

use std::time::{Duration, SystemTime};

use bytes::Bytes;
use rsh_core::Event;
use serde::{Deserialize, Serialize};

use crate::annotations::Annotations;
use crate::idempotency::sha256;
use crate::partition::PartitionHints;
use crate::records::Derived;

/// Capability names stages use in [`crate::stage::StageSpec::needs`] and `produces`.
pub mod caps {
    /// A parsed, validated event (`item.event`).
    pub const EVENT: &str = "event";
    /// Ingest metadata (producer, sequence, clock verdict).
    pub const INGEST: &str = "ingest";
    /// Canonical forms (`annotations.normalised`).
    pub const NORMALISED: &str = "normalised";
    /// Source context and class (`annotations.source`).
    pub const SOURCE_CONTEXT: &str = "source_context";
    /// Client fingerprints (`annotations.fingerprints`).
    pub const FINGERPRINTS: &str = "fingerprints";
    /// Honeytoken trips (`annotations.token_trips`).
    pub const TOKEN_TRIPS: &str = "token_trips";
    /// Credential intake done; the clear secret is gone (`annotations.credential`).
    pub const CREDENTIAL_PROTECTED: &str = "credential_protected";
    /// Session membership and session records (`annotations.session`).
    pub const SESSION: &str = "session";
    /// Visit membership and visit records (`annotations.visit`).
    pub const VISIT: &str = "visit";
}

/// Event or carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A message read from the bus (or a file): raw bytes, then a parsed event.
    Event,
    /// Derived records produced outside an event (on a tick, or for another key), routed by
    /// its [`PartitionHints`]. Has no event and no raw bytes.
    Carrier,
}

/// Where a message came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    /// Bus subject (or file name).
    pub subject: String,
    /// Stream (empty for files).
    pub stream: String,
    /// Durable consumer.
    pub consumer: String,
    /// Sequence in the stream (line number for files).
    pub stream_sequence: u64,
    /// Delivery attempt, from 1.
    pub delivery_count: u32,
    /// When the bus stored it.
    pub published: Option<SystemTime>,
    /// Bus headers.
    pub headers: rsh_bus::Headers,
}

/// The payload exactly as received.
#[derive(Clone, Debug)]
pub struct RawPayload {
    bytes: Bytes,
    sha256: [u8; 32],
    len: usize,
    redacted: bool,
}

impl RawPayload {
    /// Wraps received bytes.
    pub fn new(bytes: Bytes) -> Self {
        let sha256 = sha256(&bytes);
        let len = bytes.len();
        Self {
            bytes,
            sha256,
            len,
            redacted: false,
        }
    }

    /// No payload (carriers).
    pub fn empty() -> Self {
        Self {
            bytes: Bytes::new(),
            sha256: [0; 32],
            len: 0,
            redacted: false,
        }
    }

    /// The bytes. Empty once [`RawPayload::redact`] was called.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    /// SHA-256 of the bytes as received (kept after redaction).
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Size as received.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the payload was empty when received.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the bytes were dropped (they held a clear secret).
    pub fn is_redacted(&self) -> bool {
        self.redacted
    }

    /// Drops the bytes, keeping the digest and length. The credentials stage calls this once
    /// the secret is protected, so no later stage or sink can see it.
    pub fn redact(&mut self) {
        self.bytes = Bytes::new();
        self.redacted = true;
    }
}

/// Why an item stopped being processed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantine {
    /// Stage.
    pub stage: String,
    /// Reason code.
    pub code: String,
    /// Detail (sanitised, bounded).
    pub detail: String,
}

/// Processing state of an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Being processed.
    Active,
    /// Quarantined: later stages skip it; it is dead-lettered on the bus at the next commit.
    Quarantined(Quarantine),
    /// An exact duplicate of an event already processed: later stages skip it; it is
    /// acknowledged without output.
    Duplicate {
        /// Key of the original.
        of: String,
    },
}

/// One unit of work. See `STAGES.md` for how stages use it.
#[derive(Debug)]
pub struct WorkItem {
    /// Position in the pipeline's input order. Carriers carry the position of the item or tick
    /// that produced them.
    pub seq: u64,
    /// Event or carrier.
    pub kind: ItemKind,
    /// Where it came from (event items).
    pub origin: Option<Origin>,
    /// Raw payload (event items).
    pub raw: RawPayload,
    /// The parsed event. `None` before ingest and for carriers; for an active event item every
    /// stage after ingest finds it set.
    pub event: Option<Event>,
    /// Idempotency key: of the event (set by ingest) or of the carrier.
    pub key: String,
    /// Processing state.
    pub disposition: Disposition,
    /// Routing keys.
    pub hints: PartitionHints,
    /// What stages learnt.
    pub annotations: Annotations,
    /// Records produced so far.
    pub derived: Vec<Derived>,
    /// Pipeline clock (monotonic) when the item was admitted.
    pub admitted_at: Duration,
    /// Bus time (Unix milliseconds) that this item and all behind it have reached: at most the
    /// item's own stamp, less while older messages wait at admission or for redelivery.
    /// `None` without a bus stamp; `i64::MIN` while not known.
    pub bus_floor_ms: Option<i64>,
    /// An earlier run of the pipeline may have processed this message already: it came from
    /// the bus again, and not because this process put it off.
    pub replayed: bool,
}

impl WorkItem {
    /// An event item from received bytes.
    pub fn from_message(
        seq: u64,
        payload: Bytes,
        origin: Option<Origin>,
        producer: String,
        admitted_at: Duration,
    ) -> Self {
        let raw = RawPayload::new(payload);
        let key = format!("raw:{}", hex::encode(raw.sha256()));
        Self {
            seq,
            kind: ItemKind::Event,
            origin,
            raw,
            event: None,
            key,
            disposition: Disposition::Active,
            hints: PartitionHints {
                producer: Some(producer),
                ..PartitionHints::default()
            },
            annotations: Annotations::default(),
            derived: Vec::new(),
            admitted_at,
            bus_floor_ms: None,
            replayed: false,
        }
    }

    /// A carrier of derived records.
    pub fn carrier(seq: u64, key: String, hints: PartitionHints, derived: Vec<Derived>) -> Self {
        Self {
            seq,
            kind: ItemKind::Carrier,
            origin: None,
            raw: RawPayload::empty(),
            event: None,
            key,
            disposition: Disposition::Active,
            hints,
            annotations: Annotations::default(),
            derived,
            admitted_at: Duration::ZERO,
            bus_floor_ms: None,
            replayed: false,
        }
    }

    /// Whether this is an active event item with a parsed event.
    pub fn is_active_event(&self) -> bool {
        self.kind == ItemKind::Event
            && self.event.is_some()
            && self.disposition == Disposition::Active
    }

    /// Whether processing continues for this item.
    pub fn is_active(&self) -> bool {
        self.disposition == Disposition::Active
    }

    /// Producer (bus header `Rsh-Producer-Id`, or `unknown`).
    pub fn producer(&self) -> &str {
        self.hints.producer.as_deref().unwrap_or("unknown")
    }

    /// Adds a derived record keyed `<item key>/<stage>/<kind>/<n>`, where `n` counts the
    /// records of that stage and kind already on the item.
    pub fn derive(&mut self, stage: &str, record: crate::records::DerivedRecord, publish: bool) {
        let kind = record.kind();
        let n = self
            .derived
            .iter()
            .filter(|d| d.record.kind() == kind && d.key.contains(&format!("/{stage}/")))
            .count();
        let key = crate::idempotency::derived_key(&self.key, stage, kind, n);
        self.derived.push(Derived {
            revision: None,
            key,
            publish,
            record,
        });
    }

    /// Quarantines the item.
    pub fn quarantine(&mut self, stage: &str, code: &str, detail: impl Into<String>) {
        self.disposition = Disposition::Quarantined(Quarantine {
            stage: stage.to_owned(),
            code: code.to_owned(),
            detail: sanitize_detail(&detail.into()),
        });
    }
}

/// Keeps a detail printable and short: printable ASCII and spaces, at most 400 bytes.
pub fn sanitize_detail(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(400)
        .collect()
}
