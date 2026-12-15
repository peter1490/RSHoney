//! Per-source state: held evidence, behaviour sketches and the activity summary that feeds
//! profiles. Every collection is bounded.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::behaviour::BehaviourSketch;
use crate::evidence::{EvidenceKind, SourceClass, Stage};
use crate::ids::{EventRef, Timestamp, ValueDigest, map_vec};
use crate::index::IndexKey;

/// One value held by a source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    /// Short printable rendering of the canonical value.
    pub display: String,
    /// First time the source showed it.
    pub first_seen: Timestamp,
    /// Last time the source showed it.
    pub last_seen: Timestamp,
    /// Event where it was first seen.
    pub first_event: EventRef,
    /// Event where it was last seen.
    pub last_event: EventRef,
    /// Times seen.
    pub count: u32,
    /// External frequency estimate (fingerprints), the highest reported.
    pub prior_frequency: Option<f64>,
}

/// A behaviour sketch held by a source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredSketch {
    /// Sketch digest.
    pub digest: ValueDigest,
    /// The sketch.
    pub sketch: BehaviourSketch,
    /// Its band digests.
    pub bands: Vec<ValueDigest>,
    /// First time seen.
    pub first_seen: Timestamp,
    /// Last time seen.
    pub last_seen: Timestamp,
    /// Event it came from (first).
    pub event: EventRef,
}

impl StoredSketch {
    /// Index keys derived from this sketch: its bands (candidates and population) and its
    /// signature positions (population only).
    pub(crate) fn derived_keys(&self) -> Vec<IndexKey> {
        self.bands
            .iter()
            .map(|b| IndexKey::new(EvidenceKind::BehaviourBand, *b))
            .chain(
                self.sketch
                    .hash_keys()
                    .into_iter()
                    .map(|h| IndexKey::new(EvidenceKind::BehaviourHash, h)),
            )
            .collect()
    }
}

/// Counters of behavioural signals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalCounts {
    /// Observations where the source reacted to a response.
    pub reacted_to_response: u64,
    /// Observations with clean-up.
    pub cleanup: u64,
    /// Observations with interactive commands.
    pub interactive: u64,
}

/// Everything kept about one source.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceState {
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub observations: u64,
    #[serde(with = "map_vec")]
    pub evidence: BTreeMap<IndexKey, EvidenceEntry>,
    pub sketches: Vec<StoredSketch>,
    pub hours: [u32; 24],
    pub classes: BTreeMap<SourceClass, u32>,
    pub products: BTreeSet<String>,
    pub vulns: BTreeSet<String>,
    pub techniques: BTreeSet<String>,
    pub tools: BTreeSet<String>,
    pub decoy_groups: BTreeSet<String>,
    pub payload_families: BTreeSet<String>,
    pub credentials: BTreeSet<ValueDigest>,
    pub signals: SignalCounts,
    pub max_stage: Option<Stage>,
    /// Observations dropped or truncated for this source.
    pub anomalies: u64,
}

/// Inserts into a bounded set; returns false when full.
pub(crate) fn bounded_insert<T: Ord>(set: &mut BTreeSet<T>, v: T, max: u32) -> bool {
    if set.contains(&v) {
        return true;
    }
    if set.len() >= usize::try_from(max).unwrap_or(usize::MAX) {
        return false;
    }
    set.insert(v);
    true
}
