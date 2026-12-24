//! Seeding populations, so that a value known to be common does not link sources before
//! enough of them have been seen here.
//!
//! How much a shared value says depends on how many sources carry it. A new deployment has
//! seen none, so the default user agent of a popular tool would link the first sources that
//! send it until [`Clusterer::settle`] takes them apart again. A seed says how many sources
//! elsewhere carried a value: from a previous deployment ([`Clusterer::populations`]) or from
//! priors the operator holds. The seeded number is added to what is counted here.

use serde::{Deserialize, Serialize};

use crate::engine::Clusterer;
use crate::evidence::{EvidenceKind, canonical_value, value_digest};
use crate::ids::ValueDigest;
use crate::index::IndexKey;

/// The value a seed is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedValue {
    /// The value as an observation would carry it (canonicalised the same way).
    Value(String),
    /// The digest of the canonical value, as [`Clusterer::populations`] exports it.
    Digest(ValueDigest),
}

/// `{"kind": "tool_identity", "value": "curl/8.5.0", "sources": 4000}`, or with `digest` in
/// place of `value`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopulationSeed {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// The value.
    #[serde(flatten)]
    pub value: SeedValue,
    /// Sources known to carry it elsewhere; 0 takes the seed away.
    pub sources: u32,
}

/// What [`Clusterer::seed_populations`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedReport {
    /// Seeds in force now from this call (set or taken away).
    pub applied: u32,
    /// Seeds refused: no usable value, or `max_indexed_values` seeds are held already.
    pub refused: u32,
}

impl Clusterer {
    fn key_of_seed(&self, seed: &PopulationSeed) -> Option<IndexKey> {
        let digest = match &seed.value {
            SeedValue::Digest(d) => *d,
            SeedValue::Value(v) => {
                // Behaviour is compared by sketch: there is no value to give.
                let sketched = matches!(
                    seed.kind,
                    EvidenceKind::Behaviour
                        | EvidenceKind::BehaviourBand
                        | EvidenceKind::BehaviourHash
                );
                let max = usize::try_from(self.cfg.limits.max_value_len).unwrap_or(usize::MAX);
                if sketched || v.len() > max {
                    return None;
                }
                value_digest(seed.kind, &canonical_value(seed.kind, v.as_bytes())?)
            }
        };
        Some(IndexKey::new(seed.kind, digest))
    }

    /// Sets the seeded population of each value (replacing an earlier seed of it, so seeding
    /// twice changes nothing). Links of sources that hold a value whose weight changes are
    /// re-evaluated by the next `settle`. At most `max_indexed_values` seeds are held.
    pub fn seed_populations(&mut self, seeds: &[PopulationSeed]) -> SeedReport {
        let mut report = SeedReport::default();
        let max = usize::try_from(self.cfg.limits.max_indexed_values).unwrap_or(usize::MAX);
        for seed in seeds {
            let Some(key) = self.key_of_seed(seed) else {
                report.refused = report.refused.saturating_add(1);
                continue;
            };
            let held = self.st.index.seeded.get(&key).copied();
            if held.is_none() && seed.sources > 0 && self.st.index.seeded.len() >= max {
                report.refused = report.refused.saturating_add(1);
                continue;
            }
            report.applied = report.applied.saturating_add(1);
            if held.unwrap_or(0) == seed.sources {
                continue;
            }
            if seed.sources == 0 {
                self.st.index.seeded.remove(&key);
            } else {
                self.st.index.seeded.insert(key, seed.sources);
            }
            if !self.st.index.postings(&key).is_empty() {
                if seed.sources < held.unwrap_or(0) {
                    self.st.loosened.insert(key);
                } else {
                    self.st.dirty_values.insert(key);
                }
            }
        }
        report
    }

    /// The values at least `min_sources` sources carry (seeds included), as seeds for another
    /// deployment: digests, never the values. In key order.
    pub fn populations(&self, min_sources: u32) -> Vec<PopulationSeed> {
        let index = &self.st.index;
        let mut keys: std::collections::BTreeSet<IndexKey> =
            index.entries.keys().copied().collect();
        keys.extend(index.seeded.keys().copied());
        keys.into_iter()
            .filter_map(|k| {
                let sources = index.df(&k);
                (sources >= min_sources.max(1)).then_some(PopulationSeed {
                    kind: k.kind,
                    value: SeedValue::Digest(k.digest),
                    sources,
                })
            })
            .collect()
    }
}
