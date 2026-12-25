//! Candidates: observations grouped by template and payload cluster, with their triage state.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::features::FeatureKind;
use crate::followup::FollowUpEvidence;
use crate::observation::{Millis, Observation, SourceClass};
use crate::score::{NoveltyScore, ScoreInputs};
use crate::sketch::{BodySketch, DistinctCounter};

/// Triage state (docs/05 W7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    /// Raised by the engine, not yet looked at.
    New,
    /// An analyst is on it.
    Triaging,
    /// A new variant of a known flaw.
    KnownVariant,
    /// A broken or misconfigured scanner.
    BrokenScanner,
    /// A candidate unknown flaw, confirmed by lab replay.
    ConfirmedNew,
    /// Not interesting.
    Dismissed,
}

impl CandidateState {
    /// Snake-case name.
    pub fn name(self) -> &'static str {
        match self {
            CandidateState::New => "new",
            CandidateState::Triaging => "triaging",
            CandidateState::KnownVariant => "known_variant",
            CandidateState::BrokenScanner => "broken_scanner",
            CandidateState::ConfirmedNew => "confirmed_new",
            CandidateState::Dismissed => "dismissed",
        }
    }

    /// Shown in the queue by default.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            CandidateState::New | CandidateState::Triaging | CandidateState::ConfirmedNew
        )
    }

    /// Closed by a verdict; can be re-raised when behaviour changes materially.
    pub fn is_closed(self) -> bool {
        matches!(
            self,
            CandidateState::KnownVariant
                | CandidateState::BrokenScanner
                | CandidateState::Dismissed
        )
    }

    /// Whether an analyst may move a candidate from `self` to `to`. `New` is set only by the
    /// engine (creation and re-raise).
    pub fn analyst_may_set(self, to: CandidateState) -> bool {
        to != CandidateState::New
            && !(self == CandidateState::ConfirmedNew && to == CandidateState::BrokenScanner)
    }
}

/// What a candidate looked like when it was closed, to detect material change.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BehaviourDigest {
    /// Trait kinds seen so far.
    pub features: BTreeSet<FeatureKind>,
    /// Highest score reached.
    pub max_score: f64,
    /// Follow-up evidence was present.
    pub follow_up: bool,
    /// Products touched.
    pub products: BTreeSet<String>,
    /// Seen on a pre-authentication surface.
    pub pre_auth: bool,
}

/// The best-scoring observation of a candidate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Example {
    /// The observation (raw bytes capped by `max_example_bytes`).
    pub obs: Observation,
    /// The raw bytes were cut at `max_example_bytes`.
    pub raw_truncated: bool,
    /// Static score inputs, kept so the example can be rescored.
    pub inputs: ScoreInputs,
    /// The score it received when observed.
    pub score: NoveltyScore,
}

/// One point of a candidate's score history.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScorePoint {
    /// When.
    pub at: Millis,
    /// Score total.
    pub total: f64,
    /// What triggered the rescoring (`created`, `observation`, `tick`, `verdict`…).
    pub reason: String,
}

/// A group of observations sharing a template and a payload cluster.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// `c1-<template hash>-<payload hash>`: the same for the same cluster in another engine
    /// (candidates of earlier versions keep `c1-<template hash>-<cluster>`).
    pub id: String,
    /// Template id (`t1-…`).
    pub template: String,
    /// Template family id (`f1-…`, length buckets erased).
    pub family: String,
    /// Human-readable template.
    pub template_text: String,
    /// Payload cluster number within the template.
    pub cluster: u32,
    /// Triage state.
    pub state: CandidateState,
    /// When the candidate was created (engine time).
    pub created: Millis,
    /// First observation time.
    pub first_seen: Millis,
    /// Last observation time.
    pub last_seen: Millis,
    /// Observations grouped.
    pub count: u64,
    /// Distinct sources (exact to 32, then HyperLogLog).
    pub sources: DistinctCounter,
    /// Up to `max_sample_sources` source addresses.
    pub sample_sources: Vec<String>,
    /// Observations per source class.
    pub source_classes: BTreeMap<SourceClass, u64>,
    /// Product → versions seen (capped).
    pub products: BTreeMap<String, BTreeSet<String>>,
    /// Decoys seen (capped).
    pub decoys: BTreeSet<String>,
    /// Best-scoring observation.
    pub best: Example,
    /// Current score: the best example rescored with today's rarity, breadth, follow-ups and
    /// analyst priors.
    pub score: NoveltyScore,
    /// Score history (capped at `max_history`).
    pub history: VecDeque<ScorePoint>,
    /// Payload sketch of the cluster (from its first observation).
    pub sketch: BodySketch,
    /// Follow-up evidence (capped at `max_follow_ups`).
    pub follow_ups: Vec<FollowUpEvidence>,
    /// Trait kinds seen across all observations.
    pub feature_kinds: BTreeSet<FeatureKind>,
    /// An observation of this candidate was not analysed in full (padded, or simply large):
    /// what the traits show may not be all there is.
    #[serde(default)]
    pub truncated: bool,
    /// Behaviour when closed, to detect material change.
    pub closed_digest: Option<BehaviourDigest>,
    /// Ids of verdicts applied (capped at 64).
    pub verdicts: Vec<String>,
    /// Suppression matching this candidate, if any.
    pub suppressed_by: Option<String>,
    /// Closed by a suppression rather than an analyst (reopened if the suppression goes).
    #[serde(default)]
    pub auto_closed: bool,
    /// Times re-raised after closing.
    pub reraised: u32,
    /// Other template ids of the same family (the same shape on the other side of a length
    /// bucket boundary) whose observations joined this candidate (capped at `max_variants`).
    #[serde(default)]
    pub variants: BTreeSet<String>,
}

impl Candidate {
    /// The candidate's template and its variants.
    pub fn templates(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.template).chain(self.variants.iter())
    }

    /// Digest of the current behaviour.
    pub fn digest(&self) -> BehaviourDigest {
        BehaviourDigest {
            features: self.feature_kinds.clone(),
            max_score: self.score.total.max(self.best.score.total),
            follow_up: !self.follow_ups.is_empty(),
            products: self.products.keys().cloned().collect(),
            pre_auth: self.best.inputs.pre_auth,
        }
    }

    /// Product of the best example.
    pub fn product(&self) -> &str {
        &self.best.obs.context.product
    }
}

/// Caps of the queue.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QueueConfig {
    /// Candidates held; new or closed ones are evicted beyond.
    pub max_candidates: usize,
    /// Payload clusters per template; further observations join the nearest.
    pub max_clusters_per_template: usize,
    /// Payload similarity (MinHash Jaccard) above which an observation joins a cluster.
    pub cluster_similarity: f64,
    /// Raw bytes kept in the best example.
    pub max_example_bytes: usize,
    /// Score points kept per candidate.
    pub max_history: usize,
    /// Source addresses kept per candidate.
    pub max_sample_sources: usize,
    /// Products kept per candidate.
    pub max_products: usize,
    /// Versions kept per product.
    pub max_versions: usize,
    /// Decoys kept per candidate.
    pub max_decoys: usize,
    /// Follow-up evidence kept per candidate.
    pub max_follow_ups: usize,
    /// Closed candidates not seen for this long are dropped.
    pub closed_ttl_ms: u64,
    /// Group across length buckets: an observation whose template has no candidate joins a
    /// candidate of the same template *family* (buckets erased) when their payloads are
    /// similar enough, and `tick` merges new candidates of one family.
    pub merge_across_buckets: bool,
    /// Payload similarity (MinHash Jaccard) needed to group across buckets.
    pub family_similarity: f64,
    /// Variant template ids kept per candidate; beyond, observations of further variants
    /// start their own candidate.
    pub max_variants: usize,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            merge_across_buckets: true,
            family_similarity: 0.5,
            max_variants: 16,
            max_candidates: 10_000,
            max_clusters_per_template: 8,
            cluster_similarity: 0.5,
            max_example_bytes: 64 * 1024,
            max_history: 64,
            max_sample_sources: 16,
            max_products: 32,
            max_versions: 16,
            max_decoys: 64,
            max_follow_ups: 16,
            closed_ttl_ms: 30 * 24 * 3600 * 1000,
        }
    }
}

/// Queue counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueCounters {
    /// Candidates created.
    pub created: u64,
    /// Candidates evicted to make room.
    pub evicted: u64,
    /// Candidates not created because every slot was held by a triaging or confirmed one.
    pub dropped: u64,
    /// Closed candidates expired by `tick`.
    pub expired: u64,
}

/// The candidate queue.
#[derive(Clone, Debug, Default)]
pub struct Queue {
    /// Caps.
    pub cfg: QueueConfig,
    candidates: BTreeMap<String, Candidate>,
    by_template: BTreeMap<String, Vec<String>>,
    by_family: BTreeMap<String, Vec<String>>,
    /// Counters.
    pub counters: QueueCounters,
}

impl Queue {
    /// An empty queue with these caps.
    pub fn new(cfg: QueueConfig) -> Self {
        Self {
            cfg,
            ..Default::default()
        }
    }

    /// Number of candidates held.
    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    /// True when no candidate is held.
    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// A candidate by id.
    pub fn get(&self, id: &str) -> Option<&Candidate> {
        self.candidates.get(id)
    }

    /// A candidate by id, mutably.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut Candidate> {
        self.candidates.get_mut(id)
    }

    /// Candidate ids in id order.
    pub fn ids(&self) -> Vec<String> {
        self.candidates.keys().cloned().collect()
    }

    /// Candidates in id order.
    pub fn iter(&self) -> impl Iterator<Item = &Candidate> {
        self.candidates.values()
    }

    /// The candidate of `template` whose payload cluster is most similar to `sketch`, if
    /// similar enough.
    pub fn find(&self, template: &str, sketch: &BodySketch) -> Option<String> {
        self.nearest(template, sketch)
            .filter(|(_, sim)| *sim >= self.cfg.cluster_similarity)
            .map(|(id, _)| id)
    }

    /// The most similar candidate of `template`, with its similarity.
    pub fn nearest(&self, template: &str, sketch: &BodySketch) -> Option<(String, f64)> {
        let ids = self.by_template.get(template)?;
        let mut best: Option<(String, f64)> = None;
        for id in ids {
            if let Some(c) = self.candidates.get(id) {
                let sim = c.sketch.similarity(sketch);
                if best.as_ref().is_none_or(|(_, b)| sim > *b) {
                    best = Some((id.clone(), sim));
                }
            }
        }
        best
    }

    /// The candidate of `family` (other than those of `template` itself) whose payload is
    /// most similar to `sketch`, if at least `family_similarity` and if it may take one more
    /// variant (it already lists `template`, or holds fewer than `max_variants`).
    pub fn find_family(&self, family: &str, template: &str, sketch: &BodySketch) -> Option<String> {
        let ids = self.by_family.get(family)?;
        let mut best: Option<(String, f64)> = None;
        for id in ids {
            let Some(c) = self.candidates.get(id) else {
                continue;
            };
            if c.template == template
                || (!c.variants.contains(template) && c.variants.len() >= self.cfg.max_variants)
            {
                continue;
            }
            let sim = c.sketch.similarity(sketch);
            if sim >= self.cfg.family_similarity && best.as_ref().is_none_or(|(_, b)| sim > *b) {
                best = Some((id.clone(), sim));
            }
        }
        best.map(|(id, _)| id)
    }

    /// Ids of the candidates of a template family, in id order.
    pub fn family_members(&self, family: &str) -> Vec<String> {
        let mut v = self.by_family.get(family).cloned().unwrap_or_default();
        v.sort();
        v
    }

    /// Families holding candidates of more than one template.
    pub fn split_families(&self) -> Vec<String> {
        self.by_family
            .iter()
            .filter(|(_, ids)| {
                let mut t = BTreeSet::new();
                for id in ids.iter() {
                    if let Some(c) = self.candidates.get(id) {
                        t.insert(&c.template);
                    }
                }
                t.len() > 1
            })
            .map(|(f, _)| f.clone())
            .collect()
    }

    /// Clusters currently held for a template.
    pub fn clusters(&self, template: &str) -> usize {
        self.by_template.get(template).map_or(0, Vec::len)
    }

    /// Next free cluster number of a template.
    pub fn next_cluster(&self, template: &str) -> u32 {
        self.by_template
            .get(template)
            .into_iter()
            .flatten()
            .filter_map(|id| self.candidates.get(id).map(|c| c.cluster))
            .max()
            .map_or(0, |m| m.saturating_add(1))
    }

    /// Inserts a candidate, evicting if full. Returns the evicted candidates, or `Err` with
    /// the candidate when no slot could be freed (every candidate is triaging or confirmed).
    pub fn insert(&mut self, c: Candidate) -> Result<Vec<Candidate>, Box<Candidate>> {
        let mut evicted = Vec::new();
        while self.candidates.len() >= self.cfg.max_candidates.max(1) {
            match self.victim() {
                Some(v) => {
                    if let Some(old) = self.remove(&v) {
                        self.counters.evicted += 1;
                        evicted.push(old);
                    }
                }
                None => {
                    self.counters.dropped += 1;
                    return Err(Box::new(c));
                }
            }
        }
        self.by_template
            .entry(c.template.clone())
            .or_default()
            .push(c.id.clone());
        self.by_family
            .entry(c.family.clone())
            .or_default()
            .push(c.id.clone());
        self.counters.created += 1;
        self.candidates.insert(c.id.clone(), c);
        Ok(evicted)
    }

    /// Eviction order: closed candidates first, then new ones; lowest score, then oldest
    /// last-seen. Triaging and confirmed candidates are never evicted.
    fn victim(&self) -> Option<String> {
        let rank = |c: &Candidate| match c.state {
            s if s.is_closed() => 0u8,
            CandidateState::New => 1,
            _ => 2,
        };
        self.candidates
            .values()
            .filter(|c| rank(c) < 2)
            .min_by(|a, b| {
                rank(a)
                    .cmp(&rank(b))
                    .then(a.score.total.total_cmp(&b.score.total))
                    .then(a.last_seen.cmp(&b.last_seen))
                    .then(a.id.cmp(&b.id))
            })
            .map(|c| c.id.clone())
    }

    /// Removes a candidate.
    pub fn remove(&mut self, id: &str) -> Option<Candidate> {
        let c = self.candidates.remove(id)?;
        if let Some(v) = self.by_template.get_mut(&c.template) {
            v.retain(|x| x != id);
            if v.is_empty() {
                self.by_template.remove(&c.template);
            }
        }
        if let Some(v) = self.by_family.get_mut(&c.family) {
            v.retain(|x| x != id);
            if v.is_empty() {
                self.by_family.remove(&c.family);
            }
        }
        Some(c)
    }

    /// Active candidates by rank: score descending, then first seen, then id.
    pub fn ranked(&self) -> Vec<&Candidate> {
        let mut v: Vec<&Candidate> = self
            .candidates
            .values()
            .filter(|c| c.state.is_active())
            .collect();
        v.sort_by(|a, b| {
            b.score
                .total
                .total_cmp(&a.score.total)
                .then(a.first_seen.cmp(&b.first_seen))
                .then(a.id.cmp(&b.id))
        });
        v
    }

    /// Every candidate, active first, then by score.
    pub fn ranked_all(&self) -> Vec<&Candidate> {
        let mut v: Vec<&Candidate> = self.candidates.values().collect();
        v.sort_by(|a, b| {
            b.state
                .is_active()
                .cmp(&a.state.is_active())
                .then(b.score.total.total_cmp(&a.score.total))
                .then(a.first_seen.cmp(&b.first_seen))
                .then(a.id.cmp(&b.id))
        });
        v
    }

    /// Rebuilds a queue from candidates (snapshot restore).
    pub fn from_candidates(
        cfg: QueueConfig,
        cands: Vec<Candidate>,
        counters: QueueCounters,
    ) -> Self {
        let mut q = Self::new(cfg);
        for c in cands {
            q.by_template
                .entry(c.template.clone())
                .or_default()
                .push(c.id.clone());
            q.by_family
                .entry(c.family.clone())
                .or_default()
                .push(c.id.clone());
            q.candidates.insert(c.id.clone(), c);
        }
        q.counters = counters;
        q
    }
}

/// Adds `v` to a capped set.
pub(crate) fn capped_insert(set: &mut BTreeSet<String>, v: &str, cap: usize) {
    if set.len() < cap || set.contains(v) {
        set.insert(v.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyst_transitions() {
        use CandidateState::*;
        assert!(New.analyst_may_set(Triaging));
        assert!(Triaging.analyst_may_set(Dismissed));
        assert!(Dismissed.analyst_may_set(Triaging));
        assert!(!Triaging.analyst_may_set(New));
        assert!(!ConfirmedNew.analyst_may_set(BrokenScanner));
        assert!(New.is_active() && ConfirmedNew.is_active() && !Dismissed.is_active());
        assert!(KnownVariant.is_closed() && !Triaging.is_closed());
    }
}
