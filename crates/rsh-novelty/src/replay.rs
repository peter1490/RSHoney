//! Offline replay: run a labelled stream through a fresh engine with a given configuration
//! and report what an analyst would see, to evaluate weight changes before deploying them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::descriptor::MarkerDescriptor;
use crate::engine::{Engine, EngineConfig, UpdateKind};
use crate::error::NoveltyError;
use crate::observation::Observation;

/// An observation with an optional evaluation label (`operator-1`, `known-variant-7`…).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LabelledObservation {
    /// The observation.
    pub obs: Observation,
    /// Evaluation label.
    #[serde(default)]
    pub label: Option<String>,
}

impl From<Observation> for LabelledObservation {
    fn from(obs: Observation) -> Self {
        Self { obs, label: None }
    }
}

/// One entry of the final ranking.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RankedEntry {
    /// 1-based rank among active candidates.
    pub rank: usize,
    /// Candidate id.
    pub candidate: String,
    /// Final score.
    pub score: f64,
    /// Observations grouped.
    pub count: u64,
    /// Human-readable template.
    pub template_text: String,
    /// Labels of the observations grouped into this candidate.
    pub labels: Vec<String>,
}

/// What became of one label.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LabelOutcome {
    /// Observations carrying the label.
    pub observations: u64,
    /// At least one of them is in an active candidate.
    pub found: bool,
    /// Best rank of a candidate holding the label.
    pub best_rank: Option<usize>,
    /// Its score.
    pub score: Option<f64>,
    /// Its id.
    pub candidate: Option<String>,
}

/// Result of a replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Scoring version of the configuration replayed.
    pub scoring_version: u32,
    /// Observations replayed.
    pub observations: u64,
    /// Candidates created during the replay.
    pub candidates: usize,
    /// Active candidates at the end.
    pub active: usize,
    /// Active candidates, best first.
    pub ranking: Vec<RankedEntry>,
    /// Per label.
    pub labels: BTreeMap<String, LabelOutcome>,
}

/// Difference between a baseline report and a proposed one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReportDiff {
    /// Labels found only with the proposal.
    pub found: Vec<String>,
    /// Labels found only with the baseline.
    pub lost: Vec<String>,
    /// `(label, baseline rank, proposed rank)` for labels found by both with different ranks.
    pub rank_changes: Vec<(String, usize, usize)>,
    /// Candidates created by the baseline.
    pub candidates_before: usize,
    /// Candidates created by the proposal.
    pub candidates_after: usize,
    /// Active candidates with the baseline.
    pub active_before: usize,
    /// Active candidates with the proposal.
    pub active_after: usize,
}

impl Report {
    /// Compares `self` (baseline) with `proposed`.
    pub fn compare(&self, proposed: &Report) -> ReportDiff {
        let mut found = Vec::new();
        let mut lost = Vec::new();
        let mut rank_changes = Vec::new();
        let keys: std::collections::BTreeSet<&String> =
            self.labels.keys().chain(proposed.labels.keys()).collect();
        for k in keys {
            let a = self.labels.get(k);
            let b = proposed.labels.get(k);
            let fa = a.is_some_and(|o| o.found);
            let fb = b.is_some_and(|o| o.found);
            match (fa, fb) {
                (false, true) => found.push(k.clone()),
                (true, false) => lost.push(k.clone()),
                (true, true) => {
                    let ra = a.and_then(|o| o.best_rank);
                    let rb = b.and_then(|o| o.best_rank);
                    if let (Some(ra), Some(rb)) = (ra, rb)
                        && ra != rb
                    {
                        rank_changes.push((k.clone(), ra, rb));
                    }
                }
                (false, false) => {}
            }
        }
        ReportDiff {
            found,
            lost,
            rank_changes,
            candidates_before: self.candidates,
            candidates_after: proposed.candidates,
            active_before: self.active,
            active_after: proposed.active,
        }
    }
}

/// Runs `stream` through a fresh engine built from `cfg` and `markers`, then ticks once at
/// the last observation time and reports the ranking and what became of each label.
pub fn replay<I>(
    stream: I,
    cfg: &EngineConfig,
    markers: &MarkerDescriptor,
) -> Result<Report, NoveltyError>
where
    I: IntoIterator<Item = LabelledObservation>,
{
    let mut engine = Engine::new(cfg.clone(), markers)?;
    let mut observations = 0u64;
    let mut label_counts: BTreeMap<String, u64> = BTreeMap::new();
    // candidate → labels; label → candidates.
    let mut cand_labels: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    let mut pending: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_order: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let pending_cap = cfg.max_seeds.saturating_mul(2).max(1024);
    let mut created = 0usize;
    let mut last = crate::observation::Millis(0);
    for lo in stream {
        observations += 1;
        last = last.max(lo.obs.at);
        if let Some(l) = &lo.label {
            *label_counts.entry(l.clone()).or_insert(0) += 1;
            if pending.insert(lo.obs.id.clone(), l.clone()).is_none() {
                pending_order.push_back(lo.obs.id.clone());
            }
        }
        let updates = engine.observe(&lo.obs);
        for u in &updates {
            let obs_id = match &u.kind {
                UpdateKind::Created { observation } | UpdateKind::Observed { observation, .. } => {
                    Some(observation)
                }
                _ => None,
            };
            if matches!(u.kind, UpdateKind::Created { .. }) {
                created += 1;
            }
            if let Some(o) = obs_id
                && let Some(l) = pending.get(o)
            {
                cand_labels
                    .entry(u.candidate.clone())
                    .or_default()
                    .insert(l.clone());
            }
            // Seeds promoted by a follow-up: the earlier observation's label joins too.
            if let UpdateKind::FollowUp {
                later_observation, ..
            } = &u.kind
                && let Some(l) = pending.get(later_observation)
            {
                cand_labels
                    .entry(u.candidate.clone())
                    .or_default()
                    .insert(l.clone());
            }
        }
        // Labels matter until the observation is placed, or later when a seed is promoted:
        // keep the most recent labelled ids only (FIFO, bounded).
        while pending_order.len() > pending_cap {
            if let Some(k) = pending_order.pop_front() {
                pending.remove(&k);
            }
        }
    }
    engine.tick(last);
    let ranked = engine.ranked();
    let ranking: Vec<RankedEntry> = ranked
        .iter()
        .enumerate()
        .map(|(i, c)| RankedEntry {
            rank: i + 1,
            candidate: c.id.clone(),
            score: c.score.total,
            count: c.count,
            template_text: c.template_text.clone(),
            labels: cand_labels
                .get(&c.id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
        })
        .collect();
    let mut labels = BTreeMap::new();
    for (l, n) in label_counts {
        let best = ranking.iter().find(|e| e.labels.contains(&l));
        labels.insert(
            l,
            LabelOutcome {
                observations: n,
                found: best.is_some(),
                best_rank: best.map(|e| e.rank),
                score: best.map(|e| e.score),
                candidate: best.map(|e| e.candidate.clone()),
            },
        );
    }
    Ok(Report {
        scoring_version: cfg.scoring.version,
        observations,
        candidates: created,
        active: ranking.len(),
        ranking,
        labels,
    })
}
