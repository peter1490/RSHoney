//! A shared rarity baseline built by merging the deltas of many engines' states.
//!
//! Every pipeline lane runs its own [`crate::Engine`] over its own [`MemoryState`], layered
//! over a long-lived, read-only baseline (the lane reads both: counts add up, distinct counts
//! take the larger). A periodic job folds what the lanes learnt into the baseline:
//!
//! 1. each lane hands over its delta with [`crate::Engine::take_state_delta`] (or
//!    [`MemoryState::split_off_delta`]) and keeps running over an empty local state;
//! 2. the job merges every delta into the [`Baseline`] with [`Baseline::merge_delta`],
//!    numbering the deltas of each lane so that a retried job cannot merge one twice;
//! 3. the job saves the baseline ([`Baseline::to_json`]) and the lanes load the new one
//!    ([`Baseline::from_json`], then [`Baseline::into_state`]).
//!
//! Distinct counters are *united*, not added, so a source seen on two lanes counts once
//! fleet-wide; Count-Min sketches add up cell by cell; length baselines combine their running
//! moments exactly. The baseline's [`StateLimits`] stay in force: after each merge, entries are
//! evicted with the usual policy of [`MemoryState`].
//!
//! Two baselines (for example two regions) can also be combined with
//! [`Baseline::merge_baseline`]. Merging the same snapshot again changes nothing, and a
//! baseline that received deltas from a contributor this one already knows is refused, since
//! its counts would be added twice: to refresh a fleet-wide baseline, merge the regions' current
//! snapshots into a new one.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NoveltyError;
use crate::observation::Millis;
use crate::state::{MemoryState, MergeReport, NoveltyState, StateLimits, StateSnapshot};
use crate::template::TEMPLATE_VERSION;

/// Value of [`BaselineSnapshot::format`].
pub const BASELINE_FORMAT: &str = "rsh-novelty/baseline";
/// Version of [`BaselineSnapshot`].
pub const BASELINE_VERSION: u32 = 1;

/// Caps on the baseline's bookkeeping and on what it accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BaselineLimits {
    /// Contributors (lanes) tracked for duplicate detection; beyond, the least recently
    /// merged contributor is forgotten (its next delta is accepted whatever its number).
    pub max_contributors: usize,
    /// Bytes of JSON accepted by [`Baseline::from_json`].
    pub max_json_bytes: usize,
    /// Bytes of a contributor name.
    pub max_contributor_bytes: usize,
    /// Merged baselines remembered so that a repeat changes nothing (the oldest is forgotten
    /// beyond).
    pub max_absorbed: usize,
}

impl Default for BaselineLimits {
    fn default() -> Self {
        Self {
            max_contributors: 4096,
            max_json_bytes: 1 << 30,
            max_contributor_bytes: 256,
            max_absorbed: 1024,
        }
    }
}

/// What the baseline knows of one contributor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contribution {
    /// Deltas merged from it.
    pub merges: u64,
    /// Highest delta sequence number merged.
    pub last_seq: u64,
    /// When its last delta was merged (caller's time).
    pub last_merge: Millis,
    /// Latest observation time found in its deltas.
    pub through: Millis,
    /// Requests its deltas carried (sum of the source request counts).
    pub requests: u64,
}

/// Serialisable baseline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineSnapshot {
    /// [`BASELINE_FORMAT`].
    pub format: String,
    /// [`BASELINE_VERSION`].
    pub version: u32,
    /// Template version of the ids inside (they only match engines of the same version).
    pub template_version: u32,
    /// When the last merge happened (caller's time).
    pub updated_at: Millis,
    /// Deltas merged in total.
    pub merges: u64,
    /// Contributors by name.
    #[serde(default)]
    pub contributors: BTreeMap<String, Contribution>,
    /// The merged rarity state.
    pub state: StateSnapshot,
    /// Digests of the baselines merged into this one, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub absorbed: Vec<String>,
}

/// A shared rarity baseline (see the module documentation).
#[derive(Clone, Debug)]
pub struct Baseline {
    state: MemoryState,
    limits: BaselineLimits,
    updated_at: Millis,
    merges: u64,
    contributors: BTreeMap<String, Contribution>,
    absorbed: VecDeque<String>,
}

fn delta_extent(delta: &StateSnapshot) -> (Millis, u64) {
    let through = delta
        .templates
        .iter()
        .map(|(_, e)| e.last_seen)
        .chain(delta.sources.iter().map(|(_, e)| e.last_seen))
        .max()
        .unwrap_or(Millis(0));
    let requests = delta
        .sources
        .iter()
        .fold(0u64, |acc, (_, e)| acc.saturating_add(e.requests));
    (through, requests)
}

impl Baseline {
    /// An empty baseline with these state caps. The Count-Min shape of `limits` must be the
    /// one of the lanes whose deltas it will receive.
    pub fn new(limits: StateLimits, bl: BaselineLimits) -> Self {
        Self {
            state: MemoryState::new(limits),
            limits: bl,
            updated_at: Millis(0),
            merges: 0,
            contributors: BTreeMap::new(),
            absorbed: VecDeque::new(),
        }
    }

    /// Starts a baseline from an existing state (for example a lane's whole state, or the
    /// `StateSnapshot` file a deployment already layers under its lanes).
    pub fn from_state(state: MemoryState, bl: BaselineLimits) -> Self {
        Self {
            state,
            limits: bl,
            updated_at: Millis(0),
            merges: 0,
            contributors: BTreeMap::new(),
            absorbed: VecDeque::new(),
        }
    }

    /// The merged state (implements [`NoveltyState`]; read-only use as a lane's baseline).
    pub fn state(&self) -> &MemoryState {
        &self.state
    }

    /// The merged state, to hand to lanes as their shared baseline, for example
    /// `Arc::new(baseline.into_state()) as Arc<dyn NoveltyState + Sync>`.
    pub fn into_state(self) -> MemoryState {
        self.state
    }

    /// Contributors by name.
    pub fn contributors(&self) -> &BTreeMap<String, Contribution> {
        &self.contributors
    }

    /// Deltas merged in total.
    pub fn merges(&self) -> u64 {
        self.merges
    }

    /// When the last merge happened.
    pub fn updated_at(&self) -> Millis {
        self.updated_at
    }

    /// Merges one contributor's delta. `seq` numbers the contributor's deltas (strictly
    /// increasing; use 0 to skip the duplicate check): a delta whose number is not above the
    /// last one merged from the same contributor is refused, so a retried job cannot count a
    /// delta twice. `at` is the caller's time.
    pub fn merge_delta(
        &mut self,
        contributor: &str,
        seq: u64,
        delta: &StateSnapshot,
        at: Millis,
    ) -> Result<MergeReport, NoveltyError> {
        if contributor.len() > self.limits.max_contributor_bytes {
            return Err(NoveltyError::Config(format!(
                "contributor name longer than {} bytes",
                self.limits.max_contributor_bytes
            )));
        }
        if seq != 0
            && let Some(c) = self.contributors.get(contributor)
            && seq <= c.last_seq
        {
            return Err(NoveltyError::Snapshot(format!(
                "delta {seq} of {contributor:?} already merged (last {})",
                c.last_seq
            )));
        }
        let report = self.state.merge_snapshot(delta)?;
        let (through, requests) = delta_extent(delta);
        if !self.contributors.contains_key(contributor) {
            while self.contributors.len() >= self.limits.max_contributors.max(1) {
                let oldest = self
                    .contributors
                    .iter()
                    .min_by(|a, b| a.1.last_merge.cmp(&b.1.last_merge).then(a.0.cmp(b.0)))
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        self.contributors.remove(&k);
                    }
                    None => break,
                }
            }
        }
        let c = self.contributors.entry(contributor.to_owned()).or_default();
        c.merges = c.merges.saturating_add(1);
        c.last_seq = c.last_seq.max(seq);
        c.last_merge = c.last_merge.max(at);
        c.through = c.through.max(through);
        c.requests = c.requests.saturating_add(requests);
        self.merges = self.merges.saturating_add(1);
        self.updated_at = self.updated_at.max(at);
        Ok(report)
    }

    /// Combines another baseline into this one (states merged as in
    /// [`MemoryState::merge`], contributor records united). Both must use the same template
    /// version.
    ///
    /// Idempotent: merging a baseline whose content was merged before (or is this one's own)
    /// changes nothing and returns an empty report, so a retried job is safe. A baseline that
    /// is no such repeat but shares a contributor or an earlier merge with this one (a newer
    /// snapshot of one merged before, or two that both received a lane's deltas) is refused,
    /// because its counts would be added twice. Baselines without contributors (made by
    /// [`Self::from_state`]) can only be recognised when unchanged.
    pub fn merge_baseline(
        &mut self,
        other: &Baseline,
        at: Millis,
    ) -> Result<MergeReport, NoveltyError> {
        let digest = other.content_digest()?;
        if self.absorbed.contains(&digest) || digest == self.content_digest()? {
            return Ok(MergeReport::default());
        }
        if let Some(name) = other
            .contributors
            .keys()
            .find(|k| self.contributors.contains_key(*k))
        {
            return Err(NoveltyError::Snapshot(format!(
                "both baselines hold deltas of {name:?}; merging would count them twice"
            )));
        }
        if other.absorbed.iter().any(|d| self.absorbed.contains(d)) {
            return Err(NoveltyError::Snapshot(
                "both baselines include a baseline merged before; merging would count it twice"
                    .into(),
            ));
        }
        let report = self.state.merge(&other.state)?;
        for (k, o) in &other.contributors {
            if self.contributors.len() >= self.limits.max_contributors.max(1) {
                break;
            }
            self.contributors.insert(k.clone(), o.clone());
        }
        for d in other.absorbed.iter().chain([&digest]) {
            self.absorbed.push_back(d.clone());
        }
        while self.absorbed.len() > self.limits.max_absorbed.max(1) {
            self.absorbed.pop_front();
        }
        self.merges = self.merges.saturating_add(other.merges);
        self.updated_at = self.updated_at.max(at).max(other.updated_at);
        Ok(report)
    }

    /// SHA-256 of what a merge would add: the state and the contributor records.
    fn content_digest(&self) -> Result<String, NoveltyError> {
        let bytes = serde_json::to_vec(&(self.state.snapshot(), &self.contributors))?;
        Ok(Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }

    /// Serialisable copy.
    pub fn snapshot(&self) -> BaselineSnapshot {
        BaselineSnapshot {
            format: BASELINE_FORMAT.into(),
            version: BASELINE_VERSION,
            template_version: TEMPLATE_VERSION,
            updated_at: self.updated_at,
            merges: self.merges,
            contributors: self.contributors.clone(),
            state: self.state.snapshot(),
            absorbed: self.absorbed.iter().cloned().collect(),
        }
    }

    /// Rebuilds a baseline from a snapshot. Refuses another format, version or template
    /// version (template ids of another version would never match).
    pub fn restore(s: BaselineSnapshot, bl: BaselineLimits) -> Result<Self, NoveltyError> {
        if s.format != BASELINE_FORMAT {
            return Err(NoveltyError::Snapshot(format!(
                "baseline format {:?} (expected {BASELINE_FORMAT:?})",
                s.format
            )));
        }
        if s.version != BASELINE_VERSION {
            return Err(NoveltyError::Snapshot(format!(
                "baseline version {} (expected {BASELINE_VERSION})",
                s.version
            )));
        }
        if s.template_version != TEMPLATE_VERSION {
            return Err(NoveltyError::Snapshot(format!(
                "baseline templates are version {}, this build uses {TEMPLATE_VERSION}",
                s.template_version
            )));
        }
        let state = MemoryState::restore(s.state)?;
        let mut contributors = s.contributors;
        while contributors.len() > bl.max_contributors.max(1) {
            let oldest = contributors
                .iter()
                .min_by(|a, b| a.1.last_merge.cmp(&b.1.last_merge).then(a.0.cmp(b.0)))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    contributors.remove(&k);
                }
                None => break,
            }
        }
        let drop = s.absorbed.len().saturating_sub(bl.max_absorbed.max(1));
        Ok(Self {
            absorbed: s.absorbed.into_iter().skip(drop).collect(),
            state,
            limits: bl,
            updated_at: s.updated_at,
            merges: s.merges,
            contributors,
        })
    }

    /// JSON encoding of [`Self::snapshot`] (floats round-trip exactly).
    pub fn to_json(&self) -> Result<Vec<u8>, NoveltyError> {
        Ok(serde_json::to_vec(&self.snapshot())?)
    }

    /// Loads a baseline from JSON: a [`BaselineSnapshot`], or a bare [`StateSnapshot`] (the
    /// form an earlier deployment layered under its lanes), which starts a baseline with no
    /// contributor history. At most `bl.max_json_bytes` are accepted.
    pub fn from_json(bytes: &[u8], bl: BaselineLimits) -> Result<Self, NoveltyError> {
        if bytes.len() > bl.max_json_bytes {
            return Err(NoveltyError::Snapshot(format!(
                "baseline of {} bytes exceeds max_json_bytes {}",
                bytes.len(),
                bl.max_json_bytes
            )));
        }
        match serde_json::from_slice::<BaselineSnapshot>(bytes) {
            Ok(s) => Self::restore(s, bl),
            Err(first) => match serde_json::from_slice::<StateSnapshot>(bytes) {
                Ok(s) => Ok(Self::from_state(MemoryState::restore(s)?, bl)),
                Err(_) => Err(first.into()),
            },
        }
    }

    /// Size and eviction counters of the merged state (what a lane records to notice that its
    /// baseline changed).
    pub fn counters(&self) -> crate::state::StateCounters {
        self.state.counters()
    }
}
