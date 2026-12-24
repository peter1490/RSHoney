//! The novelty engine: observe, tick, rank, take verdicts, snapshot and restore.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::candidate::{
    BehaviourDigest, Candidate, CandidateState, Example, Queue, QueueConfig, QueueCounters,
    ScorePoint, capped_insert,
};
use crate::descriptor::{CompiledMarkers, MarkerDescriptor};
use crate::error::NoveltyError;
use crate::features::{FeatureKind, FeatureResult, extract_all, length_measures, prepare};
use crate::feedback::{
    Feedback, FeedbackEntry, PriorConfig, Suppression, SuppressionScope, Verdict,
};
use crate::followup::{
    FollowUpConfig, FollowUpEvidence, FollowUpLink, FollowUpSnapshot, FollowUpTracker,
    LaterRequest, Reference, Token, introduced_tokens, references,
};
use crate::hashing::hash64;
use crate::http::HttpLimits;
use crate::lab::{ReplayRequest, replay_request};
use crate::observation::{Millis, Observation};
use crate::score::{
    DynamicInputs, NoveltyScore, ScoreInputs, ScoringConfig, SuppressionHit, score,
};
use crate::span::Field;
use crate::state::{MemoryState, NoveltyState, Record, StateCounters, StateLimits, StateSnapshot};
use crate::template::{self, TEMPLATE_VERSION, Template, TemplateConfig};

/// Version of [`EngineSnapshot`].
pub const ENGINE_SNAPSHOT_VERSION: u32 = 1;

/// Engine configuration (every part has documented defaults).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    /// Scoring weights and threshold.
    pub scoring: ScoringConfig,
    /// Templating caps.
    pub template: TemplateConfig,
    /// Rarity-state caps (for the built-in `MemoryState`).
    pub state: StateLimits,
    /// Follow-up windows and thresholds.
    pub follow_up: FollowUpConfig,
    /// Candidate-queue caps.
    pub queue: QueueConfig,
    /// Prior steps per verdict label.
    pub priors: PriorConfig,
    /// HTTP parser caps.
    pub http: HttpLimits,
    /// Score changes smaller than this are not reported as updates.
    pub rescore_epsilon: f64,
    /// A closed candidate is re-raised when its score exceeds the closing score by this much.
    pub reraise_score_delta: f64,
    /// Below-threshold observations kept so a later follow-up can promote them.
    pub max_seeds: usize,
    /// Raw bytes kept per seed.
    pub seed_raw_bytes: usize,
    /// Recent observation ids remembered to ignore exact duplicates.
    pub dedup_window: usize,
    /// Suppressions in force at once. Each is compared with every observation; further ones
    /// are refused. A restored snapshot keeps all of its own.
    pub max_suppressions: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            scoring: ScoringConfig::default(),
            template: TemplateConfig::default(),
            state: StateLimits::default(),
            follow_up: FollowUpConfig::default(),
            queue: QueueConfig::default(),
            priors: PriorConfig::default(),
            http: HttpLimits::default(),
            rescore_epsilon: 1.0,
            reraise_score_delta: 10.0,
            max_seeds: 4_096,
            seed_raw_bytes: 16 * 1024,
            dedup_window: 4_096,
            max_suppressions: 1_024,
        }
    }
}

impl EngineConfig {
    /// Checks ranges.
    pub fn validate(&self) -> Result<(), NoveltyError> {
        self.scoring.validate()?;
        if !(0.0..=1.0).contains(&self.queue.cluster_similarity) {
            return Err(NoveltyError::Config(
                "cluster_similarity outside 0..=1".into(),
            ));
        }
        if !(0.0..=1.0).contains(&self.state.max_share_per_source) {
            return Err(NoveltyError::Config(
                "max_share_per_source outside 0..=1".into(),
            ));
        }
        Ok(())
    }
}

/// What happened to a candidate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpdateKind {
    /// A candidate was created from this observation.
    Created {
        /// Observation id.
        observation: String,
    },
    /// An observation joined the candidate; `count` is the new total.
    Observed {
        /// Observation id.
        observation: String,
        /// Observations grouped so far.
        count: u64,
    },
    /// The current score moved by at least `rescore_epsilon`.
    ScoreChanged {
        /// Previous total.
        from: f64,
        /// New total.
        to: f64,
    },
    /// Follow-up evidence was attached (description, later observation id).
    FollowUp {
        /// What was seen.
        follow_up: String,
        /// Id of the later request.
        later_observation: String,
    },
    /// A closed candidate went back to `new`, with the reasons.
    ReRaised {
        /// What changed materially.
        reasons: Vec<String>,
    },
    /// A suppression closed the candidate automatically.
    Suppressed {
        /// Suppression id.
        suppression: String,
    },
    /// The triage state changed (by a verdict when `verdict` is set).
    StateChanged {
        /// Previous state.
        from: CandidateState,
        /// New state.
        to: CandidateState,
        /// Verdict id, when an analyst caused it.
        verdict: Option<String>,
    },
    /// Dropped to make room in a full queue.
    Evicted,
    /// A closed candidate unseen for `closed_ttl_ms` was dropped.
    Expired,
    /// The candidate (a variant of the same template family on the other side of a length
    /// bucket) was merged into `into` and no longer exists; its id resolves to `into`.
    Merged {
        /// Surviving candidate.
        into: String,
    },
}

/// A change to a candidate, for the console and the alerting stage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CandidateUpdate {
    /// Candidate id.
    pub candidate: String,
    /// Engine time of the change.
    pub at: Millis,
    /// Candidate state after the change.
    pub state: CandidateState,
    /// Candidate score after the change.
    pub score: f64,
    /// What happened.
    pub kind: UpdateKind,
}

/// What [`Engine::observe_scored`] learnt about one request.
#[derive(Clone, Debug, PartialEq)]
pub struct Observed {
    /// The request's own score (before grouping; a candidate's score may differ).
    pub score: NoveltyScore,
    /// Its structural template id.
    pub template: String,
    /// Its template family id.
    pub family: String,
    /// The candidate it joined or created, if any.
    pub candidate: Option<String>,
    /// What changed in the candidate queue.
    pub updates: Vec<CandidateUpdate>,
}

fn upd(c: &Candidate, at: Millis, kind: UpdateKind) -> CandidateUpdate {
    CandidateUpdate {
        candidate: c.id.clone(),
        at,
        state: c.state,
        score: c.score.total,
        kind,
    }
}

/// Everything derived from one observation before state is consulted for scoring.
#[derive(Clone, Debug)]
pub struct Analysis {
    /// Structural template.
    pub template: Template,
    /// Feature results with evidence.
    pub features: Vec<FeatureResult>,
    /// Static score inputs.
    pub inputs: ScoreInputs,
    /// `(measure, length)` pairs fed to the route baselines.
    pub lengths: Vec<(String, usize)>,
    /// Tokens the payload introduces (files, paths, accounts).
    pub introduced: Vec<Token>,
    /// Tokens this request references (for echo matching).
    pub references: Vec<Reference>,
    /// Scan caps were reached.
    pub truncated: bool,
}

/// A below-threshold observation kept for possible promotion by a follow-up.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Seed {
    /// The observation (raw bytes capped) and its score.
    pub example: Example,
    /// Its template.
    pub template: Template,
    /// Follow-ups seen so far that did not yet lift it over the threshold.
    pub follow_ups: Vec<FollowUpEvidence>,
}

/// Engine counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCounters {
    /// Observations processed.
    pub observations: u64,
    /// Observations ignored as duplicate ids.
    pub duplicates: u64,
    /// Observations matching a suppression.
    pub suppressed: u64,
    /// Candidates created.
    pub candidates_created: u64,
    /// Follow-up links applied.
    pub follow_ups: u64,
    /// Closed candidates re-raised.
    pub reraised: u64,
    /// Observations whose analysis hit a scan cap.
    pub truncated: u64,
    /// Seeds promoted to candidates by a follow-up.
    pub seeds_promoted: u64,
}

/// Sizes and counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStats {
    /// Engine counters.
    pub counters: EngineCounters,
    /// State sizes and evictions.
    pub state: StateCounters,
    /// Queue counters.
    pub queue: QueueCounters,
    /// Candidates held.
    pub candidates: usize,
    /// Active candidates.
    pub active: usize,
    /// Live follow-up windows.
    pub windows: usize,
    /// Seeds held.
    pub seeds: usize,
}

/// Serialisable engine state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EngineSnapshot {
    /// [`ENGINE_SNAPSHOT_VERSION`].
    pub version: u32,
    /// Template version of the ids inside.
    pub template_version: u32,
    /// Scoring version in force when taken.
    pub scoring_version: u32,
    /// Marker-descriptor version in force when taken.
    pub descriptor_version: u32,
    /// Engine time.
    pub now: Millis,
    /// Engine counters.
    pub counters: EngineCounters,
    /// Rarity state.
    pub state: StateSnapshot,
    /// Follow-up windows and delay pairs.
    pub follow_ups: FollowUpSnapshot,
    /// Every candidate.
    pub candidates: Vec<Candidate>,
    /// Queue counters.
    pub queue_counters: QueueCounters,
    /// Priors, suppressions, verdict log.
    pub feedback: Feedback,
    /// Seeds, oldest first.
    pub seeds: Vec<Seed>,
    /// Recent observation ids (duplicate detection), oldest first.
    pub recent: Vec<String>,
    /// Ids of candidates merged into another (absorbed id, surviving id), oldest first.
    #[serde(default)]
    pub merged: Vec<(String, String)>,
}

/// The novelty engine.
pub struct Engine {
    cfg: EngineConfig,
    markers: CompiledMarkers,
    state: Box<dyn NoveltyState>,
    followups: FollowUpTracker,
    queue: Queue,
    feedback: Feedback,
    seeds: BTreeMap<String, Seed>,
    seed_order: VecDeque<String>,
    recent: VecDeque<String>,
    recent_set: BTreeSet<String>,
    merged: BTreeMap<String, String>,
    merged_order: VecDeque<String>,
    now: Millis,
    counters: EngineCounters,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("candidates", &self.queue.len())
            .field("now", &self.now)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

fn make_example(obs: &Observation, inputs: &ScoreInputs, sc: &NoveltyScore, cap: usize) -> Example {
    let n = obs.raw.len().min(cap);
    let mut o = obs.clone();
    o.raw = obs.raw.slice(..n);
    Example {
        obs: o,
        raw_truncated: n < obs.raw.len(),
        inputs: inputs.clone(),
        score: sc.clone(),
    }
}

/// Protects (or releases) every template of a candidate (its own and its variants).
fn protect(state: &mut dyn NoveltyState, product: &str, c: &Candidate, active: bool) {
    for t in c.templates() {
        state.set_protected(product, t, active);
    }
}

fn median(mut v: Vec<u64>) -> u64 {
    if v.is_empty() {
        return 1;
    }
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(1)
}

fn reraise_reasons(
    d: &BehaviourDigest,
    features: &[FeatureResult],
    score: f64,
    product: &str,
    pre_auth: bool,
    delta: f64,
    suppressed: bool,
) -> Vec<String> {
    let mut r = Vec::new();
    for f in features {
        if !d.features.contains(&f.kind) {
            r.push(format!("new trait: {}", f.kind.label()));
        }
    }
    if pre_auth && !d.pre_auth {
        r.push("now seen on a pre-authentication surface".into());
    }
    if !suppressed {
        if score >= d.max_score + delta {
            r.push(format!("score rose from {:.1} to {score:.1}", d.max_score));
        }
        if !d.products.contains(product) {
            r.push(format!("new product {product}"));
        }
    }
    r
}

impl Engine {
    /// An engine with an in-memory state.
    pub fn new(cfg: EngineConfig, markers: &MarkerDescriptor) -> Result<Self, NoveltyError> {
        let state = Box::new(MemoryState::new(cfg.state.clone()));
        Self::with_state(cfg, markers, state)
    }

    /// An engine over a caller-supplied state.
    pub fn with_state(
        cfg: EngineConfig,
        markers: &MarkerDescriptor,
        state: Box<dyn NoveltyState>,
    ) -> Result<Self, NoveltyError> {
        markers.validate()?;
        Self::with_compiled(cfg, markers.compile()?, state)
    }

    /// An engine over a caller-supplied state, with markers compiled beforehand (by
    /// [`MarkerDescriptor::compile`] on a validated descriptor). Compiled patterns are shared
    /// between clones, so several engines can use one compilation.
    pub fn with_compiled(
        cfg: EngineConfig,
        compiled: CompiledMarkers,
        state: Box<dyn NoveltyState>,
    ) -> Result<Self, NoveltyError> {
        cfg.validate()?;
        Ok(Self {
            followups: FollowUpTracker::new(cfg.follow_up.clone()),
            queue: Queue::new(cfg.queue.clone()),
            cfg,
            markers: compiled,
            state,
            feedback: Feedback::default(),
            seeds: BTreeMap::new(),
            seed_order: VecDeque::new(),
            recent: VecDeque::new(),
            recent_set: BTreeSet::new(),
            merged: BTreeMap::new(),
            merged_order: VecDeque::new(),
            now: Millis(0),
            counters: EngineCounters::default(),
        })
    }

    /// The configuration in force.
    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// Read access to the rarity and behaviour state.
    pub fn state(&self) -> &dyn NoveltyState {
        self.state.as_ref()
    }

    /// Takes the rarity state's delta since the last call ([`NoveltyState::take_delta`]), to
    /// merge into a shared [`crate::Baseline`]. `None` when the state keeps no delta. Call it
    /// only when the engine's state is layered over the baseline that receives the delta.
    pub fn take_state_delta(&mut self) -> Option<StateSnapshot> {
        self.state.take_delta()
    }

    /// The compiled marker descriptor.
    pub fn markers(&self) -> &CompiledMarkers {
        &self.markers
    }

    /// Latest time seen (observations and ticks).
    pub fn now(&self) -> Millis {
        self.now
    }

    /// Analyses an observation (templating, features, inputs) without changing anything.
    pub fn analyse(&self, obs: &Observation) -> Analysis {
        let http = obs.http_view(&self.cfg.http);
        let p = prepare(&obs.raw, http.as_ref(), &obs.protocol, &self.markers);
        let empty = BTreeSet::new();
        let t0 = template::build(obs, http.as_ref(), &empty, &self.cfg.template);
        let baselines = self.state.baselines(&t0.route);
        let features = extract_all(&p, &self.markers, &baselines);
        let payload_headers: BTreeSet<String> = features
            .iter()
            .filter(|f| {
                matches!(
                    f.kind,
                    FeatureKind::Injection
                        | FeatureKind::Serialised
                        | FeatureKind::Traversal
                        | FeatureKind::Encoding
                )
            })
            .flat_map(|f| f.evidence.iter())
            .filter_map(|e| match &e.field {
                Field::HeaderValue(n) => Some(n.to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        let template = if payload_headers.is_empty() {
            t0
        } else {
            template::build(obs, http.as_ref(), &payload_headers, &self.cfg.template)
        };
        let lengths = length_measures(&p)
            .into_iter()
            .map(|m| (m.key, m.len))
            .collect();
        let refs = references(&p, obs, self.cfg.follow_up.max_references);
        let introduced = introduced_tokens(&p, &self.markers, &refs);
        let ctx = &obs.context;
        let suppression = self
            .feedback
            .matching_suppression(&template.id, &template.family, &ctx.product)
            .map(|s| SuppressionHit {
                id: s.id.clone(),
                label: s.label.clone(),
                factor: s.factor,
            });
        let inputs = ScoreInputs {
            pre_auth: ctx.pre_auth,
            edge_device: ctx.edge_device,
            route: ctx.route,
            signatures: ctx.signatures.iter().take(16).cloned().collect(),
            source_class: ctx.source_class,
            features: features.clone(),
            suppression,
            truncated: p.truncated || obs.cut,
        };
        let truncated = inputs.truncated;
        Analysis {
            template,
            features,
            inputs,
            lengths,
            introduced,
            references: refs,
            truncated,
        }
    }

    /// Scores an observation as if it were observed now, without changing anything.
    pub fn assess(&self, obs: &Observation) -> (Analysis, NoveltyScore) {
        let a = self.analyse(obs);
        let ctx = &obs.context;
        let tv = self.state.template(&ctx.product, &a.template.id);
        let sv = self.state.source(&ctx.source.to_string());
        let dy = DynamicInputs {
            template_count: tv.count.saturating_add(1),
            distinct_sources: tv.distinct_sources.max(1),
            source_breadth: sv.distinct_templates.max(1),
            source_decoys: sv.distinct_decoys.max(1),
            follow_ups: Vec::new(),
            template_prior_steps: self.feedback.template_steps(&a.template.id),
            feature_prior_steps: self.feedback.feature_steps.clone(),
        };
        let sc = score(&self.cfg.scoring, &a.inputs, &dy);
        (a, sc)
    }

    /// Observes one request. Returns what changed in the candidate queue.
    pub fn observe(&mut self, obs: &Observation) -> Vec<CandidateUpdate> {
        self.observe_scored(obs)
            .map(|o| o.updates)
            .unwrap_or_default()
    }

    /// Observes one request like [`Self::observe`] and also returns the request's own score,
    /// its template and the candidate it joined or created, so that a caller does not have to
    /// analyse it a second time with [`Self::assess`]. `None` for an ignored duplicate id.
    pub fn observe_scored(&mut self, obs: &Observation) -> Option<Observed> {
        if !obs.id.is_empty() {
            if self.recent_set.contains(&obs.id) {
                self.counters.duplicates += 1;
                return None;
            }
            self.recent.push_back(obs.id.clone());
            self.recent_set.insert(obs.id.clone());
            while self.recent.len() > self.cfg.dedup_window.max(1) {
                if let Some(old) = self.recent.pop_front() {
                    self.recent_set.remove(&old);
                }
            }
        }
        self.now = self.now.max(obs.at);
        self.counters.observations += 1;
        let a = self.analyse(obs);
        if a.truncated {
            self.counters.truncated += 1;
        }
        let ctx = &obs.context;
        let source = ctx.source.to_string();
        self.state.record(&Record {
            at: obs.at,
            product: &ctx.product,
            template: &a.template.id,
            source: &source,
            source_class: ctx.source_class,
            decoy: &ctx.decoy,
            route: &a.template.route,
            lengths: &a.lengths,
        });
        let tv = self.state.template(&ctx.product, &a.template.id);
        let sv = self.state.source(&source);
        let dy = DynamicInputs {
            template_count: tv.count.max(1),
            distinct_sources: tv.distinct_sources.max(1),
            source_breadth: sv.distinct_templates.max(1),
            source_decoys: sv.distinct_decoys.max(1),
            follow_ups: Vec::new(),
            template_prior_steps: self.feedback.template_steps(&a.template.id),
            feature_prior_steps: self.feedback.feature_steps.clone(),
        };
        let sc = score(&self.cfg.scoring, &a.inputs, &dy);
        self.state
            .note_score(&ctx.product, &a.template.id, sc.total);
        if a.inputs.suppression.is_some() {
            self.counters.suppressed += 1;
        }
        let mut updates = Vec::new();
        let cand = self.place(obs, &a, &sc, &mut updates);
        if cand.is_none() && sc.total >= self.cfg.follow_up.min_trigger_score {
            self.remember_seed(obs, &a, &sc);
        }
        let later = LaterRequest {
            obs,
            template: &a.template.id,
            score: sc.total,
            candidate: cand.as_deref(),
            introduced: a.introduced.clone(),
            references: a.references.clone(),
        };
        let links = self.followups.observe(&later);
        // Seeds promoted by an earlier link of this batch (later links still name no candidate).
        let mut promoted = BTreeMap::new();
        for link in links {
            self.apply_follow_up(link, &mut promoted, &mut updates);
        }
        Some(Observed {
            score: sc,
            template: a.template.id,
            family: a.template.family,
            candidate: cand,
            updates,
        })
    }

    fn remember_seed(&mut self, obs: &Observation, a: &Analysis, sc: &NoveltyScore) {
        while self.seeds.len() >= self.cfg.max_seeds.max(1) {
            let Some(old) = self.seed_order.pop_front() else {
                break;
            };
            self.seeds.remove(&old);
        }
        let seed = Seed {
            example: make_example(obs, &a.inputs, sc, self.cfg.seed_raw_bytes),
            template: a.template.clone(),
            follow_ups: Vec::new(),
        };
        if self.seeds.insert(obs.id.clone(), seed).is_none() {
            self.seed_order.push_back(obs.id.clone());
        }
    }

    fn place(
        &mut self,
        obs: &Observation,
        a: &Analysis,
        sc: &NoveltyScore,
        updates: &mut Vec<CandidateUpdate>,
    ) -> Option<String> {
        if let Some(id) = self.queue.find(&a.template.id, &a.template.sketch) {
            self.join(&id, obs, a, sc, updates);
            return Some(id);
        }
        // The same shape on the other side of a length-bucket boundary.
        if self.cfg.queue.merge_across_buckets
            && let Some(id) =
                self.queue
                    .find_family(&a.template.family, &a.template.id, &a.template.sketch)
        {
            self.join(&id, obs, a, sc, updates);
            return Some(id);
        }
        if sc.total < self.cfg.scoring.queue_threshold {
            return None;
        }
        if self.queue.clusters(&a.template.id) >= self.cfg.queue.max_clusters_per_template.max(1)
            && let Some((id, _)) = self.queue.nearest(&a.template.id, &a.template.sketch)
        {
            self.join(&id, obs, a, sc, updates);
            return Some(id);
        }
        let example = make_example(obs, &a.inputs, sc, self.cfg.queue.max_example_bytes);
        self.create(&a.template, example, Vec::new(), obs.at, updates)
    }

    fn new_candidate(&self, template: &Template, example: Example, at: Millis) -> Candidate {
        let cluster = self.queue.next_cluster(&template.id);
        let id = self.candidate_id(template);
        let ctx = &example.obs.context;
        let mut sources = crate::sketch::DistinctCounter::default();
        let src = ctx.source.to_string();
        sources.insert_bytes(src.as_bytes());
        let mut products = BTreeMap::new();
        let mut versions = BTreeSet::new();
        if let Some(v) = &ctx.version {
            versions.insert(v.clone());
        }
        products.insert(ctx.product.clone(), versions);
        let mut decoys = BTreeSet::new();
        decoys.insert(ctx.decoy.clone());
        let mut classes = BTreeMap::new();
        classes.insert(ctx.source_class, 1);
        let mut history = VecDeque::new();
        history.push_back(ScorePoint {
            at,
            total: example.score.total,
            reason: "created".into(),
        });
        Candidate {
            id,
            template: template.id.clone(),
            family: template.family.clone(),
            template_text: template.text.clone(),
            cluster,
            state: CandidateState::New,
            created: at,
            first_seen: example.obs.at,
            last_seen: example.obs.at,
            count: 1,
            sources,
            sample_sources: vec![src],
            source_classes: classes,
            products,
            decoys,
            score: example.score.clone(),
            truncated: example.inputs.truncated,
            feature_kinds: example.inputs.features.iter().map(|f| f.kind).collect(),
            best: example,
            history,
            sketch: template.sketch.clone(),
            follow_ups: Vec::new(),
            closed_digest: None,
            verdicts: Vec::new(),
            suppressed_by: None,
            auto_closed: false,
            reraised: 0,
            variants: BTreeSet::new(),
        }
    }

    /// `c1-<template>-<payload>`: the template and the payload cluster's first payload, so
    /// that two engines (lanes) give one identifier to the same cluster and different ones to
    /// different clusters. Never the identifier of a candidate this engine holds.
    fn candidate_id(&self, template: &Template) -> String {
        let mins: Vec<u8> = template
            .sketch
            .mins
            .iter()
            .flat_map(|m| m.to_le_bytes())
            .collect();
        let payload = hash64(&mins, 0xCA4D) & 0xffff_ffff_ffff;
        let base = format!(
            "c1-{}-{payload:012x}",
            template.id.trim_start_matches("t1-")
        );
        let mut id = base.clone();
        let mut n = 1u32;
        while self.queue.get(&id).is_some() {
            n = n.saturating_add(1);
            id = format!("{base}.{n}");
        }
        id
    }

    fn create(
        &mut self,
        template: &Template,
        example: Example,
        follow_ups: Vec<FollowUpEvidence>,
        at: Millis,
        updates: &mut Vec<CandidateUpdate>,
    ) -> Option<String> {
        let obs_id = example.obs.id.clone();
        let suppression = example.inputs.suppression.clone();
        let mut c = self.new_candidate(template, example, at);
        c.follow_ups = follow_ups;
        c.score = self.compute_score(&c);
        let id = c.id.clone();
        // A candidate merged away earlier and seen again is itself again.
        if self.merged.remove(&id).is_some() {
            self.merged_order.retain(|m| *m != id);
        }
        match self.queue.insert(c) {
            Ok(evicted) => {
                for e in evicted {
                    protect(self.state.as_mut(), e.product(), &e, false);
                    updates.push(upd(&e, at, UpdateKind::Evicted));
                }
                self.counters.candidates_created += 1;
                let resolve = suppression.as_ref().and_then(|h| {
                    self.feedback
                        .suppressions
                        .get(&h.id)
                        .map(|s| (s.id.clone(), s.resolve_as))
                });
                let c = self.queue.get_mut(&id)?;
                updates.push(upd(
                    c,
                    at,
                    UpdateKind::Created {
                        observation: obs_id,
                    },
                ));
                if let Some((sid, to)) = resolve {
                    c.state = to;
                    c.suppressed_by = Some(sid.clone());
                    c.auto_closed = true;
                    c.closed_digest = Some(c.digest());
                    updates.push(upd(c, at, UpdateKind::Suppressed { suppression: sid }));
                }
                let active = c.state.is_active();
                protect(self.state.as_mut(), c.product(), c, active);
                Some(id)
            }
            Err(_) => None,
        }
    }

    fn join(
        &mut self,
        id: &str,
        obs: &Observation,
        a: &Analysis,
        sc: &NoveltyScore,
        updates: &mut Vec<CandidateUpdate>,
    ) {
        let at = obs.at;
        let qc = self.cfg.queue.clone();
        let delta = self.cfg.reraise_score_delta;
        let ctx = &obs.context;
        let resolve = a.inputs.suppression.as_ref().and_then(|h| {
            self.feedback
                .suppressions
                .get(&h.id)
                .map(|s| (s.id.clone(), s.resolve_as))
        });
        let Some(c) = self.queue.get_mut(id) else {
            return;
        };
        c.count = c.count.saturating_add(1);
        c.first_seen = c.first_seen.min(at);
        c.last_seen = c.last_seen.max(at);
        if a.template.id != c.template
            && (c.variants.len() < qc.max_variants || c.variants.contains(&a.template.id))
        {
            c.variants.insert(a.template.id.clone());
        }
        let src = ctx.source.to_string();
        c.sources.insert_bytes(src.as_bytes());
        if c.sample_sources.len() < qc.max_sample_sources && !c.sample_sources.contains(&src) {
            c.sample_sources.push(src);
        }
        let n = c.source_classes.entry(ctx.source_class).or_insert(0);
        *n = n.saturating_add(1);
        if c.products.len() < qc.max_products || c.products.contains_key(&ctx.product) {
            let versions = c.products.entry(ctx.product.clone()).or_default();
            if let Some(v) = &ctx.version {
                capped_insert(versions, v, qc.max_versions);
            }
        }
        capped_insert(&mut c.decoys, &ctx.decoy, qc.max_decoys);
        c.feature_kinds.extend(a.features.iter().map(|f| f.kind));
        c.truncated |= a.truncated;
        if sc.total > c.best.score.total {
            c.best = make_example(obs, &a.inputs, sc, qc.max_example_bytes);
        }
        updates.push(upd(
            c,
            at,
            UpdateKind::Observed {
                observation: obs.id.clone(),
                count: c.count,
            },
        ));
        // A suppression resolves a new candidate (never one an analyst is working on).
        if let Some((sid, to)) = resolve
            && c.state == CandidateState::New
        {
            let from = c.state;
            c.state = to;
            c.suppressed_by = Some(sid.clone());
            c.auto_closed = true;
            c.closed_digest = Some(c.digest());
            updates.push(upd(c, at, UpdateKind::Suppressed { suppression: sid }));
            updates.push(upd(
                c,
                at,
                UpdateKind::StateChanged {
                    from,
                    to,
                    verdict: None,
                },
            ));
        } else if c.state.is_closed()
            && let Some(d) = &c.closed_digest
        {
            let reasons = reraise_reasons(
                d,
                &a.features,
                sc.total,
                &ctx.product,
                ctx.pre_auth,
                delta,
                a.inputs.suppression.is_some(),
            );
            if !reasons.is_empty() {
                let from = c.state;
                c.state = CandidateState::New;
                c.closed_digest = None;
                c.auto_closed = false;
                c.reraised = c.reraised.saturating_add(1);
                self.counters.reraised += 1;
                updates.push(upd(c, at, UpdateKind::ReRaised { reasons }));
                updates.push(upd(
                    c,
                    at,
                    UpdateKind::StateChanged {
                        from,
                        to: CandidateState::New,
                        verdict: None,
                    },
                ));
            }
        }
        let active = c.state.is_active();
        protect(self.state.as_mut(), &ctx.product, c, active);
        self.refresh(id, at, "observation", updates);
    }

    fn apply_follow_up(
        &mut self,
        link: FollowUpLink,
        promoted: &mut BTreeMap<String, String>,
        updates: &mut Vec<CandidateUpdate>,
    ) {
        self.counters.follow_ups += 1;
        let at = link.evidence.later_at;
        let target = link
            .earlier_candidate
            .as_deref()
            .and_then(|c| self.resolve_candidate(c))
            .map(str::to_owned)
            .or_else(|| promoted.get(&link.earlier_obs).cloned())
            .filter(|id| self.queue.get(id).is_some());
        let id = match target {
            Some(id) => id,
            None => match self.promote_seed(&link, updates) {
                Some(id) => {
                    self.followups.assign(&link.window, &link.earlier_obs, &id);
                    promoted.insert(link.earlier_obs.clone(), id.clone());
                    id
                }
                None => return,
            },
        };
        let max = self.cfg.queue.max_follow_ups;
        let Some(c) = self.queue.get_mut(&id) else {
            return;
        };
        let ev = link.evidence;
        let dup = c
            .follow_ups
            .iter()
            .any(|e| e.later_obs == ev.later_obs && e.kind.name() == ev.kind.name());
        if !dup && c.follow_ups.len() < max {
            updates.push(upd(
                c,
                at,
                UpdateKind::FollowUp {
                    follow_up: ev.kind.describe(),
                    later_observation: ev.later_obs.clone(),
                },
            ));
            if c.state.is_closed() && c.closed_digest.as_ref().is_some_and(|d| !d.follow_up) {
                let from = c.state;
                c.state = CandidateState::New;
                c.closed_digest = None;
                c.auto_closed = false;
                c.reraised = c.reraised.saturating_add(1);
                self.counters.reraised += 1;
                let reasons = vec![format!("follow-up behaviour: {}", ev.kind.describe())];
                updates.push(upd(c, at, UpdateKind::ReRaised { reasons }));
                updates.push(upd(
                    c,
                    at,
                    UpdateKind::StateChanged {
                        from,
                        to: CandidateState::New,
                        verdict: None,
                    },
                ));
            }
            c.follow_ups.push(ev);
        }
        let active = c.state.is_active();
        protect(self.state.as_mut(), c.product(), c, active);
        self.refresh(&id, at, "follow-up", updates);
    }

    fn promote_seed(
        &mut self,
        link: &FollowUpLink,
        updates: &mut Vec<CandidateUpdate>,
    ) -> Option<String> {
        let mut seed = self.seeds.remove(&link.earlier_obs)?;
        self.seed_order.retain(|x| x != &link.earlier_obs);
        let at = link.evidence.later_at;
        // A candidate for this shape may exist by now: the caller attaches the evidence.
        if let Some(id) = self.queue.find(&seed.template.id, &seed.template.sketch) {
            if let Some(c) = self.queue.get_mut(&id) {
                for f in seed.follow_ups.drain(..) {
                    if c.follow_ups.len() < self.cfg.queue.max_follow_ups {
                        c.follow_ups.push(f);
                    }
                }
            }
            return Some(id);
        }
        let mut follow_ups = seed.follow_ups.clone();
        follow_ups.push(link.evidence.clone());
        let mut probe = self.new_candidate(&seed.template, seed.example.clone(), at);
        probe.follow_ups = follow_ups;
        let total = self.compute_score(&probe).total;
        if total >= self.cfg.scoring.queue_threshold {
            self.counters.seeds_promoted += 1;
            // The caller adds the triggering evidence; pass the earlier ones only.
            return self.create(&seed.template, seed.example, seed.follow_ups, at, updates);
        }
        seed.follow_ups.push(link.evidence.clone());
        self.seed_order.push_back(link.earlier_obs.clone());
        self.seeds.insert(link.earlier_obs.clone(), seed);
        None
    }

    fn dynamic_for(&self, c: &Candidate) -> DynamicInputs {
        // Rarity over the candidate's template and its variants (other length buckets).
        let mut tv = self.state.template(c.product(), &c.template);
        for v in &c.variants {
            let o = self.state.template(c.product(), v);
            tv.count = tv.count.saturating_add(o.count);
            tv.distinct_sources = tv.distinct_sources.max(o.distinct_sources);
        }
        let breadth = median(
            c.sample_sources
                .iter()
                .map(|s| self.state.source(s).distinct_templates.max(1))
                .collect(),
        );
        let decoys = median(
            c.sample_sources
                .iter()
                .map(|s| self.state.source(s).distinct_decoys.max(1))
                .collect(),
        );
        DynamicInputs {
            template_count: tv.count.max(c.count).max(1),
            distinct_sources: tv.distinct_sources.max(c.sources.estimate()).max(1),
            source_breadth: breadth,
            source_decoys: decoys,
            follow_ups: c.follow_ups.iter().map(|e| e.kind.clone()).collect(),
            template_prior_steps: self.feedback.template_steps(&c.template),
            feature_prior_steps: self.feedback.feature_steps.clone(),
        }
    }

    fn compute_score(&self, c: &Candidate) -> NoveltyScore {
        score(&self.cfg.scoring, &c.best.inputs, &self.dynamic_for(c))
    }

    fn refresh(&mut self, id: &str, at: Millis, reason: &str, updates: &mut Vec<CandidateUpdate>) {
        let Some(new) = self.queue.get(id).map(|c| self.compute_score(c)) else {
            return;
        };
        let eps = self.cfg.rescore_epsilon;
        let max_history = self.cfg.queue.max_history;
        let Some(c) = self.queue.get_mut(id) else {
            return;
        };
        let old = c.score.total;
        c.score = new;
        if (c.score.total - old).abs() >= eps {
            c.history.push_back(ScorePoint {
                at,
                total: c.score.total,
                reason: reason.to_owned(),
            });
            while c.history.len() > max_history.max(1) {
                c.history.pop_front();
            }
            updates.push(upd(
                c,
                at,
                UpdateKind::ScoreChanged {
                    from: old,
                    to: c.score.total,
                },
            ));
        }
    }

    fn refresh_all(&mut self, at: Millis, reason: &str, updates: &mut Vec<CandidateUpdate>) {
        for id in self.queue.ids() {
            self.refresh(&id, at, reason, updates);
        }
    }

    /// Advances time: expires windows, seeds and stale closed candidates, and rescores every
    /// candidate with current rarity, breadth and priors.
    pub fn tick(&mut self, now: Millis) -> Vec<CandidateUpdate> {
        self.now = self.now.max(now);
        self.followups.expire(now);
        let idle = self.cfg.follow_up.window_idle_ms;
        while let Some(front) = self.seed_order.front() {
            let stale = self
                .seeds
                .get(front)
                .is_none_or(|s| now.since(s.example.obs.at) > idle);
            if !stale {
                break;
            }
            if let Some(k) = self.seed_order.pop_front() {
                self.seeds.remove(&k);
            }
        }
        let mut updates = Vec::new();
        self.merge_families(now, &mut updates);
        self.refresh_all(now, "tick", &mut updates);
        let ttl = self.cfg.queue.closed_ttl_ms;
        for id in self.queue.ids() {
            let stale = self
                .queue
                .get(&id)
                .is_some_and(|c| c.state.is_closed() && now.since(c.last_seen) > ttl);
            if stale && let Some(c) = self.queue.remove(&id) {
                self.queue.counters.expired += 1;
                protect(self.state.as_mut(), c.product(), &c, false);
                updates.push(upd(&c, now, UpdateKind::Expired));
            }
        }
        updates
    }

    /// Active candidates, best first.
    pub fn ranked(&self) -> Vec<&Candidate> {
        self.queue.ranked()
    }

    /// Every candidate: active first, then by score.
    pub fn ranked_all(&self) -> Vec<&Candidate> {
        self.queue.ranked_all()
    }

    /// A candidate by id.
    pub fn candidate(&self, id: &str) -> Option<&Candidate> {
        self.queue.get(id)
    }

    /// Every candidate, in id order.
    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.queue.iter()
    }

    /// Priors, suppressions and the verdict log.
    pub fn feedback(&self) -> &Feedback {
        &self.feedback
    }

    /// Suppressions in force.
    pub fn suppressions(&self) -> impl Iterator<Item = &Suppression> {
        self.feedback.suppressions.values()
    }

    /// Applies an analyst verdict.
    pub fn apply_verdict(&mut self, v: Verdict) -> Result<Vec<CandidateUpdate>, NoveltyError> {
        let mut v = v;
        if let Some(to) = self.resolve_candidate(&v.candidate) {
            v.candidate = to.to_owned();
        }
        if self.feedback.has_verdict(&v.id) {
            return Err(NoveltyError::DuplicateVerdict(v.id));
        }
        let c = self
            .queue
            .get(&v.candidate)
            .ok_or_else(|| NoveltyError::UnknownCandidate(v.candidate.clone()))?;
        let from = c.state;
        let to = v.label.state();
        if !from.analyst_may_set(to) {
            return Err(NoveltyError::InvalidTransition {
                from: from.name().into(),
                to: to.name().into(),
            });
        }
        let (tsteps, fsteps) = self.cfg.priors.steps(&v.label);
        let feature_deltas: BTreeMap<FeatureKind, i32> = if fsteps != 0 {
            c.best
                .inputs
                .features
                .iter()
                .map(|f| (f.kind, fsteps))
                .collect()
        } else {
            BTreeMap::new()
        };
        let (template, family, product) =
            (c.template.clone(), c.family.clone(), c.product().to_owned());
        let suppression = match &v.suppress {
            Some(req) => {
                let s = Suppression {
                    id: format!("sup-{}", v.id),
                    label: req.label.clone(),
                    template: (req.scope == SuppressionScope::Template).then(|| template.clone()),
                    family: (req.scope == SuppressionScope::Family).then(|| family.clone()),
                    product: req.product_only.then(|| product.clone()),
                    resolve_as: if to.is_closed() {
                        to
                    } else {
                        CandidateState::BrokenScanner
                    },
                    factor: req.factor,
                    created_at: v.at,
                    created_by: Some(v.id.clone()),
                };
                s.validate()?;
                self.check_suppression_room(&s.id)?;
                Some(s)
            }
            None => None,
        };
        let sup_id = suppression.as_ref().map(|s| s.id.clone());
        if let Some(s) = suppression {
            self.feedback.suppressions.insert(s.id.clone(), s);
        }
        let at = v.at;
        let vid = v.id.clone();
        let cid = v.candidate.clone();
        self.feedback.apply(
            FeedbackEntry {
                verdict: v,
                previous_state: from,
                new_state: to,
                template,
                template_delta: tsteps,
                feature_deltas,
                suppression: sup_id.clone(),
                reverted_at: None,
            },
            self.cfg.priors.max_log,
        );
        let mut updates = Vec::new();
        if let Some(c) = self.queue.get_mut(&cid) {
            c.state = to;
            c.auto_closed = false;
            if c.verdicts.len() < 64 {
                c.verdicts.push(vid.clone());
            }
            c.closed_digest = to.is_closed().then(|| c.digest());
            updates.push(upd(
                c,
                at,
                UpdateKind::StateChanged {
                    from,
                    to,
                    verdict: Some(vid),
                },
            ));
            let active = c.state.is_active();
            protect(self.state.as_mut(), c.product(), c, active);
        }
        if let Some(sid) = sup_id {
            self.spread_suppression(&sid, at, &mut updates);
        }
        self.refresh_all(at, "verdict", &mut updates);
        Ok(updates)
    }

    /// Reverts a verdict: priors, suppression and (if unchanged since) the candidate's state.
    pub fn revert_verdict(
        &mut self,
        id: &str,
        at: Millis,
    ) -> Result<Vec<CandidateUpdate>, NoveltyError> {
        let e = self.feedback.revert(id, at)?;
        let mut updates = Vec::new();
        if let Some(sid) = &e.suppression {
            self.lift_suppression(sid, at, &mut updates);
        }
        let target = self
            .resolve_candidate(&e.verdict.candidate)
            .unwrap_or(&e.verdict.candidate)
            .to_owned();
        if let Some(c) = self.queue.get_mut(&target)
            && c.state == e.new_state
        {
            let from = c.state;
            c.state = e.previous_state;
            c.closed_digest = c.state.is_closed().then(|| c.digest());
            c.verdicts.retain(|x| x != id);
            updates.push(upd(
                c,
                at,
                UpdateKind::StateChanged {
                    from,
                    to: c.state,
                    verdict: Some(id.to_owned()),
                },
            ));
            let active = c.state.is_active();
            protect(self.state.as_mut(), c.product(), c, active);
        }
        self.refresh_all(at, "verdict reverted", &mut updates);
        Ok(updates)
    }

    /// Adds a suppression descriptor (for example imported from another deployment).
    pub fn add_suppression(
        &mut self,
        s: Suppression,
    ) -> Result<Vec<CandidateUpdate>, NoveltyError> {
        s.validate()?;
        self.check_suppression_room(&s.id)?;
        let at = s.created_at;
        let id = s.id.clone();
        self.feedback.suppressions.insert(id.clone(), s);
        let mut updates = Vec::new();
        self.spread_suppression(&id, at, &mut updates);
        self.refresh_all(at, "suppression added", &mut updates);
        Ok(updates)
    }

    /// Refuses a suppression that would exceed the limit; replacing one is always allowed.
    fn check_suppression_room(&self, id: &str) -> Result<(), NoveltyError> {
        let all = &self.feedback.suppressions;
        if all.len() >= self.cfg.max_suppressions && !all.contains_key(id) {
            return Err(NoveltyError::SuppressionLimit(self.cfg.max_suppressions));
        }
        Ok(())
    }

    /// Removes a suppression descriptor; candidates it closed automatically are reopened.
    pub fn remove_suppression(&mut self, id: &str, at: Millis) -> Vec<CandidateUpdate> {
        let mut updates = Vec::new();
        if self.feedback.suppressions.remove(id).is_some() {
            self.lift_suppression(id, at, &mut updates);
            self.refresh_all(at, "suppression removed", &mut updates);
        }
        updates
    }

    fn spread_suppression(&mut self, sid: &str, at: Millis, updates: &mut Vec<CandidateUpdate>) {
        let Some(s) = self.feedback.suppressions.get(sid).cloned() else {
            return;
        };
        for id in self.queue.ids() {
            let Some(c) = self.queue.get_mut(&id) else {
                continue;
            };
            if !s.matches(&c.template, &c.family, c.product()) {
                continue;
            }
            c.best.inputs.suppression = Some(SuppressionHit {
                id: s.id.clone(),
                label: s.label.clone(),
                factor: s.factor,
            });
            if c.suppressed_by.is_none() {
                c.suppressed_by = Some(s.id.clone());
            }
            if c.state == CandidateState::New {
                c.state = s.resolve_as;
                c.auto_closed = true;
                c.closed_digest = Some(c.digest());
                updates.push(upd(
                    c,
                    at,
                    UpdateKind::Suppressed {
                        suppression: s.id.clone(),
                    },
                ));
                updates.push(upd(
                    c,
                    at,
                    UpdateKind::StateChanged {
                        from: CandidateState::New,
                        to: s.resolve_as,
                        verdict: None,
                    },
                ));
                protect(self.state.as_mut(), c.product(), c, false);
            }
        }
    }

    fn lift_suppression(&mut self, sid: &str, at: Millis, updates: &mut Vec<CandidateUpdate>) {
        for id in self.queue.ids() {
            let Some(c) = self.queue.get_mut(&id) else {
                continue;
            };
            if c.best
                .inputs
                .suppression
                .as_ref()
                .is_some_and(|h| h.id == sid)
            {
                c.best.inputs.suppression = None;
            }
            if c.suppressed_by.as_deref() == Some(sid) {
                c.suppressed_by = None;
                if c.auto_closed && c.state.is_closed() {
                    let from = c.state;
                    c.state = CandidateState::New;
                    c.auto_closed = false;
                    c.closed_digest = None;
                    updates.push(upd(
                        c,
                        at,
                        UpdateKind::StateChanged {
                            from,
                            to: CandidateState::New,
                            verdict: None,
                        },
                    ));
                    protect(self.state.as_mut(), c.product(), c, true);
                }
            }
        }
    }

    /// The logged verdict of this identifier, if the log still holds it
    /// (`reverted_at` says whether it was reverted).
    pub fn verdict(&self, id: &str) -> Option<&FeedbackEntry> {
        self.feedback.log.iter().find(|e| e.verdict.id == id)
    }

    /// The id a candidate is known by now: `id` itself when it exists, the surviving
    /// candidate when it was merged into another (followed through successive merges),
    /// `None` otherwise.
    pub fn resolve_candidate<'a>(&'a self, id: &'a str) -> Option<&'a str> {
        let mut cur = id;
        for _ in 0..16 {
            if self.queue.get(cur).is_some() {
                return Some(cur);
            }
            cur = self.merged.get(cur)?.as_str();
        }
        None
    }

    fn remember_merge(&mut self, from: String, to: String) {
        let cap = self.cfg.queue.max_candidates.max(1);
        while self.merged.len() >= cap {
            let Some(old) = self.merged_order.pop_front() else {
                break;
            };
            self.merged.remove(&old);
        }
        if self.merged.insert(from.clone(), to).is_none() {
            self.merged_order.push_back(from);
        }
    }

    /// Merges `new` candidates of one template family whose templates differ only by length
    /// buckets and whose payloads are similar (`family_similarity`): the oldest survives and
    /// absorbs the others' counts, sources, products, decoys, traits, follow-ups and best
    /// example. Candidates an analyst has touched are never merged.
    fn merge_families(&mut self, at: Millis, updates: &mut Vec<CandidateUpdate>) {
        if !self.cfg.queue.merge_across_buckets {
            return;
        }
        const MAX_PER_FAMILY: usize = 64;
        let sim_min = self.cfg.queue.family_similarity;
        let max_variants = self.cfg.queue.max_variants;
        for fam in self.queue.split_families() {
            let mut members: Vec<(Millis, String)> = self
                .queue
                .family_members(&fam)
                .into_iter()
                .filter_map(|id| {
                    self.queue
                        .get(&id)
                        .filter(|c| c.state == CandidateState::New && c.verdicts.is_empty())
                        .map(|c| (c.created, id))
                })
                .collect();
            members.sort();
            members.truncate(MAX_PER_FAMILY);
            let mut gone: BTreeSet<String> = BTreeSet::new();
            for i in 0..members.len() {
                let Some((_, sid)) = members.get(i).cloned() else {
                    continue;
                };
                if gone.contains(&sid) {
                    continue;
                }
                for j in (i + 1)..members.len() {
                    let Some((_, oid)) = members.get(j).cloned() else {
                        continue;
                    };
                    if gone.contains(&oid) {
                        continue;
                    }
                    let fits = match (self.queue.get(&sid), self.queue.get(&oid)) {
                        (Some(s), Some(o)) => {
                            let extra: BTreeSet<&String> = o
                                .templates()
                                .filter(|t| **t != s.template && !s.variants.contains(*t))
                                .collect();
                            s.template != o.template
                                && s.variants.len() + extra.len() <= max_variants
                                && s.sketch.similarity(&o.sketch) >= sim_min
                        }
                        _ => false,
                    };
                    if !fits {
                        continue;
                    }
                    let Some(o) = self.queue.remove(&oid) else {
                        continue;
                    };
                    self.absorb(&sid, &o, at);
                    self.followups.rename_candidate(&oid, &sid);
                    self.remember_merge(oid.clone(), sid.clone());
                    updates.push(upd(&o, at, UpdateKind::Merged { into: sid.clone() }));
                    gone.insert(oid);
                }
            }
        }
    }

    /// Folds candidate `o` into candidate `sid`.
    fn absorb(&mut self, sid: &str, o: &Candidate, at: Millis) {
        let qc = self.cfg.queue.clone();
        let Some(c) = self.queue.get_mut(sid) else {
            return;
        };
        c.count = c.count.saturating_add(o.count);
        c.first_seen = c.first_seen.min(o.first_seen);
        c.last_seen = c.last_seen.max(o.last_seen);
        c.sources.merge(&o.sources);
        for s in &o.sample_sources {
            if c.sample_sources.len() >= qc.max_sample_sources {
                break;
            }
            if !c.sample_sources.contains(s) {
                c.sample_sources.push(s.clone());
            }
        }
        for (class, n) in &o.source_classes {
            let m = c.source_classes.entry(*class).or_insert(0);
            *m = m.saturating_add(*n);
        }
        for (product, versions) in &o.products {
            if c.products.len() < qc.max_products || c.products.contains_key(product) {
                let mine = c.products.entry(product.clone()).or_default();
                for v in versions {
                    capped_insert(mine, v, qc.max_versions);
                }
            }
        }
        for d in &o.decoys {
            capped_insert(&mut c.decoys, d, qc.max_decoys);
        }
        c.feature_kinds.extend(o.feature_kinds.iter().copied());
        for f in &o.follow_ups {
            let dup = c
                .follow_ups
                .iter()
                .any(|e| e.later_obs == f.later_obs && e.kind.name() == f.kind.name());
            if !dup && c.follow_ups.len() < qc.max_follow_ups {
                c.follow_ups.push(f.clone());
            }
        }
        if o.best.score.total > c.best.score.total {
            c.best = o.best.clone();
        }
        for t in o.templates() {
            if *t != c.template && c.variants.len() < qc.max_variants {
                c.variants.insert(t.clone());
            }
        }
        c.history.push_back(ScorePoint {
            at,
            total: c.score.total,
            reason: format!("merged {}", o.id),
        });
        while c.history.len() > qc.max_history.max(1) {
            c.history.pop_front();
        }
        let active = c.state.is_active();
        protect(self.state.as_mut(), c.product(), c, active);
    }

    /// The data the lab needs to replay a candidate against reference builds.
    pub fn replay_request(&self, id: &str) -> Option<ReplayRequest> {
        self.queue.get(id).map(replay_request)
    }

    /// Sizes and counters.
    pub fn stats(&self) -> EngineStats {
        EngineStats {
            counters: self.counters,
            state: self.state.counters(),
            queue: self.queue.counters,
            candidates: self.queue.len(),
            active: self.queue.ranked().len(),
            windows: self.followups.window_count(),
            seeds: self.seeds.len(),
        }
    }

    /// Serialisable copy of the whole engine state.
    pub fn snapshot(&self) -> EngineSnapshot {
        EngineSnapshot {
            version: ENGINE_SNAPSHOT_VERSION,
            template_version: TEMPLATE_VERSION,
            scoring_version: self.cfg.scoring.version,
            descriptor_version: self.markers.desc.version,
            now: self.now,
            counters: self.counters,
            state: self.state.snapshot(),
            follow_ups: self.followups.snapshot(),
            candidates: self.queue.iter().cloned().collect(),
            queue_counters: self.queue.counters,
            feedback: self.feedback.clone(),
            seeds: self
                .seed_order
                .iter()
                .filter_map(|k| self.seeds.get(k).cloned())
                .collect(),
            recent: self.recent.iter().cloned().collect(),
            merged: self
                .merged_order
                .iter()
                .filter_map(|k| self.merged.get(k).map(|v| (k.clone(), v.clone())))
                .collect(),
        }
    }

    /// Rebuilds an engine (with an in-memory state) from a snapshot.
    pub fn restore(
        cfg: EngineConfig,
        markers: &MarkerDescriptor,
        s: EngineSnapshot,
    ) -> Result<Self, NoveltyError> {
        Self::restore_with_state(cfg, markers, s, |st| {
            Ok(Box::new(MemoryState::restore(st)?) as Box<dyn NoveltyState>)
        })
    }

    /// Rebuilds an engine from a snapshot over a caller-supplied state: `make_state` receives
    /// the snapshot's rarity state and returns the [`NoveltyState`] to use (for example one
    /// that layers a shared baseline over a restored [`MemoryState`]).
    pub fn restore_with_state(
        cfg: EngineConfig,
        markers: &MarkerDescriptor,
        s: EngineSnapshot,
        make_state: impl FnOnce(StateSnapshot) -> Result<Box<dyn NoveltyState>, NoveltyError>,
    ) -> Result<Self, NoveltyError> {
        markers.validate()?;
        Self::restore_compiled(cfg, markers.compile()?, s, make_state)
    }

    /// [`Engine::restore_with_state`] with markers compiled beforehand.
    pub fn restore_compiled(
        cfg: EngineConfig,
        compiled: CompiledMarkers,
        s: EngineSnapshot,
        make_state: impl FnOnce(StateSnapshot) -> Result<Box<dyn NoveltyState>, NoveltyError>,
    ) -> Result<Self, NoveltyError> {
        if s.version != ENGINE_SNAPSHOT_VERSION {
            return Err(NoveltyError::Snapshot(format!(
                "engine snapshot version {}",
                s.version
            )));
        }
        if s.template_version != TEMPLATE_VERSION {
            return Err(NoveltyError::Snapshot(format!(
                "snapshot templates are version {}, this build uses {TEMPLATE_VERSION}",
                s.template_version
            )));
        }
        let state = make_state(s.state)?;
        let mut e = Self::with_compiled(cfg, compiled, state)?;
        e.followups = FollowUpTracker::restore(e.cfg.follow_up.clone(), s.follow_ups);
        e.queue = Queue::from_candidates(e.cfg.queue.clone(), s.candidates, s.queue_counters);
        e.feedback = s.feedback;
        for seed in s.seeds {
            let k = seed.example.obs.id.clone();
            e.seed_order.push_back(k.clone());
            e.seeds.insert(k, seed);
        }
        for r in s.recent {
            e.recent_set.insert(r.clone());
            e.recent.push_back(r);
        }
        for (from, to) in s.merged {
            e.remember_merge(from, to);
        }
        e.now = s.now;
        e.counters = s.counters;
        Ok(e)
    }
}
