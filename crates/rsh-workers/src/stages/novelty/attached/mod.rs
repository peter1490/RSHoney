//! The attached `novelty` stage (feature `stage-novelty`): the adapter between work items and
//! rsh-novelty (docs/06 §5). See `src/stages/novelty/README.md`.
//!
//! For every event of a kind it scores (HTTP requests, line-protocol commands, SSH exec,
//! command lines, database statements, directory filters) it rebuilds the request from the
//! event, gives the engine the decoy's profile traits, how the decoy answered, the signatures
//! the attribute stage matched and the source class, writes the request's normalised score
//! into `rshoney.novelty`, and raises a finding when the engine creates, re-raises or extends
//! a candidate.
//!
//! One engine per lane (partition by source, the segment of `attribute`): its recent rarity
//! state, follow-up windows and candidate queue are checkpointed in the lane snapshot; a
//! long-lived baseline from `Services` (or `baseline_file`) is layered under it, read-only.
//!
//! Without `markers_file` the stage passes items through.

mod baseline;
mod config;
mod observe;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_core::Timestamp;
use rsh_novelty::descriptor::CompiledMarkers;
use rsh_novelty::state::StateCounters;
use rsh_novelty::{
    CandidateUpdate, Engine, EngineSnapshot, MemoryState, Millis, NoveltyState, Observed,
    UpdateKind,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use self::baseline::{Layered, SharedBaseline};
use self::config::{NoveltyConfig, Prepared};
use crate::error::WorkerError;
use crate::item::{WorkItem, caps};
use crate::partition::Partition;
use crate::records::{DerivedRecord, FindingRecord, FindingSubject};
use crate::stage::{
    FailurePolicy, LaneFactory, LaneInfo, Stage, StageContext, StageError, StageRegistration,
    StageSpec,
};
use crate::stages::sessionise::activity_time;

/// Stage name.
pub const NAME: &str = "novelty";

/// Version of the lane snapshot.
const SNAPSHOT_VERSION: u32 = 1;
/// Characters kept of an engine-written description in a finding.
const MAX_TEXT: usize = 256;
/// Evidence spans per finding.
const MAX_EVIDENCE: usize = 24;

/// What the stage reads. `attribution` (the attribute stage's result) only when that stage is
/// built attached: the placeholder produces nothing, and novelty also works without it.
#[cfg(feature = "stage-attribute")]
const NEEDS: &[&str] = &[caps::EVENT, caps::CREDENTIAL_PROTECTED, "attribution"];
#[cfg(not(feature = "stage-attribute"))]
const NEEDS: &[&str] = &[caps::EVENT, caps::CREDENTIAL_PROTECTED];

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "novelty score of requests and candidates for unpublished flaws (rsh-novelty)",
    needs: NEEDS,
    produces: &["novelty"],
    after: &["attribute"],
    before: &["sessionise"],
    partition: Partition::Source,
    budget: Duration::from_millis(500),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

/// What the lanes share.
struct Shared {
    cfg: NoveltyConfig,
    compiled: Option<CompiledMarkers>,
    baseline: Option<SharedBaseline>,
}

impl Shared {
    fn state(&self, local: MemoryState) -> Box<dyn NoveltyState> {
        Box::new(Layered::new(local, self.baseline.clone()))
    }

    fn engine(&self) -> Result<Option<Engine>, String> {
        let Some(c) = &self.compiled else {
            return Ok(None);
        };
        let local = MemoryState::new(self.cfg.engine.state.clone());
        Engine::with_compiled(self.cfg.engine.clone(), c.clone(), self.state(local))
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: NoveltyConfig = setup.parse_config()?;
        let Prepared {
            cfg,
            markers,
            file_baseline,
        } = config::prepare(cfg)?;
        let compiled = match &markers {
            Some(m) => Some(
                m.compile()
                    .map_err(|e| WorkerError::setup(NAME, format!("markers_file: {e}")))?,
            ),
            None => None,
        };
        let baseline = setup
            .services
            .get::<SharedBaseline>()
            .or_else(|| file_baseline.map(|b| Arc::new(b) as SharedBaseline));
        let shared = Arc::new(Shared {
            cfg,
            compiled,
            baseline,
        });
        // An engine is built once here so that a configuration it refuses fails the check.
        if shared
            .engine()
            .map_err(|e| WorkerError::setup(NAME, format!("engine: {e}")))?
            .is_none()
        {
            tracing::warn!(
                stage = NAME,
                "no markers_file configured: events pass through unscored"
            );
        }
        if setup.check_only {
            tracing::info!(stage = NAME, "configuration checked");
        }
        let factory = move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            let engine = shared
                .engine()
                .map_err(|e| WorkerError::setup(NAME, format!("engine: {e}")))?;
            Ok(Box::new(Novelty {
                state_counters: engine
                    .as_ref()
                    .map(|e| e.state().counters())
                    .unwrap_or_default(),
                engine,
                shared: shared.clone(),
                touched: false,
                baseline_changed: false,
            }))
        };
        Ok(Arc::new(factory) as Arc<dyn LaneFactory>)
    })
}

#[derive(Serialize, Deserialize)]
struct LaneSnapshot {
    version: u32,
    engine: EngineSnapshot,
    /// Size counters of the baseline in force when taken.
    baseline: Option<StateCounters>,
}

/// The stage instance of one lane.
struct Novelty {
    shared: Arc<Shared>,
    engine: Option<Engine>,
    /// Last state counters seen (for eviction metrics).
    state_counters: StateCounters,
    /// Something was observed or restored (else nothing to checkpoint).
    touched: bool,
    /// The restored snapshot was taken over another baseline.
    baseline_changed: bool,
}

fn subject(item: &WorkItem) -> FindingSubject {
    let ev = item.event.as_ref();
    FindingSubject {
        source_ip: ev
            .and_then(|e| e.source.as_ref())
            .and_then(|s| s.ip)
            .map(|ip| ip.to_string()),
        session_id: ev
            .and_then(|e| e.rshoney.session.as_ref())
            .and_then(|s| s.id.clone()),
        decoy_id: ev
            .and_then(|e| e.rshoney.decoy.as_ref())
            .and_then(|d| d.id.clone()),
        event_key: Some(item.key.clone()),
    }
}

/// Bounded copy of engine-written text.
fn short(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(MAX_TEXT)
        .collect()
}

/// The kind of a span's field, without the attacker-chosen name it may carry.
fn field_kind(f: &rsh_novelty::Field) -> &'static str {
    use rsh_novelty::Field as F;
    match f {
        F::RequestLine => "request_line",
        F::Method => "method",
        F::Target => "target",
        F::Path => "path",
        F::QueryKey(_) => "query_key",
        F::QueryValue(_) => "query_value",
        F::HeaderName(_) => "header_name",
        F::HeaderValue(_) => "header_value",
        F::Headers => "headers",
        F::BodyKey(_) => "body_key",
        F::BodyParam(_) => "body_param",
        F::Body => "body",
        F::Raw => "raw",
    }
}

/// Evidence as offsets, field kinds and descriptor labels: no excerpt of the request.
fn evidence(ev: &[rsh_novelty::Evidence]) -> Vec<serde_json::Value> {
    ev.iter()
        .take(MAX_EVIDENCE)
        .map(|e| {
            json!({
                "start": e.span.start,
                "end": e.span.end,
                "field": field_kind(&e.field),
                "label": short(&e.label),
            })
        })
        .collect()
}

impl Novelty {
    fn finding(
        &self,
        item: &WorkItem,
        at: Timestamp,
        o: &Observed,
        u: &CandidateUpdate,
        kind: &str,
        extra: serde_json::Value,
    ) -> FindingRecord {
        let cfg = &self.shared.cfg;
        let max_total = cfg.engine.scoring.max_total;
        let candidate_norm = if max_total > 0.0 {
            (u.score / max_total).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let norm = o.score.normalised.max(candidate_norm);
        let product = item
            .event
            .as_ref()
            .and_then(|e| e.rshoney.decoy.as_ref())
            .and_then(|d| d.profile.as_deref())
            .map(short)
            .unwrap_or_default();
        let terms: Vec<serde_json::Value> = o
            .score
            .terms
            .iter()
            .map(|t| {
                json!({
                    "signal": t.signal,
                    "input": t.input,
                    "points": t.points,
                    "evidence": evidence(&t.evidence),
                })
            })
            .collect();
        FindingRecord {
            stage: NAME.to_owned(),
            kind: kind.to_owned(),
            severity: cfg.findings.severity.of(norm),
            detected_at: at,
            subject: subject(item),
            summary: format!(
                "novel request on {}: score {:.1} of {max_total:.0} (candidate {})",
                if product.is_empty() {
                    "an unknown profile"
                } else {
                    &product
                },
                o.score.total,
                short(&u.candidate)
            ),
            detail: json!({
                "candidate": u.candidate,
                "candidate_state": u.state,
                "candidate_score": u.score,
                "template": o.template,
                "family": o.family,
                "score": o.score.total,
                "normalised": o.score.normalised,
                "scoring_version": o.score.version,
                "terms": terms,
                "evidence": evidence(&o.score.evidence),
                "update": extra,
            }),
        }
    }

    fn findings(&self, item: &WorkItem, at: Timestamp, o: &Observed) -> Vec<FindingRecord> {
        let f = &self.shared.cfg.findings;
        let mut out = Vec::new();
        for u in &o.updates {
            match &u.kind {
                UpdateKind::Created { .. } => {
                    out.push(self.finding(item, at, o, u, "novelty_candidate", json!({})));
                }
                UpdateKind::ReRaised { reasons } if f.reraised => {
                    let reasons: Vec<String> = reasons.iter().take(8).map(|r| short(r)).collect();
                    out.push(self.finding(
                        item,
                        at,
                        o,
                        u,
                        "novelty_reraised",
                        json!({ "reasons": reasons }),
                    ));
                }
                UpdateKind::FollowUp {
                    follow_up,
                    later_observation,
                } if f.follow_up => {
                    out.push(self.finding(
                        item,
                        at,
                        o,
                        u,
                        "novelty_follow_up",
                        json!({
                            "follow_up": short(follow_up),
                            "later_observation": short(later_observation),
                        }),
                    ));
                }
                _ => {}
            }
        }
        out
    }

    fn count_updates(cx: &StageContext<'_>, updates: &[CandidateUpdate]) {
        let mut evicted = 0u64;
        let mut expired = 0u64;
        for u in updates {
            match u.kind {
                UpdateKind::Evicted => evicted = evicted.saturating_add(1),
                UpdateKind::Expired => expired = expired.saturating_add(1),
                _ => {}
            }
        }
        if evicted > 0 {
            cx.count("candidates_evicted", evicted);
        }
        if expired > 0 {
            cx.count("candidates_expired", expired);
        }
    }

    /// Counts what the rarity-state caps evicted since the last call.
    fn count_state(&mut self, cx: &StageContext<'_>) {
        let Some(e) = &self.engine else {
            return;
        };
        let now = e.state().counters();
        let before = self.state_counters;
        for (name, a, b) in [
            (
                "templates_evicted",
                before.template_evictions,
                now.template_evictions,
            ),
            (
                "sources_evicted",
                before.source_evictions,
                now.source_evictions,
            ),
            (
                "routes_evicted",
                before.route_evictions,
                now.route_evictions,
            ),
        ] {
            let d = b.saturating_sub(a);
            if d > 0 {
                cx.count(name, d);
            }
        }
        self.state_counters = now;
    }
}

#[async_trait]
impl Stage for Novelty {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if self.engine.is_none() || !item.is_active_event() {
            return Ok(());
        }
        if std::mem::take(&mut self.baseline_changed) {
            cx.count("baseline_changed", 1);
        }
        let Some(at) = activity_time(item) else {
            return Ok(());
        };
        let at_ms = Millis(u64::try_from(at.unix_millis()).unwrap_or(0));
        let built = match item.event.as_ref() {
            Some(ev) => observe::observation(
                ev,
                &item.key,
                at_ms,
                item.annotations.ext.get::<rsh_attrib::Attribution>(),
                &self.shared.cfg,
            ),
            None => None,
        };
        let Some((obs, truncated)) = built else {
            cx.count("not_scored", 1);
            return Ok(());
        };
        if truncated {
            cx.count("raw_truncated", 1);
        }
        let Some(engine) = self.engine.as_mut() else {
            return Ok(());
        };
        self.touched = true;
        let Some(o) = engine.observe_scored(&obs) else {
            cx.count("duplicates", 1);
            return Ok(());
        };
        let n = o.score.normalised;
        if n.is_finite()
            && let Some(ev) = item.event.as_mut()
        {
            ev.rshoney.novelty = Some(n.clamp(0.0, 1.0));
        }
        cx.count("scored", 1);
        Self::count_updates(cx, &o.updates);
        let findings = self.findings(item, at, &o);
        if !findings.is_empty() {
            cx.count(
                "findings",
                u64::try_from(findings.len()).unwrap_or(u64::MAX),
            );
        }
        let publish = self.shared.cfg.findings.publish;
        for f in findings {
            item.derive(NAME, DerivedRecord::Finding(f), publish);
        }
        self.count_state(cx);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        // Engine time (the latest event time of the lane), never wall time.
        let Some(engine) = self.engine.as_mut() else {
            return Ok(());
        };
        let now = engine.now();
        let updates = engine.tick(now);
        Self::count_updates(cx, &updates);
        self.count_state(cx);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        let Some(engine) = &self.engine else {
            return Ok(None);
        };
        if !self.touched {
            return Ok(None);
        }
        let snap = LaneSnapshot {
            version: SNAPSHOT_VERSION,
            engine: engine.snapshot(),
            baseline: baseline::fingerprint(self.shared.baseline.as_ref()),
        };
        serde_json::to_vec(&snap)
            .map(Some)
            .map_err(|e| StageError::State(e.to_string()))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        let Some(compiled) = &self.shared.compiled else {
            return Ok(());
        };
        let snap: LaneSnapshot =
            serde_json::from_slice(snapshot).map_err(|e| StageError::State(e.to_string()))?;
        if snap.version != SNAPSHOT_VERSION {
            return Err(StageError::State(format!(
                "novelty lane snapshot version {} (this build reads {SNAPSHOT_VERSION})",
                snap.version
            )));
        }
        if snap.baseline != baseline::fingerprint(self.shared.baseline.as_ref()) {
            tracing::warn!(
                stage = NAME,
                "the shared baseline differs from the one in force at the checkpoint: \
                 restored lanes will not rescore exactly as before"
            );
            self.baseline_changed = true;
        }
        let shared = self.shared.clone();
        let engine = Engine::restore_compiled(
            shared.cfg.engine.clone(),
            compiled.clone(),
            snap.engine,
            |st| Ok(shared.state(MemoryState::restore(st)?)),
        )
        .map_err(|e| StageError::State(e.to_string()))?;
        self.state_counters = engine.state().counters();
        self.engine = Some(engine);
        self.touched = true;
        Ok(())
    }
}
