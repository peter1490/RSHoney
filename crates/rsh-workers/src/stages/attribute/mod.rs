//! The `attribute` stage: the adapter between work items
//! and rsh-attrib (docs/06 §4). See `src/stages/attribute/README.md`.
//!
//! For every active event it builds an rsh-attrib observation from the event, its canonical
//! forms, fingerprints and source annotation; attributes it within its session (multi-step
//! signatures, tool indicators, furthest stage); classifies its source from the behaviour of
//! the source's sessions on this lane; looks up a known actor; writes `rshoney.attribution`
//! and `rshoney.actor`; and raises findings for detections, once per session and stage. The
//! full rsh-attrib result is left in `annotations.ext` for the stages after it (novelty).
//!
//! With nothing configured (no rules, classifier, actors or lookup) it passes items through.

mod config;
mod lane;
mod observe;
mod output;

/// Services this stage takes (insert them in `Services` to share or replace what it builds
/// from configuration): `Arc<rsh_attrib::Attributor>`, `Arc<rsh_attrib::Classifier>` and an
/// [`ActorLookup`].
pub use self::config::{ActorLookup, AttributeConfig};

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rsh_attrib::{Attribution, Attributor, Classification, Classifier, SessionFeatures};
use rsh_core::{ExposureClass, Severity, Timestamp};
use serde_json::json;

use self::config::Prepared;
use self::lane::{LaneState, SourceTrack};
use self::output::{ClassOutcome, rank};
use crate::annotations::SourceAnnotation;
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
pub const NAME: &str = "attribute";

/// Declaration.
pub const SPEC: StageSpec = StageSpec {
    name: NAME,
    description: "exploit, stage, technique, tool, source class and actor attribution (rsh-attrib)",
    needs: &[
        caps::EVENT,
        caps::NORMALISED,
        caps::SOURCE_CONTEXT,
        caps::FINGERPRINTS,
        caps::CREDENTIAL_PROTECTED,
    ],
    produces: &["attribution"],
    after: &["enrich", "credentials"],
    before: &["sessionise"],
    partition: Partition::Source,
    budget: Duration::from_millis(500),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

/// Registration.
pub fn registration() -> StageRegistration {
    StageRegistration::new(SPEC, |setup| {
        let cfg: AttributeConfig = setup.parse_config()?;
        let mut cfg = cfg;
        let injected_attributor = setup.services.get::<Arc<Attributor>>();
        let injected_classifier = setup.services.get::<Arc<Classifier>>();
        let lookup = setup.services.get::<config::ActorLookup>();
        if injected_attributor.is_some() {
            // Compiled by the embedder: the section's rule files are not read.
            cfg.rules.clear();
            cfg.templates.clear();
        }
        let mut prepared = config::prepare(cfg, lookup)?;
        if let Some(a) = injected_attributor {
            prepared.attributor = Some(a);
        }
        if let Some(c) = injected_classifier {
            prepared.classifier = Some(c);
        }
        if !prepared.is_active() {
            tracing::warn!(
                stage = NAME,
                "no attribution rules, classifier or actors configured: events pass through \
                 unattributed"
            );
        }
        if setup.check_only {
            tracing::info!(stage = NAME, "configuration checked");
        }
        let shared = Arc::new(prepared);
        let factory = move |lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            let _ = lane;
            Ok(Box::new(Attribute {
                lane_state: LaneState::new(shared.cfg.state.clone()),
                shared: shared.clone(),
            }))
        };
        Ok(Arc::new(factory) as Arc<dyn LaneFactory>)
    })
}

/// The stage instance of one lane.
struct Attribute {
    shared: Arc<Prepared>,
    lane_state: LaneState,
}

/// What one event produced, before it is written.
struct Outcome {
    attribution: Option<Attribution>,
    class: ClassOutcome,
    actor: Option<(String, f64)>,
    findings: Vec<FindingRecord>,
}

fn ms_u64(ms: i64) -> u64 {
    u64::try_from(ms).unwrap_or(0)
}

/// Bounded copy of attacker-influenced text for a finding summary or detail.
fn short(s: &str, n: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(n)
        .collect()
}

impl Attribute {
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

    fn finding(
        item: &WorkItem,
        at: Timestamp,
        kind: &str,
        severity: Severity,
        summary: String,
        detail: serde_json::Value,
    ) -> FindingRecord {
        FindingRecord {
            stage: NAME.to_owned(),
            kind: kind.to_owned(),
            severity,
            detected_at: at,
            subject: Self::subject(item),
            summary,
            detail,
        }
    }

    /// Updates the source's behaviour with this event and its attribution.
    fn update_source(
        &mut self,
        src: &mut SourceTrack,
        item: &WorkItem,
        a: Option<&Attribution>,
        session_furthest: Option<rsh_attrib::Stage>,
    ) {
        let cap = self.lane_state.cfg().max_set;
        let max_ua = self.lane_state.cfg().max_user_agents;
        let ua_chars = self.lane_state.cfg().max_user_agent_chars;
        let ov = &mut self.lane_state.overflow;
        src.requests = src.requests.saturating_add(1);
        let Some(ev) = item.event.as_ref() else {
            return;
        };
        if let Some(d) = ev.rshoney.decoy.as_ref()
            && let Some(id) = d.id.as_deref()
        {
            SourceTrack::add(&mut src.decoys, id, cap, ov);
            if d.exposure == Some(ExposureClass::ExternalBranded) {
                SourceTrack::add(&mut src.branded, id, cap, ov);
            }
        }
        if let Some(ua) = ev.user_agent.as_ref().and_then(|u| u.original.as_deref()) {
            let ua: String = ua.chars().take(ua_chars).collect();
            if !ua.is_empty() && !src.user_agents.contains(&ua) {
                if src.user_agents.len() < max_ua {
                    src.user_agents.push(ua);
                } else {
                    ov.source_set_overflow = ov.source_set_overflow.saturating_add(1);
                }
            }
        }
        let interactive = ev
            .process
            .as_ref()
            .and_then(|p| p.command_line.as_ref())
            .is_some()
            || ev
                .rshoney
                .ssh
                .as_ref()
                .and_then(|s| s.exec.as_ref())
                .and_then(|e| e.command.as_ref())
                .is_some();
        if interactive {
            src.interactive_commands = src.interactive_commands.saturating_add(1);
        }
        if let Some(a) = a {
            for f in &a.findings {
                SourceTrack::add(&mut src.behaviours, &f.key, cap, ov);
            }
            for v in &a.vulns {
                SourceTrack::add(&mut src.exploits, v, cap, ov);
            }
            if let Some(t) = &a.tool {
                src.tool = Some(t.chars().take(128).collect());
            }
        }
        if let Some(s) = session_furthest {
            src.furthest = Some(src.furthest.map_or(s, |f| f.max(s)));
        }
    }

    fn features(
        src_ip: &str,
        src: &SourceTrack,
        enrich: Option<&SourceAnnotation>,
        timing_cv: Option<f64>,
    ) -> SessionFeatures {
        let ctx = enrich.map(|s| &s.context);
        let rdns = ctx.and_then(|c| c.reverse_dns.as_ref());
        let decoys = u64::try_from(src.decoys.len()).unwrap_or(u64::MAX);
        let branded = u64::try_from(src.branded.len()).unwrap_or(u64::MAX);
        SessionFeatures {
            source_ip: src_ip.parse().ok(),
            asn: ctx.and_then(|c| c.network.as_ref()).and_then(|n| n.asn),
            reverse_dns: rdns.and_then(|r| r.name.clone()),
            reverse_dns_confirmed: rdns.is_some_and(|r| r.forward_confirmed),
            user_agents: src.user_agents.clone(),
            request_count: src.requests,
            distinct_targets: decoys,
            distinct_behaviours: u64::try_from(src.behaviours.len()).unwrap_or(u64::MAX),
            distinct_exploits: u64::try_from(src.exploits.len()).unwrap_or(u64::MAX),
            timing_cv,
            adaptation_events: 0,
            interactive_commands: src.interactive_commands,
            org_specific_names: 0,
            branded_decoy_share: (decoys > 0).then(|| branded as f64 / decoys as f64),
            known_tool: src.tool.clone(),
            automatic_follow_up: false,
            furthest_stage: src.furthest,
        }
    }

    fn actor_of(&self, src_ip: Option<&str>) -> Option<(String, f64)> {
        let ip = src_ip?;
        if let Some(l) = &self.shared.lookup
            && let Some(hit) = l(ip)
        {
            return Some(hit);
        }
        let parsed = ip.parse().ok()?;
        self.shared.actors.as_ref()?.actor_of(parsed)
    }

    /// Attribution, classification and findings for one event; changes lane state only.
    fn evaluate(&mut self, item: &WorkItem) -> Option<Outcome> {
        let ev = item.event.as_ref()?;
        let at = activity_time(item)?;
        let at_ms = at.unix_millis();
        self.lane_state.advance(at_ms);
        let shared = self.shared.clone();
        let fcfg = &shared.cfg.findings;
        let src_ip = ev
            .source
            .as_ref()
            .and_then(|s| s.ip)
            .map(|ip| ip.to_string());
        let sid = ev.rshoney.session.as_ref().and_then(|s| s.id.clone());

        // Attribution within the session.
        let mut findings = Vec::new();
        let mut session_furthest = None;
        let mut timing_cv = None;
        let attribution = match shared.attributor.as_deref() {
            None => None,
            Some(attr) => {
                let obs = observe::observation(ev, &item.annotations, ms_u64(at_ms));
                match sid.as_deref() {
                    Some(sid) => {
                        let mut track = self.lane_state.take_session(sid, attr);
                        let furthest_before = track.state.stages().furthest;
                        let a = attr.attribute_in_session(&obs, &mut track.state);
                        session_furthest = track.state.stages().furthest;
                        timing_cv = track.state.timing().map(|t| t.cv);
                        self.session_findings(
                            item,
                            at,
                            &a,
                            &mut track,
                            furthest_before,
                            &mut findings,
                        );
                        self.lane_state.put_session(sid, track, at_ms);
                        Some(a)
                    }
                    None => {
                        let a = attr.attribute(&obs);
                        self.event_findings(item, at, &a, &mut findings);
                        Some(a)
                    }
                }
            }
        };

        // Source behaviour and class.
        let enrich = item.annotations.source.as_ref();
        let mut class = match enrich.and_then(|s| s.class) {
            Some(c) => ClassOutcome::Enriched(c),
            None => ClassOutcome::NotEvaluated,
        };
        let mut class_changed = false;
        if let Some(ip) = src_ip.as_deref() {
            let mut src = self.lane_state.take_source(ip);
            self.update_source(&mut src, item, attribution.as_ref(), session_furthest);
            if let (Some(cl), ClassOutcome::NotEvaluated) = (shared.classifier.as_deref(), &class) {
                let c: Classification = cl.classify(&Self::features(ip, &src, enrich, timing_cv));
                if src.class != Some(c.class) {
                    // A change to a decided class is reported; a fall back to `unknown` is not.
                    class_changed = c.class != rsh_attrib::SourceClass::Unknown;
                    src.class = Some(c.class);
                }
                class = ClassOutcome::Classified(c);
            }
            self.lane_state.put_source(ip, src, at_ms);
        }
        if class_changed
            && fcfg.source_classified
            && let ClassOutcome::Classified(c) = &class
        {
            let name = serde_json::to_value(c.class)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let deciding: Vec<serde_json::Value> = c
                .deciding
                .iter()
                .take(8)
                .map(|d| json!({ "feature": d.feature, "value": short(&d.value, 256), "weight": d.weight }))
                .collect();
            findings.push(Self::finding(
                item,
                at,
                "source_classified",
                fcfg.severity.none,
                format!(
                    "source classified as {name} (confidence {:.2})",
                    c.confidence
                ),
                json!({ "class": name, "confidence": c.confidence, "deciding": deciding }),
            ));
        }
        let actor = self.actor_of(src_ip.as_deref());
        Some(Outcome {
            attribution,
            class,
            actor,
            findings,
        })
    }

    /// Findings of one attribution inside a session: detections once per key and stage, a
    /// stage advance, tools once per session.
    fn session_findings(
        &mut self,
        item: &WorkItem,
        at: Timestamp,
        a: &Attribution,
        track: &mut lane::SessionTrack,
        furthest_before: Option<rsh_attrib::Stage>,
        out: &mut Vec<FindingRecord>,
    ) {
        let shared = self.shared.clone();
        let fcfg = &shared.cfg.findings;
        for f in &a.findings {
            if !(f.certain || f.confidence >= fcfg.min_confidence) {
                continue;
            }
            if self.lane_state.report(track, &f.key, rank(f.stage)) {
                out.push(Self::detection(item, at, a, f, &shared.cfg));
            }
        }
        let now = track.state.stages().furthest;
        if fcfg.stage_advanced
            && let Some(to) = now
            && furthest_before.is_none_or(|b| to > b)
        {
            let tr = track.state.stages().transitions.last();
            out.push(Self::finding(
                item,
                at,
                "stage_advanced",
                fcfg.severity.of(Some(to)),
                format!(
                    "session reached stage {to}{}",
                    furthest_before
                        .map(|b| format!(" (from {b})"))
                        .unwrap_or_default()
                ),
                json!({
                    "from": furthest_before.map(|s| s.as_str()),
                    "to": to.as_str(),
                    "finding": tr.map(|t| t.finding.clone()),
                    "confidence": tr.map(|t| t.confidence),
                    "evidence": tr.map(|t| t.evidence.clone()).unwrap_or_default(),
                }),
            ));
        }
        if fcfg.tool_identified {
            for t in &a.tools {
                let key = format!("tool:{}", t.id);
                if self.lane_state.report(track, &key, 0) {
                    out.push(Self::finding(
                        item,
                        at,
                        "tool_identified",
                        fcfg.severity.none,
                        format!("tool {} identified (confidence {:.2})", t.id, t.confidence),
                        json!({
                            "tool": t.id,
                            "name": t.name,
                            "kind": t.kind,
                            "confidence": t.confidence,
                            "evidence": t.evidence,
                        }),
                    ));
                }
            }
        }
    }

    /// Findings of one attribution without a session: every detection above the threshold.
    fn event_findings(
        &self,
        item: &WorkItem,
        at: Timestamp,
        a: &Attribution,
        out: &mut Vec<FindingRecord>,
    ) {
        let cfg = &self.shared.cfg;
        for f in &a.findings {
            if f.certain || f.confidence >= cfg.findings.min_confidence {
                out.push(Self::detection(item, at, a, f, cfg));
            }
        }
    }

    fn detection(
        item: &WorkItem,
        at: Timestamp,
        a: &Attribution,
        f: &rsh_attrib::Finding,
        cfg: &AttributeConfig,
    ) -> FindingRecord {
        let contributions: Vec<String> = f
            .contributions
            .iter()
            .filter_map(|i| a.contributions.get(*i))
            .map(|c| c.label())
            .take(16)
            .collect();
        let kind = if f.vuln.is_some() {
            "exploit_attempt"
        } else {
            "signature_match"
        };
        let stage = f.stage.map(|s| s.as_str()).unwrap_or("none");
        Self::finding(
            item,
            at,
            kind,
            cfg.findings.severity.of(f.stage),
            format!(
                "{} at stage {stage} (confidence {:.2}{})",
                short(&f.key, 128),
                f.confidence,
                if f.certain { ", certain" } else { "" }
            ),
            json!({
                "key": f.key,
                "vuln": f.vuln,
                "product": f.product,
                "product_matches_decoy": f.product_matches_decoy,
                "stage": f.stage.map(|s| s.as_str()),
                "techniques": f.techniques,
                "tools": f.tools,
                "confidence": f.confidence,
                "certain": f.certain,
                "best_source": f.best_source.as_str(),
                "contributions": contributions,
                "references": f.references,
                "session_furthest_stage": a.session_furthest_stage.map(|s| s.as_str()),
            }),
        )
    }

    fn drain_metrics(&mut self, cx: &StageContext<'_>) {
        let o = std::mem::take(&mut self.lane_state.overflow);
        for (name, n) in [
            ("sessions_evicted", o.sessions_evicted),
            ("sessions_expired", o.sessions_expired),
            ("sources_evicted", o.sources_evicted),
            ("sources_expired", o.sources_expired),
            ("source_set_overflow", o.source_set_overflow),
            ("reported_overflow", o.reported_overflow),
        ] {
            if n > 0 {
                cx.count(name, n);
            }
        }
    }
}

#[async_trait]
impl Stage for Attribute {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        if !self.shared.is_active() || !item.is_active_event() {
            return Ok(());
        }
        let Some(out) = self.evaluate(item) else {
            return Ok(());
        };
        let Outcome {
            attribution,
            class,
            actor,
            mut findings,
        } = out;
        if let Some(ev) = item.event.as_mut() {
            output::write_attribution(ev, attribution.as_ref(), &class);
            if output::write_actor(ev, actor) {
                cx.count("actor_attributed", 1);
            }
        }
        let max = self.shared.cfg.findings.max_per_event;
        if findings.len() > max {
            cx.count(
                "findings_dropped",
                u64::try_from(findings.len() - max).unwrap_or(u64::MAX),
            );
            findings.truncate(max);
        }
        let publish = self.shared.cfg.findings.publish;
        if !findings.is_empty() {
            cx.count(
                "findings",
                u64::try_from(findings.len()).unwrap_or(u64::MAX),
            );
        }
        for f in findings {
            item.derive(NAME, DerivedRecord::Finding(f), publish);
        }
        if let Some(a) = attribution {
            if a.primary.is_some() {
                cx.count("attributed", 1);
            }
            item.annotations.ext.insert(a);
        }
        self.drain_metrics(cx);
        Ok(())
    }

    async fn on_tick(&mut self, cx: &mut StageContext<'_>) -> Result<(), StageError> {
        // Lane time only: idle entries go once later events have moved the clock.
        let clock = self.lane_state.clock_ms;
        if clock != i64::MIN {
            self.lane_state.advance(clock);
        }
        self.drain_metrics(cx);
        Ok(())
    }

    fn snapshot(&self) -> Result<Option<Vec<u8>>, StageError> {
        if !self.shared.is_active() || self.lane_state.is_empty() {
            return Ok(None);
        }
        self.lane_state
            .snapshot(self.shared.attributor.as_deref())
            .map(Some)
            .map_err(StageError::State)
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StageError> {
        if !self.shared.is_active() {
            return Ok(());
        }
        let dropped = self
            .lane_state
            .restore(snapshot, self.shared.attributor.as_deref())
            .map_err(StageError::State)?;
        if dropped > 0 {
            tracing::warn!(stage = NAME, dropped, "lane state entries not restored");
        }
        Ok(())
    }
}
