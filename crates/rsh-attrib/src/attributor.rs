//! The attributor: one call per transaction, synchronous and bounded.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::body::Problems;
use crate::combine::{
    Attribution, CombineConfig, Contribution, SourceKind, ToolAttribution, combine, combine_kinds,
};
use crate::error::RuleError;
use crate::field;
use crate::ids::IdsMapping;
use crate::library::{Library, TimingSpec};
use crate::limits::Limits;
use crate::matcher::{Matcher, MatcherStats, Owner, RuleBody};
use crate::observation::Observation;
use crate::session::{
    Hit, SESSION_SNAPSHOT_VERSION, SessionSnapshot, SessionState, StepEvidence, timing_stats,
};
use crate::templates::TemplateIndex;

/// Configuration of an [`Attributor`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AttributorConfig {
    /// Bounds.
    pub limits: Limits,
    /// Confidence arithmetic.
    pub combine: CombineConfig,
    /// IDS alert mapping.
    pub ids: IdsMapping,
    /// Smallest combined confidence for a tool to be reported (per-tool
    /// `min_confidence` overrides).
    pub tool_min_confidence: f64,
    /// Smallest finding confidence that may advance the session's stage.
    pub stage_min_confidence: f64,
}

impl Default for AttributorConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            combine: CombineConfig::default(),
            ids: IdsMapping::default(),
            tool_min_confidence: crate::defaults::TOOL_MIN_CONFIDENCE,
            stage_min_confidence: crate::defaults::STAGE_MIN_CONFIDENCE,
        }
    }
}

/// Sizes of the loaded material.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttributorStats {
    /// Enabled signatures.
    pub signatures: usize,
    /// Tools.
    pub tools: usize,
    /// Scanner templates indexed.
    pub templates: usize,
    /// Matcher internals.
    pub matcher: MatcherStats,
    /// Observations attributed so far whose request parameters were not all read, or would
    /// be refused by a strict parser (see `http.params_incomplete`).
    pub params_incomplete: u64,
}

/// A rule matched by one observation, with its completed sequence steps when it is a
/// sequence rule.
type RuleOutcome = (u32, Option<Vec<StepEvidence>>);

#[derive(Clone, Debug, Default)]
struct PackInfo {
    vulns: Vec<String>,
    product: Option<String>,
}

static GENERATION: AtomicU64 = AtomicU64::new(1);

/// Compiled signatures, tools and templates. Cheap to share (`Arc<Attributor>`); every method
/// takes `&self`.
#[derive(Debug)]
pub struct Attributor {
    cfg: AttributorConfig,
    library: Library,
    matcher: Matcher,
    templates: TemplateIndex,
    packs: BTreeMap<String, PackInfo>,
    timing_rules: Vec<(u32, u32, TimingSpec)>,
    generation: u64,
    /// Stable key of each sequence rule (snapshots), by rule number.
    sequence_keys: HashMap<u32, String>,
    /// Rule number and step count of each sequence rule, by stable key.
    sequence_rules: HashMap<String, (u32, usize)>,
    /// Tool and indicator numbers, by identifiers.
    tool_indicators: HashMap<(String, String), (u32, u32)>,
    /// See [`AttributorStats::params_incomplete`].
    params_incomplete: AtomicU64,
}

impl Attributor {
    /// Compiles a library and takes a template index.
    pub fn new(
        library: Library,
        templates: TemplateIndex,
        cfg: AttributorConfig,
    ) -> Result<Self, RuleError> {
        let matcher = Matcher::compile(&library, &cfg.limits)?;
        let mut packs: BTreeMap<String, PackInfo> = BTreeMap::new();
        for s in &library.signatures {
            if let Some(p) = &s.spec.pack {
                let e = packs.entry(p.clone()).or_default();
                for v in &s.spec.yields.vulns {
                    if !e.vulns.contains(v) {
                        e.vulns.push(v.clone());
                    }
                }
                if e.product.is_none() {
                    e.product.clone_from(&s.spec.yields.product);
                }
            }
        }
        let timing_rules = matcher
            .rules
            .iter()
            .filter_map(|r| match (&r.owner, &r.body) {
                (Owner::ToolIndicator { tool, indicator }, RuleBody::Timing(t)) => {
                    Some((*tool, *indicator, t.clone()))
                }
                _ => None,
            })
            .collect();
        let mut sequence_keys = HashMap::new();
        let mut sequence_rules = HashMap::new();
        for (n, r) in matcher.rules.iter().enumerate() {
            let RuleBody::Sequence { units, .. } = &r.body else {
                continue;
            };
            let Ok(n) = u32::try_from(n) else {
                continue;
            };
            let key = match r.owner {
                Owner::Signature(s) => library
                    .signatures
                    .get(s as usize)
                    .map(|sig| format!("signature:{}", sig.spec.id)),
                Owner::ToolIndicator { tool, indicator } => {
                    indicator_ids(&library, tool, indicator).map(|(t, i)| format!("tool:{t}/{i}"))
                }
            };
            if let Some(k) = key {
                sequence_rules.insert(k.clone(), (n, units.len()));
                sequence_keys.insert(n, k);
            }
        }
        let mut tool_indicators = HashMap::new();
        for (t, tool) in library.tools.iter().enumerate() {
            for (i, ind) in tool.spec.indicators.iter().enumerate() {
                if let (Ok(t), Ok(i)) = (u32::try_from(t), u32::try_from(i)) {
                    tool_indicators.insert((tool.spec.id.clone(), ind.id.clone()), (t, i));
                }
            }
        }
        tracing::debug!(
            signatures = library.signatures.len(),
            tools = library.tools.len(),
            templates = templates.templates().len(),
            units = matcher.units.len(),
            views = matcher.views.len(),
            "attributor compiled"
        );
        Ok(Self {
            cfg,
            library,
            matcher,
            templates,
            packs,
            timing_rules,
            generation: GENERATION.fetch_add(1, Ordering::Relaxed),
            sequence_keys,
            sequence_rules,
            tool_indicators,
            params_incomplete: AtomicU64::new(0),
        })
    }

    /// The configuration.
    pub fn config(&self) -> &AttributorConfig {
        &self.cfg
    }

    /// Sizes.
    pub fn stats(&self) -> AttributorStats {
        AttributorStats {
            signatures: self
                .library
                .signatures
                .iter()
                .filter(|s| s.spec.enabled)
                .count(),
            tools: self.library.tools.len(),
            templates: self.templates.templates().len(),
            matcher: self.matcher.stats(),
            params_incomplete: self.params_incomplete.load(Ordering::Relaxed),
        }
    }

    /// A session state bound to this attributor.
    pub fn new_session(&self) -> SessionState {
        let mut s = SessionState::new();
        s.sync_generation(self.generation);
        s
    }

    /// A serialisable copy of a session's state (to checkpoint it). Rule progress is keyed by
    /// rule identifiers; a state made by another attributor keeps only its stage history and
    /// timing, as [`Self::attribute_in_session`] would.
    pub fn snapshot_session(&self, st: &SessionState) -> SessionSnapshot {
        st.export(
            self.generation,
            |rule| self.sequence_keys.get(&rule).cloned(),
            |tool, indicator| {
                indicator_ids(&self.library, tool, indicator)
                    .map(|(t, i)| (t.to_owned(), i.to_owned()))
            },
        )
    }

    /// Rebuilds a session's state from [`Self::snapshot_session`], bound to this attributor.
    /// Progress of rules this library no longer has (or whose step count changed) is dropped;
    /// every bound of the configured [`crate::Limits`] is re-applied. Fails only on a snapshot
    /// format this build does not read.
    pub fn restore_session(&self, snap: &SessionSnapshot) -> Result<SessionState, String> {
        if snap.version != SESSION_SNAPSHOT_VERSION {
            return Err(format!(
                "session snapshot version {} (this build reads {SESSION_SNAPSHOT_VERSION})",
                snap.version
            ));
        }
        Ok(SessionState::import(
            snap,
            self.generation,
            |key| self.sequence_rules.get(key).copied(),
            |tool, indicator| {
                self.tool_indicators
                    .get(&(tool.to_owned(), indicator.to_owned()))
                    .copied()
            },
            &self.cfg.limits,
        ))
    }

    /// Attributes one observation without caller-kept state. Multi-step signatures and tool
    /// sequence or timing indicators use `obs.prior` (the most recent
    /// `max_prior_observations`). Stage tracking needs [`Self::attribute_in_session`].
    pub fn attribute(&self, obs: &Observation) -> Attribution {
        let mut st = self.new_session();
        let max = self.cfg.limits.max_prior_observations;
        let skip = obs.prior.len().saturating_sub(max);
        for p in obs.prior.iter().skip(skip) {
            self.observe(p, &mut st);
        }
        let mut a = self.attribute_in_session(obs, &mut st);
        if skip > 0 {
            a.notes.push(format!(
                "{skip} older prior observations ignored (limit {max})"
            ));
        }
        a.session_furthest_stage = None;
        a
    }

    /// Attributes one observation of a session whose state the caller keeps. `obs.prior` is
    /// ignored. Updates the session's stage tracking.
    pub fn attribute_in_session(&self, obs: &Observation, st: &mut SessionState) -> Attribution {
        let (cur, matched, problems) = self.observe(obs, st);
        let limits = &self.cfg.limits;
        let mut contributions: Vec<Contribution> = Vec::new();
        let mut notes = Vec::new();
        if !problems.is_empty() {
            self.params_incomplete.fetch_add(1, Ordering::Relaxed);
            let why: Vec<&str> = problems.names().collect();
            notes.push(format!("parameters incomplete: {}", why.join(", ")));
        }

        // (a) Signatures, with pack certainty.
        let annotated_packs: Vec<&str> = obs
            .annotations
            .iter()
            .filter_map(|a| a.pack.as_deref())
            .collect();
        let mut packs_matched: Vec<&str> = Vec::new();
        for (sig_idx, seq) in &matched {
            let Some(sig) = self.library.signatures.get(*sig_idx as usize) else {
                continue;
            };
            let s = &sig.spec;
            let certain = s
                .pack
                .as_deref()
                .is_some_and(|p| annotated_packs.contains(&p));
            let (source, conf) = if certain {
                (
                    SourceKind::PackSignature,
                    self.cfg.combine.certain_confidence.clamp(0.0, 1.0),
                )
            } else {
                (SourceKind::Signature, s.yields.confidence)
            };
            let mut c = Contribution::new(source, &s.id, conf);
            c.title.clone_from(&s.title);
            c.vulns.clone_from(&s.yields.vulns);
            c.product.clone_from(&s.yields.product);
            c.stage = s.yields.stage;
            if certain {
                if let Some(p) = s.pack.as_deref() {
                    packs_matched.push(p);
                    if c.stage.is_none() {
                        c.stage = obs
                            .annotations
                            .iter()
                            .find(|a| a.pack.as_deref() == Some(p))
                            .and_then(|a| a.stage);
                    }
                    c.evidence.push(format!(
                        "signature of pack `{p}` matched and the decoy route annotation names \
                         the same pack"
                    ));
                }
            } else {
                c.evidence.push(match &s.pack {
                    Some(p) => format!(
                        "signature matched; it belongs to pack `{p}`, which did not answer \
                         this request"
                    ),
                    None => "signature matched".to_owned(),
                });
            }
            c.tool.clone_from(&s.yields.tool);
            c.techniques.clone_from(&s.yields.techniques);
            c.references.clone_from(&s.yields.references);
            if let Some(ev) = seq {
                c.evidence
                    .push(format!("sequence of {} steps completed", ev.len()));
                c.sequence.clone_from(ev);
            }
            contributions.push(c);
        }
        // Pack route without a matching signature.
        let mut seen_packs: Vec<&str> = Vec::new();
        for ann in &obs.annotations {
            let Some(p) = ann.pack.as_deref() else {
                continue;
            };
            if packs_matched.contains(&p) || seen_packs.contains(&p) {
                continue;
            }
            seen_packs.push(p);
            let info = self.packs.get(p);
            let mut c = Contribution::new(
                SourceKind::PackRoute,
                p,
                self.cfg.combine.pack_route_confidence,
            );
            if let Some(i) = info {
                c.vulns.clone_from(&i.vulns);
                c.product.clone_from(&i.product);
            }
            c.stage = ann.stage;
            c.evidence.push(format!(
                "decoy route{} of pack `{p}` answered, but none of the pack's signatures \
                 matched{}",
                ann.route
                    .as_deref()
                    .map(|r| format!(" `{r}`"))
                    .unwrap_or_default(),
                if info.is_none() {
                    " (pack unknown to the library)"
                } else {
                    ""
                }
            ));
            contributions.push(c);
        }

        // (b) IDS alerts.
        let max_alerts = limits.max_ids_alerts_per_observation;
        if obs.ids_alerts.len() > max_alerts {
            notes.push(format!(
                "{} IDS alerts ignored (limit {max_alerts})",
                obs.ids_alerts.len() - max_alerts
            ));
        }
        for a in obs.ids_alerts.iter().take(max_alerts) {
            if let Some(c) = self.cfg.ids.contribution(a) {
                contributions.push(c);
            }
        }

        // (c) Scanner templates.
        contributions.extend(self.templates.match_observation(obs));

        // Tools.
        let tools = self.tools_for(st, &mut contributions);

        let mut a = combine(
            contributions,
            tools,
            obs.decoy.product.as_deref(),
            &self.cfg.combine,
        );
        a.notes.extend(notes);

        // Stage tracking.
        for f in &a.findings {
            if f.confidence < self.cfg.stage_min_confidence {
                continue;
            }
            if let Some(stage) = f.stage {
                let evidence = f
                    .contributions
                    .iter()
                    .filter_map(|i| a.contributions.get(*i))
                    .map(Contribution::label)
                    .collect();
                st.stages.update(
                    &f.key,
                    f.vuln.as_deref(),
                    stage,
                    f.confidence,
                    evidence,
                    cur,
                    limits,
                );
            }
        }
        a.session_furthest_stage = st.stages.furthest;
        a
    }

    /// Matches units, advances sequences and records tool hits. Returns the observation's
    /// position, the signatures matched (with sequence evidence for multi-step ones) and what
    /// kept the request parameters from being read in full.
    fn observe(
        &self,
        obs: &Observation,
        st: &mut SessionState,
    ) -> (Hit, Vec<RuleOutcome>, Problems) {
        let limits = &self.cfg.limits;
        st.sync_generation(self.generation);
        let cur = st.begin(obs.ts_ms, limits);
        // Read once, whether or not a rule asks: what cannot be read is itself reported.
        let parsed = obs
            .http
            .as_ref()
            .map(|h| field::params(h, limits, self.matcher.param_names()));
        let problems = parsed.as_ref().map(|p| p.problems).unwrap_or_default();
        let units = self.matcher.matched_units(obs, limits, parsed);
        let mut per_rule: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for u in units {
            if let Some(unit) = self.matcher.units.get(u as usize) {
                per_rule
                    .entry(unit.rule)
                    .or_default()
                    .push(usize::from(unit.step));
            }
        }
        let mut matched = Vec::new();
        for (rule_no, steps) in per_rule {
            let Some(rule) = self.matcher.rules.get(rule_no as usize) else {
                continue;
            };
            let hit: Option<Option<Vec<StepEvidence>>> = match &rule.body {
                RuleBody::Single => Some(None),
                RuleBody::Sequence {
                    ordered,
                    within_ms,
                    units,
                    step_names,
                } => st
                    .record_sequence(
                        rule_no,
                        units.len(),
                        &steps,
                        *ordered,
                        *within_ms,
                        cur,
                        limits,
                    )
                    .map(|chosen| {
                        Some(
                            chosen
                                .iter()
                                .zip(step_names)
                                .map(|(h, name)| StepEvidence {
                                    step: name.clone(),
                                    observation_index: h.index,
                                    ts_ms: h.ts,
                                })
                                .collect(),
                        )
                    }),
                RuleBody::Timing(_) => None,
            };
            let Some(evidence) = hit else {
                continue;
            };
            match rule.owner {
                Owner::Signature(s) => matched.push((s, evidence)),
                Owner::ToolIndicator { tool, indicator } => {
                    st.record_tool_hit(tool, indicator, cur, limits);
                }
            }
        }
        if !self.timing_rules.is_empty()
            && let Some(stats) = timing_stats(&st.timestamps)
        {
            for (tool, indicator, spec) in &self.timing_rules {
                let ok = stats.observations >= spec.min_observations
                    && spec.median_interval_ms.is_none_or(|[lo, hi]| {
                        stats.median_interval_ms >= lo as f64
                            && stats.median_interval_ms <= hi as f64
                    })
                    && spec.max_cv.is_none_or(|m| stats.cv <= m)
                    && spec.min_cv.is_none_or(|m| stats.cv >= m);
                if ok {
                    st.record_tool_hit(*tool, *indicator, cur, limits);
                }
            }
        }
        (cur, matched, problems)
    }

    /// Tools for the session so far: tool-library indicators plus tools named by
    /// contributions. Adds one `tool_library` contribution per identified tool.
    fn tools_for(
        &self,
        st: &SessionState,
        contributions: &mut Vec<Contribution>,
    ) -> Vec<ToolAttribution> {
        let mut by_tool: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (tool, indicator) in st.tool_hits.keys() {
            by_tool.entry(*tool).or_default().push(*indicator);
        }
        // (id, name, kind, [(kind, confidence)], evidence)
        type Acc = (
            String,
            Option<String>,
            Option<String>,
            Vec<(SourceKind, f64)>,
            Vec<String>,
        );
        let mut acc: Vec<Acc> = Vec::new();
        for (tool, inds) in by_tool {
            let Some(t) = self.library.tools.get(tool as usize) else {
                continue;
            };
            let spec = &t.spec;
            let required_ok = spec
                .indicators
                .iter()
                .enumerate()
                .filter(|(_, i)| i.required)
                .all(|(n, _)| inds.contains(&u32::try_from(n).unwrap_or(u32::MAX)));
            if !required_ok {
                continue;
            }
            let mut miss = 1.0;
            let mut names = Vec::new();
            for i in &inds {
                if let Some(ind) = spec.indicators.get(*i as usize) {
                    miss *= 1.0 - ind.weight.clamp(0.0, 1.0);
                    names.push(ind.id.clone());
                }
            }
            let conf = (1.0 - miss).clamp(0.0, 1.0);
            let min = spec.min_confidence.unwrap_or(self.cfg.tool_min_confidence);
            if conf < min {
                continue;
            }
            let mut c = Contribution::new(SourceKind::ToolLibrary, &spec.id, conf);
            c.title = Some(spec.name.clone());
            c.tool = Some(spec.id.clone());
            c.references.clone_from(&spec.references);
            c.evidence.push(format!(
                "tool indicators matched in session: {}",
                names.join(", ")
            ));
            contributions.push(c);
            acc.push((
                spec.id.clone(),
                Some(spec.name.clone()),
                spec.kind.clone(),
                vec![(SourceKind::ToolLibrary, conf)],
                names,
            ));
        }
        for c in contributions.iter() {
            if c.source == SourceKind::ToolLibrary {
                continue;
            }
            let Some(tool) = &c.tool else {
                continue;
            };
            let label = c.label();
            match acc.iter_mut().find(|a| a.0 == *tool) {
                Some(a) => {
                    a.3.push((c.source, c.confidence));
                    a.4.push(label);
                }
                None => acc.push((
                    tool.clone(),
                    None,
                    None,
                    vec![(c.source, c.confidence)],
                    vec![label],
                )),
            }
        }
        let cap = self.cfg.combine.max_uncertain_confidence;
        let mut out: Vec<ToolAttribution> = acc
            .into_iter()
            .map(|(id, name, kind, confs, evidence)| ToolAttribution {
                id,
                name,
                kind,
                confidence: combine_kinds(&confs, cap),
                evidence,
            })
            .collect();
        out.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }
}

/// Identifiers of tool `tool`'s indicator `indicator`.
fn indicator_ids(library: &Library, tool: u32, indicator: u32) -> Option<(&str, &str)> {
    let t = library.tools.get(tool as usize)?;
    let i = t.spec.indicators.get(indicator as usize)?;
    Some((t.spec.id.as_str(), i.id.as_str()))
}
