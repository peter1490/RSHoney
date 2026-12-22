//! `stages.attribute`: configuration, file loading and validation at registration.
//!
//! Everything recognisable (signatures, tool profiles, scanner templates, classifier lists and
//! thresholds, known actors, finding severities) comes from files or this section; nothing of
//! it is a constant of the stage (rule R1).

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use rsh_attrib::{
    Attributor, AttributorConfig, Classifier, ClassifierConfig, Library, TemplateConfig,
    TemplateIndex, TemplateIndexBuilder,
};
use rsh_core::Severity;
use rsh_core::ids::ActorId;
use serde::{Deserialize, Serialize};

use super::NAME;
use crate::error::WorkerError;

/// Largest classifier or actors file read, in bytes.
const MAX_SIDE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The `stages.attribute` section.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AttributeConfig {
    /// Signature and tool files, or directories of them (rsh-attrib format, `SIGNATURES.md`).
    pub rules: Vec<PathBuf>,
    /// Directories of community-format scanner templates, indexed in reverse.
    pub templates: Vec<PathBuf>,
    /// Settings of the scanner-template reader.
    pub template_reader: TemplateConfig,
    /// Attributor settings: limits, confidence arithmetic, IDS mapping, thresholds.
    pub attributor: AttributorConfig,
    /// YAML file with the source classifier's lists and thresholds (`ClassifierConfig`).
    pub classifier_file: Option<PathBuf>,
    /// YAML file of known actors (`version: 1`, `actors: [{id, confidence, cidrs}]`).
    pub actors_file: Option<PathBuf>,
    /// Which findings are emitted.
    pub findings: FindingsConfig,
    /// Lane state caps and windows.
    pub state: StateConfig,
    /// Organisation-specific terms (brand and product code names, internal host names),
    /// found case-insensitively in what a client sent: evidence of prior knowledge. Added to
    /// the classifier file's `features.org_terms`.
    pub org_terms: Vec<String>,
    /// Organisation domains, matched like terms. Added to `features.org_domains`.
    pub org_domains: Vec<String>,
    /// User names of the organisation (without `DOMAIN\` or `@domain`). Added to
    /// `features.org_usernames`.
    pub org_usernames: Vec<String>,
    /// Decoy identifiers that are branded (besides decoys whose exposure class is
    /// `external_branded`). Added to `features.branded_decoys`.
    pub branded_decoys: Vec<String>,
    /// Persona identifiers that are branded. Added to `features.branded_personas`.
    pub branded_personas: Vec<String>,
}

/// Findings policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FindingsConfig {
    /// Smallest attribution confidence that raises a finding.
    pub min_confidence: f64,
    /// Most findings raised by one event.
    pub max_per_event: usize,
    /// Publish findings on the live feed as well as storing them.
    pub publish: bool,
    /// A finding when a session's furthest stage advances.
    pub stage_advanced: bool,
    /// A finding when a tool is first identified in a session.
    pub tool_identified: bool,
    /// A finding when a source's class changes.
    pub source_classified: bool,
    /// Severity per exploit stage.
    pub severity: SeverityMap,
}

impl Default for FindingsConfig {
    fn default() -> Self {
        Self {
            min_confidence: 0.5,
            max_per_event: 8,
            publish: true,
            stage_advanced: true,
            tool_identified: true,
            source_classified: true,
            severity: SeverityMap::default(),
        }
    }
}

/// Severity hint of a finding by the exploit stage it reached.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SeverityMap {
    /// No stage (tool or rule without a stage, source class).
    pub none: Severity,
    /// `check`.
    pub check: Severity,
    /// `trigger`.
    pub trigger: Severity,
    /// `payload_delivery`.
    pub payload_delivery: Severity,
    /// `execution`.
    pub execution: Severity,
    /// `interactive`.
    pub interactive: Severity,
}

impl Default for SeverityMap {
    fn default() -> Self {
        Self {
            none: Severity::Informational,
            check: Severity::Low,
            trigger: Severity::Medium,
            payload_delivery: Severity::High,
            execution: Severity::High,
            interactive: Severity::Critical,
        }
    }
}

impl SeverityMap {
    /// The severity of `stage`.
    pub fn of(&self, stage: Option<rsh_attrib::Stage>) -> Severity {
        use rsh_attrib::Stage as S;
        match stage {
            None => self.none,
            Some(S::Check) => self.check,
            Some(S::Trigger) => self.trigger,
            Some(S::PayloadDelivery) => self.payload_delivery,
            Some(S::Execution) => self.execution,
            Some(S::Interactive) => self.interactive,
        }
    }
}

/// What a lane keeps, and for how long.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StateConfig {
    /// Sessions tracked per lane; beyond, the least recently active is dropped.
    pub max_sessions: usize,
    /// Sources tracked per lane; beyond, the least recently active is dropped.
    pub max_sources: usize,
    /// A session idle this long (event time) is dropped.
    pub session_idle_secs: u64,
    /// A source idle this long (event time) is dropped.
    pub source_idle_secs: u64,
    /// Finding keys remembered per session (to raise each detection once).
    pub max_reported_per_session: usize,
    /// Entries per distinct-value set of a source (decoys, behaviours, exploits).
    pub max_set: usize,
    /// User agents remembered per source.
    pub max_user_agents: usize,
    /// Characters kept per remembered user agent.
    pub max_user_agent_chars: usize,
    /// Classifier feature trackers per lane (one per session, or per source address for
    /// events without a session); beyond, the least recently updated is dropped.
    pub max_feature_trackers: usize,
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            max_sessions: 20_000,
            max_sources: 20_000,
            session_idle_secs: 1800,
            source_idle_secs: 3600,
            max_reported_per_session: 64,
            max_set: 64,
            max_user_agents: 8,
            max_user_agent_chars: 256,
            max_feature_trackers: 20_000,
        }
    }
}

/// One known actor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorSpec {
    /// Actor identifier (`act_…`).
    pub id: String,
    /// Confidence of the attribution of a matching source to this actor, in [0, 1].
    pub confidence: f64,
    /// Networks or addresses of the actor.
    pub cidrs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorsFile {
    version: u32,
    #[serde(default)]
    actors: Vec<ActorSpec>,
}

/// Known actors, by network. A source in several networks gets the most specific one.
#[derive(Clone, Debug, Default)]
pub struct ActorDirectory {
    nets: Vec<(IpNet, usize)>,
    actors: Vec<(String, f64)>,
}

impl ActorDirectory {
    /// Builds and validates a directory.
    pub fn new(specs: &[ActorSpec]) -> Result<Self, String> {
        let mut d = ActorDirectory::default();
        for (i, a) in specs.iter().enumerate() {
            a.id.parse::<ActorId>()
                .map_err(|e| format!("actors[{i}].id: {e}"))?;
            if !(a.confidence.is_finite() && (0.0..=1.0).contains(&a.confidence)) {
                return Err(format!("actors[{i}].confidence must be in [0, 1]"));
            }
            for (j, c) in a.cidrs.iter().enumerate() {
                let c = c.trim();
                let net = match c.parse::<IpNet>() {
                    Ok(n) => n,
                    Err(_) => c
                        .parse::<IpAddr>()
                        .map(IpNet::from)
                        .map_err(|_| format!("actors[{i}].cidrs[{j}]: not a network"))?,
                };
                d.nets.push((net.trunc(), d.actors.len()));
            }
            d.actors.push((a.id.clone(), a.confidence));
        }
        // Most specific first; ties keep file order (stable sort).
        d.nets
            .sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix_len()));
        Ok(d)
    }

    /// The actor of `ip`, with its confidence.
    pub fn actor_of(&self, ip: IpAddr) -> Option<(String, f64)> {
        let ip = ip.to_canonical();
        self.nets
            .iter()
            .find(|(n, _)| n.contains(&ip))
            .and_then(|(_, i)| self.actors.get(*i).cloned())
    }

    /// Number of actors.
    pub fn len(&self) -> usize {
        self.actors.len()
    }
}

/// An actor lookup an embedder hands in through `Services` (for example the clustering
/// store): source address (canonical text) → `(actor id, confidence)`. It is called on every
/// event, so it must answer from memory. Results that are not valid actor identifiers or
/// confidences are ignored.
pub type ActorLookup = Arc<dyn Fn(&str) -> Option<(String, f64)> + Send + Sync>;

/// Everything the lanes share.
pub struct Prepared {
    /// The section.
    pub cfg: AttributeConfig,
    /// Compiled signatures, tools and templates; `None` when no rule was configured.
    pub attributor: Option<Arc<Attributor>>,
    /// The source classifier; `None` without `classifier_file`.
    pub classifier: Option<Arc<Classifier>>,
    /// Known actors from `actors_file`.
    pub actors: Option<ActorDirectory>,
    /// Actor lookup from `Services`.
    pub lookup: Option<ActorLookup>,
}

impl Prepared {
    /// Whether the stage has anything to do.
    pub fn is_active(&self) -> bool {
        self.attributor.is_some()
            || self.classifier.is_some()
            || self.actors.is_some()
            || self.lookup.is_some()
    }
}

fn setup_err(msg: impl Into<String>) -> WorkerError {
    WorkerError::setup(NAME, msg)
}

fn read_bounded(path: &Path, max: u64, what: &str) -> Result<String, WorkerError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| setup_err(format!("{what} {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(setup_err(format!("{what} {}: not a file", path.display())));
    }
    if meta.len() > max {
        return Err(setup_err(format!(
            "{what} {}: {} bytes, the limit is {max}",
            path.display(),
            meta.len()
        )));
    }
    std::fs::read_to_string(path).map_err(|e| setup_err(format!("{what} {}: {e}", path.display())))
}

/// Checks the numeric settings of the section.
pub fn validate(cfg: &AttributeConfig) -> Result<(), WorkerError> {
    let unit = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
    let f = &cfg.findings;
    if !unit(f.min_confidence) {
        return Err(setup_err("findings.min_confidence must be in [0, 1]"));
    }
    if f.max_per_event > 1024 {
        return Err(setup_err("findings.max_per_event must be at most 1024"));
    }
    let s = &cfg.state;
    if s.max_sessions == 0 || s.max_sessions > 10_000_000 {
        return Err(setup_err("state.max_sessions must be in 1..=10000000"));
    }
    if s.max_sources == 0 || s.max_sources > 10_000_000 {
        return Err(setup_err("state.max_sources must be in 1..=10000000"));
    }
    if s.session_idle_secs == 0 || s.source_idle_secs == 0 {
        return Err(setup_err("state idle windows must be > 0"));
    }
    if s.max_reported_per_session > 65_536 || s.max_set > 65_536 || s.max_user_agents > 1024 {
        return Err(setup_err("state per-entry caps too high"));
    }
    if s.max_user_agent_chars > 8192 {
        return Err(setup_err("state.max_user_agent_chars must be at most 8192"));
    }
    if s.max_feature_trackers == 0 || s.max_feature_trackers > 10_000_000 {
        return Err(setup_err(
            "state.max_feature_trackers must be in 1..=10000000",
        ));
    }
    let lists = [
        ("org_terms", &cfg.org_terms),
        ("org_domains", &cfg.org_domains),
        ("org_usernames", &cfg.org_usernames),
        ("branded_decoys", &cfg.branded_decoys),
        ("branded_personas", &cfg.branded_personas),
    ];
    for (name, l) in lists {
        if l.len() > 100_000 || l.iter().any(|v| v.len() > 1024) {
            return Err(setup_err(format!(
                "{name}: at most 100000 values of at most 1024 bytes"
            )));
        }
    }
    let a = &cfg.attributor;
    if !unit(a.tool_min_confidence) || !unit(a.stage_min_confidence) {
        return Err(setup_err(
            "attributor confidences must be in [0, 1] (tool_min_confidence, stage_min_confidence)",
        ));
    }
    let c = &a.combine;
    if !unit(c.max_uncertain_confidence)
        || !unit(c.min_report_confidence)
        || !unit(c.pack_route_confidence)
    {
        return Err(setup_err(
            "attributor.combine confidences must be in [0, 1]",
        ));
    }
    Ok(())
}

/// Adds the section's organisation lists to the classifier's feature settings (each value
/// once, trimmed, empty values ignored).
fn organisation_lists(cfg: &AttributeConfig, f: &mut rsh_attrib::FeatureConfig) {
    let merge = |into: &mut Vec<String>, from: &[String]| {
        for v in from {
            let v = v.trim();
            if !v.is_empty() && !into.iter().any(|x| x == v) {
                into.push(v.to_owned());
            }
        }
    };
    merge(&mut f.org_terms, &cfg.org_terms);
    merge(&mut f.org_domains, &cfg.org_domains);
    merge(&mut f.org_usernames, &cfg.org_usernames);
    merge(&mut f.branded_decoys, &cfg.branded_decoys);
    merge(&mut f.branded_personas, &cfg.branded_personas);
}

/// Loads every file the section names and compiles what can be compiled.
pub fn prepare(cfg: AttributeConfig, lookup: Option<ActorLookup>) -> Result<Prepared, WorkerError> {
    validate(&cfg)?;
    let limits = cfg.attributor.limits.clone();
    let attributor = if cfg.rules.is_empty() && cfg.templates.is_empty() {
        None
    } else {
        let mut lib = Library::new();
        for p in &cfg.rules {
            if p.is_dir() {
                lib.add_dir(p, &limits)
                    .map_err(|e| setup_err(format!("rules: {e}")))?;
            } else {
                let max = u64::try_from(limits.max_rule_file_bytes).unwrap_or(u64::MAX);
                let text = read_bounded(p, max, "rules file")?;
                lib.add_yaml(&p.display().to_string(), &text, &limits)
                    .map_err(|e| setup_err(format!("rules: {e}")))?;
            }
        }
        let templates = if cfg.templates.is_empty() {
            TemplateIndex::default()
        } else {
            let mut b = TemplateIndexBuilder::new(cfg.template_reader.clone(), limits.clone());
            for d in &cfg.templates {
                b.add_dir(d)
                    .map_err(|e| setup_err(format!("templates {}: {e}", d.display())))?;
            }
            let (index, report) = b.build();
            if !report.skipped.is_empty() {
                tracing::info!(
                    stage = NAME,
                    skipped = report.skipped.len(),
                    "scanner templates skipped (unsupported shapes)"
                );
            }
            index
        };
        let a = Attributor::new(lib, templates, cfg.attributor.clone())
            .map_err(|e| setup_err(format!("rules: {e}")))?;
        let st = a.stats();
        tracing::info!(
            stage = NAME,
            signatures = st.signatures,
            tools = st.tools,
            templates = st.templates,
            "attribution rules loaded"
        );
        Some(Arc::new(a))
    };
    let classifier = match &cfg.classifier_file {
        None => None,
        Some(p) => {
            let text = read_bounded(p, MAX_SIDE_FILE_BYTES, "classifier_file")?;
            let mut cc: ClassifierConfig = serde_yaml_ng::from_str(&text)
                .map_err(|e| setup_err(format!("classifier_file {}: {e}", p.display())))?;
            organisation_lists(&cfg, &mut cc.features);
            let c = Classifier::new(cc)
                .map_err(|e| setup_err(format!("classifier_file {}: {e}", p.display())))?;
            Some(Arc::new(c))
        }
    };
    let org_lists = [
        &cfg.org_terms,
        &cfg.org_domains,
        &cfg.org_usernames,
        &cfg.branded_decoys,
        &cfg.branded_personas,
    ];
    if cfg.classifier_file.is_none() && org_lists.iter().any(|l| !l.is_empty()) {
        tracing::warn!(
            stage = NAME,
            "org_* and branded_* lists are set but no classifier_file: they are not used"
        );
    }
    let actors = match &cfg.actors_file {
        None => None,
        Some(p) => {
            let text = read_bounded(p, MAX_SIDE_FILE_BYTES, "actors_file")?;
            let f: ActorsFile = serde_yaml_ng::from_str(&text)
                .map_err(|e| setup_err(format!("actors_file {}: {e}", p.display())))?;
            if f.version != 1 {
                return Err(setup_err(format!(
                    "actors_file {}: unsupported version {}, this stage reads version 1",
                    p.display(),
                    f.version
                )));
            }
            let d = ActorDirectory::new(&f.actors)
                .map_err(|e| setup_err(format!("actors_file {}: {e}", p.display())))?;
            tracing::info!(stage = NAME, actors = d.len(), "known actors loaded");
            Some(d)
        }
    };
    Ok(Prepared {
        cfg,
        attributor,
        classifier,
        actors,
        lookup,
    })
}
