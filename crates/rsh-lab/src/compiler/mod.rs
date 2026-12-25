//! Profile compiler (docs/03 §4.4): classified captures → an `rsh-profile` bundle.
//!
//! Every response byte of the bundle traces to a capture (provenance sidecar), every variable
//! field maps to a runtime generator or the compile fails naming the field and the probe, and
//! every compile replays the reference runs through the real runtime and the differ before it
//! returns (self-check). [`build`] repeats that replay over TCP through the real HTTP engine.

pub mod build;
mod canonical;
pub mod config;
pub mod counted;
pub mod coverage;
pub mod derive;
mod discriminate;
pub mod drift;
pub mod emit;
mod forms;
pub mod general;
pub mod generate;
mod head;
mod hosts;
mod instances;
mod interim;
pub mod ir;
pub mod learn;
pub mod persona;
pub mod plan;
pub mod policy;
pub mod predict;
pub mod provenance;
mod repeats;
pub mod request;
mod surface;
pub mod timefmt;
mod validators;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use indexmap::IndexMap;
use rsh_base::Env;
use rsh_profile::spec::{
    ActionSpec, BeforeBodySpec, ConditionSpec, DistributionSpec, EventSpec, FidelityGateSpec,
    FlowScopeSpec, FlowSpec, FlowStateSpec, FlowVarSpec, InterimFileSpec, InterimSpec, LatencySpec,
    LimitsSpec, MatchSpec, MissSpec, PROFILE_FORMAT, ProductSpec, ProfileSpec, RouteFileSpec,
    RouteSpec, SetActionSpec, SourceSpec, SurfaceSpec, TransitionSpec, TransportSpec, VariableSpec,
};
use rsh_profile::{
    Bundle, ByteLit, DecoyConfig, LoadOptions, MemoryStateStore, Runtime, RuntimeDeps,
    TemplateSource, build_manifest, manifest_yaml,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::analysis::model::Analysis;
use crate::capture::view::Captures;
use crate::differ::{DiffOptions, DiffReport, diff};
use crate::error::LabError;
use crate::target::TargetDef;
use crate::util::sha256_hex;

pub use config::CompilerConfig;
use emit::BlobOut;
use persona::{Facts, LeftoverHit, RequiredFact};
pub use plan::ProbeError;
use plan::{Cand, KeyPlan, ProbeIr, SESSION_FLOW};
use predict::{ClockEnv, Layout};
use provenance::{BlobProvenance, BlobSpan, Provenance, RouteProvenance, RunRef, WireSpan};

/// Schema of the compile report.
pub const COMPILE_SCHEMA: &str = "rsh-lab/compile@1";
/// Directory of the sidecar inside a bundle (ignored by the runtime).
pub const SIDECAR_DIR: &str = ".lab";

/// One corpus: its analysis and the reference captures it was computed from.
#[derive(Clone, Debug)]
pub struct Source {
    pub analysis: Analysis,
    pub captures: Captures,
    /// Where the analysis was read from (recorded in `sources.json`).
    pub analysis_path: Option<PathBuf>,
    pub capture_dirs: Vec<PathBuf>,
}

impl Source {
    /// Loads an analysis file and its capture directories.
    pub fn load(analysis: &Path, captures: &[PathBuf]) -> Result<Self, LabError> {
        let text = std::fs::read_to_string(analysis).map_err(|e| LabError::io(analysis, e))?;
        let an: Analysis = serde_json::from_str(&text)?;
        let caps = Captures::load(captures)?;
        Ok(Source {
            analysis: an,
            captures: caps,
            analysis_path: Some(analysis.to_path_buf()),
            capture_dirs: captures.to_vec(),
        })
    }
}

/// Compiler errors.
#[derive(Debug, Error)]
pub enum CompileError {
    #[error(transparent)]
    Lab(#[from] LabError),
    /// Probes that cannot be compiled, each with the field and the reason.
    #[error("{} compile error(s):\n{}", .0.len(), list(.0))]
    Probes(Vec<ProbeError>),
    /// `rsh-profile` refuses the bundle (a compiler bug).
    #[error("the runtime refuses the compiled bundle:\n{0}")]
    Bundle(String),
    #[error("provenance does not cover the bundle:\n{}", .0.join("\n"))]
    Provenance(Vec<String>),
    #[error("reference-specific literals survive in compiled responses:\n{}", .0.iter().map(|h| format!("{} @{}: {}", h.file, h.offset, h.what)).collect::<Vec<_>>().join("\n"))]
    Leftover(Vec<LeftoverHit>),
    /// The compiled bundle does not reproduce the reference (self-check).
    #[error("the compiled bundle does not reproduce the reference:\n{}", .0.join("\n"))]
    SelfCheck(Vec<String>),
    #[error("{0}")]
    Invalid(String),
}

fn list<T: std::fmt::Display>(v: &[T]) -> String {
    v.iter()
        .map(|e| format!("  {e}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Per-probe outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub set: String,
    pub probe: String,
    /// `exact`, `parametric`, `class`, `failed` or `skipped`.
    pub tier: String,
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// A stateful flow compiled from evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowReport {
    pub kind: String,
    pub detail: String,
}

/// The compile report (`.lab/compile.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompileReport {
    pub schema: String,
    pub profile: String,
    pub digest: String,
    pub routes: usize,
    pub probes: Vec<ProbeReport>,
    pub proposals: Vec<general::ProposalReport>,
    pub flows: Vec<FlowReport>,
    /// Sequences that look stateful but that the evidence does not prove.
    pub unproven: Vec<String>,
    pub required_facts: Vec<RequiredFact>,
    pub warnings: Vec<String>,
    pub errors: Vec<ProbeError>,
    /// Runtime forms rsh-profile or rsh-http do not offer yet, with the probes each would let
    /// compile (from the errors marked [`generate::NEEDS_MARKER`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_needs: Vec<RuntimeNeed>,
    /// Forms derived from captured changes, and what holding captures out shows about them.
    #[serde(default)]
    pub derivation: derive::DerivationReport,
}

/// A runtime form the compile needed and the runtime lacks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNeed {
    pub form: String,
    /// `<set>/<probe>`, sorted.
    pub probes: Vec<String>,
}

/// Aggregates the runtime forms named by compile errors.
pub fn runtime_needs(errors: &[ProbeError]) -> Vec<RuntimeNeed> {
    let mut by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for e in errors {
        if let Some(form) = generate::runtime_need(&e.message) {
            by.entry(form.to_owned())
                .or_default()
                .insert(format!("{}/{}", e.set, e.probe));
        }
    }
    by.into_iter()
        .map(|(form, probes)| RuntimeNeed {
            form,
            probes: probes.into_iter().collect(),
        })
        .collect()
}

/// A compiled bundle in memory.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// Bundle files, `manifest.yaml` included.
    pub files: BTreeMap<String, Bytes>,
    /// Sidecar files, paths relative to the bundle root (under `.lab/`).
    pub sidecar: BTreeMap<String, Vec<u8>>,
    pub provenance: Provenance,
    pub report: CompileReport,
    /// Illustrative persona (the reference's own values), nested JSON.
    pub persona: serde_json::Value,
    /// Response layout per source, for replays.
    pub layouts: Vec<Layout>,
    pub routes: Vec<RouteSpec>,
}

/// A route with the corpus requests it answers.
#[derive(Clone, Debug)]
pub(crate) struct RouteOut {
    pub spec: RouteSpec,
    /// (probe index, exchange).
    pub members: Vec<(usize, usize)>,
    /// Candidate the route was emitted from.
    pub cand: usize,
    pub tier: String,
    pub key: String,
    /// Everything that makes the route but its latency class: routes equal on this and
    /// answered at different speeds are kept apart while request features can tell them apart.
    pub answer_sig: String,
}

/// The latency class a route answering `answer` takes for a member of class `latency`: classes
/// merged because no request feature separates them resolve to one of them. `alias` maps
/// `"{answer}\n{class}"` to the class it was merged into; it has no cycle (a class is only ever
/// merged into a class that is not merged itself), and the walk is bounded by its size anyway.
fn merged_latency(alias: &HashMap<String, String>, answer: &str, latency: &str) -> String {
    let mut cur = latency.to_owned();
    for _ in 0..=alias.len() {
        match alias.get(&format!("{answer}\n{cur}")) {
            Some(next) if *next != cur => cur.clone_from(next),
            _ => break,
        }
    }
    cur
}

fn ident(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if !out
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        out.insert(0, 'r');
    }
    out.truncate(128);
    out
}

/// Adds the persona facts `cond` compares with.
fn condition_facts(cond: Option<&rsh_profile::spec::ConditionSpec>, out: &mut BTreeSet<String>) {
    use rsh_profile::spec::ConditionSpec;
    match cond {
        Some(ConditionSpec::All(v) | ConditionSpec::Any(v)) => {
            for c in v {
                condition_facts(Some(c), out);
            }
        }
        Some(ConditionSpec::Not(c)) => condition_facts(Some(c), out),
        Some(ConditionSpec::Field(f)) => out.extend(f.fact.iter().cloned()),
        _ => {}
    }
}

/// A flow name (state, event): `[A-Za-z_][A-Za-z0-9_-]*`, at most 128 bytes, no dots.
pub(crate) fn flow_name(prefix: &str, id: &str) -> String {
    let mut out = String::from(prefix);
    out.extend(id.chars().map(|c| {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            c
        } else {
            '-'
        }
    }));
    out.truncate(128);
    out
}

fn yaml<T: Serialize>(v: &T) -> String {
    rsh_profile::spec::to_yaml(v).unwrap_or_default()
}

/// Largest route file written: under the 4 MiB the loader reads of one YAML file, with room
/// to spare.
const MAX_ROUTE_FILE: usize = 3 * 1024 * 1024;

/// The route files of a bundle: `routes/compiled.yaml`, or numbered parts of it when it would
/// be larger than `most` bytes. Files load in path order, so the routes keep their order.
fn route_files(routes: &[RouteSpec], most: usize) -> Result<Vec<(String, String)>, CompileError> {
    let written = |routes: &[RouteSpec]| {
        let file = RouteFileSpec {
            routes: routes.to_vec(),
        };
        rsh_profile::spec::to_yaml(&file).map_err(CompileError::Bundle)
    };
    if routes.is_empty() {
        return Ok(Vec::new());
    }
    let whole = written(routes)?;
    if whole.len() <= most {
        return Ok(vec![("routes/compiled.yaml".into(), whole)]);
    }
    let mut parts: Vec<String> = Vec::new();
    let mut from = 0usize;
    let mut size = 0usize;
    for (i, route) in routes.iter().enumerate() {
        let next = written(std::slice::from_ref(route))?.len();
        if size > 0 && size.saturating_add(next) > most {
            parts.push(written(routes.get(from..i).unwrap_or_default())?);
            from = i;
            size = 0;
        }
        size = size.saturating_add(next);
    }
    parts.push(written(routes.get(from..).unwrap_or_default())?);
    Ok(parts
        .into_iter()
        .enumerate()
        .map(|(n, text)| {
            (
                format!("routes/compiled-{:03}.yaml", n.saturating_add(1)),
                text,
            )
        })
        .collect())
}

/// Everything needed to assemble a bundle.
#[derive(Clone, Debug)]
pub(crate) struct Assembly {
    pub profile: ProfileSpec,
    pub routes: Vec<RouteSpec>,
    pub flows: Vec<FlowSpec>,
    pub blobs: BTreeMap<String, Vec<u8>>,
    pub coverage: Option<serde_json::Value>,
    /// The reference does not answer every `Expect: 100-continue` alike: each route says for
    /// itself, and the engine has no policy of its own.
    pub per_route_interim: bool,
    /// Route id → what precedes its answers. An entry of a route no longer there is not written.
    pub interim: BTreeMap<String, InterimSpec>,
}

impl Assembly {
    /// Bundle files with the manifest.
    pub fn files(&self) -> Result<BTreeMap<String, Bytes>, CompileError> {
        let mut files: BTreeMap<String, Bytes> = BTreeMap::new();
        let profile = rsh_profile::spec::to_yaml(&self.profile).map_err(CompileError::Bundle)?;
        files.insert("profile.yaml".into(), Bytes::from(profile));
        for (name, text) in route_files(&self.routes, MAX_ROUTE_FILE)? {
            files.insert(name, Bytes::from(text));
        }
        let interim: Vec<InterimSpec> = self
            .interim
            .iter()
            .filter(|(id, _)| self.routes.iter().any(|r| &r.id == *id))
            .map(|(_, i)| i.clone())
            .collect();
        if !interim.is_empty() {
            let file = InterimFileSpec { interim };
            let text = rsh_profile::spec::to_yaml(&file).map_err(CompileError::Bundle)?;
            files.insert("interim/compiled.yaml".into(), Bytes::from(text));
        }
        for f in &self.flows {
            let text = rsh_profile::spec::to_yaml(f).map_err(CompileError::Bundle)?;
            files.insert(format!("flows/{}.yaml", f.id), Bytes::from(text));
        }
        for (sha, b) in &self.blobs {
            files.insert(format!("blobs/{sha}"), Bytes::from(b.clone()));
        }
        if let Some(c) = &self.coverage {
            let text =
                serde_yaml_ng::to_string(c).map_err(|e| CompileError::Bundle(e.to_string()))?;
            files.insert("coverage.yaml".into(), Bytes::from(text));
        }
        let manifest = build_manifest(&files);
        files.insert(
            "manifest.yaml".into(),
            Bytes::from(manifest_yaml(&manifest)),
        );
        Ok(files)
    }

    /// Loads the bundle with the real loader.
    pub fn bundle(&self) -> Result<(Bundle, BTreeMap<String, Bytes>), CompileError> {
        let files = self.files()?;
        let b = Bundle::from_files(files.clone(), &LoadOptions::default())
            .map_err(|e| CompileError::Bundle(e.to_string()))?;
        Ok((b, files))
    }
}

/// A runtime over `bundle` for lab replays.
pub fn lab_runtime(
    bundle: Arc<Bundle>,
    facts: serde_json::Value,
    env: Arc<dyn Env>,
) -> Result<Runtime, CompileError> {
    let store = Arc::new(MemoryStateStore::new(env.clone(), 100_000));
    Runtime::new(
        bundle,
        DecoyConfig {
            decoy_id: "rsh-lab".into(),
            facts,
            enabled_packs: Vec::new(),
            state_ttls: Default::default(),
        },
        // A replica in the lab stands in for the captured instance.
        RuntimeDeps::new(env, store).with_reference_values(),
    )
    .map_err(|e| CompileError::Bundle(format!("instantiation: {e}")))
}

/// The candidate target of replays: the reference definition, its facts overridden by the
/// persona's. A fact the persona does not hold keeps the reference's value: a probe may send it
/// (`{{fact.users.emails.0}}`) although no route reads it.
pub fn candidate_target(
    reference: &TargetDef,
    persona: &serde_json::Value,
    variant: &str,
) -> TargetDef {
    let mut t = reference.clone();
    t.variant = variant.to_owned();
    t.facts.extend(persona::flatten(persona));
    t
}

/// Replays every compiled probe of every source through the runtime and diffs.
pub(crate) async fn replay_all(
    assembly: &Assembly,
    facts: &serde_json::Value,
    sources: &[Source],
    layouts: &[Layout],
    probes: Option<&[HashSet<String>]>,
    env: Arc<dyn Env>,
) -> Result<Vec<DiffReport>, CompileError> {
    let (bundle, _) = assembly.bundle()?;
    let policy = crate::replica::policy_of(&bundle).map_err(CompileError::Invalid)?;
    let clock = Arc::new(ClockEnv::new(env));
    let rt = lab_runtime(Arc::new(bundle), facts.clone(), clock.clone())?;
    let mut out = Vec::new();
    for (i, (s, layout)) in sources.iter().zip(layouts).enumerate() {
        let Some(m0) = s.captures.meta.first() else {
            continue;
        };
        let target = Arc::new(candidate_target(&m0.target, facts, "predicted"));
        let sel = probes.and_then(|p| p.get(i));
        let pred = predict::predict(&rt, &clock, &s.captures, layout, sel, &target, &policy).await;
        // Predicted answers carry no times of their own, so there is nothing to time.
        let options = DiffOptions {
            timing: false,
            ..DiffOptions::default()
        };
        let mut d = diff(&s.analysis, &pred.captures, &options);
        let keep: HashSet<&String> = match sel {
            Some(sel) => sel.iter().collect(),
            None => layout.keys().collect(),
        };
        d.probes.retain(|p| keep.contains(&p.probe));
        out.push(d);
    }
    Ok(out)
}

/// First differing byte of a failing probe, from the differ's findings.
pub fn first_difference(p: &crate::differ::ProbeDiff) -> String {
    p.findings
        .iter()
        .find(|f| f.message.contains("byte"))
        .or_else(|| p.findings.first())
        .map(|f| {
            format!(
                "{}{}: {} (expected {}, got {})",
                f.segment
                    .as_deref()
                    .map(|s| format!("{s} "))
                    .unwrap_or_default(),
                f.field
                    .as_deref()
                    .map(|s| format!("[{s}]"))
                    .unwrap_or_default(),
                f.message,
                f.expected.as_deref().unwrap_or("-"),
                f.actual.as_deref().unwrap_or("-")
            )
        })
        .unwrap_or_else(|| "no finding".into())
}

fn identity(
    cfg: &CompilerConfig,
    sources: &[Source],
) -> Result<(String, ProductSpec, SourceSpec), CompileError> {
    let first = sources
        .first()
        .and_then(|s| s.captures.meta.first())
        .ok_or_else(|| CompileError::Invalid("no reference capture".into()))?;
    let t = &first.target;
    let from_product = |k: &str| {
        t.product
            .as_ref()
            .and_then(|p| p.get(k))
            .and_then(|v| match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
    };
    let pick = |c: &Option<String>, k: &str| c.clone().or_else(|| from_product(k));
    let p = &cfg.profile;
    let missing: Vec<&str> = [
        ("vendor", pick(&p.vendor, "vendor")),
        ("name", pick(&p.name, "name")),
        ("version", pick(&p.version, "version")),
        ("build", pick(&p.build, "build")),
    ]
    .iter()
    .filter(|(_, v)| v.is_none())
    .map(|(k, _)| *k)
    .collect();
    if !missing.is_empty() {
        return Err(CompileError::Invalid(format!(
            "product identity unknown: set profile.{} in the compiler configuration or product.* in the target definition",
            missing.join(", profile.")
        )));
    }
    let product = ProductSpec {
        vendor: pick(&p.vendor, "vendor").unwrap_or_default(),
        name: pick(&p.name, "name").unwrap_or_default(),
        version: pick(&p.version, "version").unwrap_or_default(),
        build: pick(&p.build, "build").unwrap_or_default(),
        platform: pick(&p.platform, "platform"),
    };
    let captured = p.captured.clone().unwrap_or_else(|| {
        sources
            .iter()
            .flat_map(|s| s.captures.runs.iter())
            .map(|r| r.run.started_at.get(..10).unwrap_or("").to_owned())
            .min()
            .unwrap_or_default()
    });
    let id = ident(&p.id.clone().unwrap_or_else(|| t.ref_id.clone()));
    let source = SourceSpec {
        reference: t.ref_id.clone(),
        captured,
        corpus: sources
            .iter()
            .map(|s| format!("{}@{}", s.analysis.corpus.set, s.analysis.corpus.version))
            .collect(),
        compiler: Some(format!("rsh-lab {}", env!("CARGO_PKG_VERSION"))),
    };
    Ok((id, product, source))
}

/// Latency samples of a probe (µs): the reference's first-byte times as the capture rig saw
/// them (they include the lab's round trip; the replica subtracts its own measured floor).
/// Answers sent only when a timer of the reference expired are not among them.
pub(crate) fn probe_samples(p: &ProbeIr<'_>) -> Vec<u64> {
    p.samples.clone()
}

/// An empirical distribution from samples.
pub(crate) fn distribution(mut v: Vec<u64>) -> Option<DistributionSpec> {
    v.sort_unstable();
    match v.len() {
        0 => None,
        1 => Some(DistributionSpec::FixedUs(v.first().copied().unwrap_or(0))),
        _ => Some(DistributionSpec::QuantilesUs(v)),
    }
}

/// Name of the pooled latency class of several merged classes: `pool.` and the classes in
/// order, or (beyond the length limit) the first class and a digest of the list.
fn pooled_class(classes: &BTreeSet<String>) -> String {
    let joined: Vec<&str> = classes.iter().map(String::as_str).collect();
    let name = format!("pool.{}", joined.join("."));
    if name.len() <= 120 {
        return name;
    }
    let digest = crate::util::sha256_hex(joined.join("\n").as_bytes());
    let first: String = joined
        .first()
        .copied()
        .unwrap_or("c")
        .chars()
        .take(80)
        .collect();
    format!("pool.{first}.{}", digest.get(..16).unwrap_or(&digest))
}

fn latency(
    probes: &[ProbeIr<'_>],
    used: &BTreeSet<String>,
    pools: &BTreeMap<String, BTreeSet<String>>,
) -> LatencySpec {
    let mut samples: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for p in probes {
        let class = plan::latency_class(&p.model.route_class);
        for (name, members) in pools {
            if used.contains(name) && members.contains(&class) {
                samples
                    .entry(name.clone())
                    .or_default()
                    .extend(probe_samples(p));
            }
        }
        if !used.contains(&class) {
            continue;
        }
        samples.entry(class).or_default().extend(probe_samples(p));
    }
    let mut classes = IndexMap::new();
    for (c, v) in samples {
        if let Some(d) = distribution(v) {
            classes.insert(c, d);
        }
    }
    LatencySpec {
        default: None,
        classes,
    }
}

/// How `Expect: 100-continue` is answered, from the probes that send it.
enum InterimEvidence {
    /// No request with the expectation was answered with an interim response.
    None,
    /// Every one was, with the same bytes: the engine's `connection_policy.interim`, restricted
    /// to what the evidence covers (requests that declare a body, when all observed ones did;
    /// the lowest HTTP version observed).
    Policy(serde_json::Value),
    /// The reference differs between requests: each route says for itself.
    PerRoute,
}

fn interim_policy(probes: &[ProbeIr<'_>]) -> InterimEvidence {
    let mut bytes: Option<Vec<Vec<u8>>> = None;
    let mut all_with_body = true;
    let mut min_version: Option<(u8, u8)> = None;
    let mut without = false;
    for p in probes {
        let Some(ex) = p.exchanges.first() else {
            continue;
        };
        for (k, e) in ex.iter().enumerate().take(p.reachable) {
            if !plan::expects_continue(&e.view) {
                continue;
            }
            let got = p.interim.get(k).map_or(&[][..], Vec::as_slice);
            if got.is_empty() {
                // An answer given on the head, before the body, needs no interim response.
                without |= p.early.get(k).copied().flatten().is_none();
                continue;
            }
            match &bytes {
                None => bytes = Some(got.to_vec()),
                Some(b) if b.as_slice() != got => return InterimEvidence::PerRoute,
                Some(_) => {}
            }
            all_with_body &= e.view.body_length > 0
                || e.view.headers.iter().any(|(n, _)| {
                    n.eq_ignore_ascii_case(b"content-length")
                        || n.eq_ignore_ascii_case(b"transfer-encoding")
                });
            let v = &e.view.version;
            if v.len() == 8
                && v.starts_with(b"HTTP/")
                && v[5].is_ascii_digit()
                && v[6] == b'.'
                && v[7].is_ascii_digit()
            {
                let ver = (v[5] - b'0', v[7] - b'0');
                min_version = Some(min_version.map_or(ver, |m| m.min(ver)));
            }
        }
    }
    let Some(bytes) = bytes else {
        return InterimEvidence::None;
    };
    if without {
        return InterimEvidence::PerRoute;
    }
    let policy = rsh_http::InterimPolicy {
        expect_continue: bytes
            .into_iter()
            .map(|b| rsh_http::Interim {
                delay_ms: 0,
                payload: rsh_http::Payload::Raw {
                    segments: vec![rsh_http::Segment::new(b)],
                },
            })
            .collect(),
        only_with_body: all_with_body,
        min_version: min_version.map(|(major, minor)| rsh_http::HttpVersion { major, minor }),
    };
    serde_json::to_value(policy).map_or(InterimEvidence::None, InterimEvidence::Policy)
}

/// A path asked with query strings whose parameter names are drawn anew in every run, in two
/// shapes at least, and answered every time as the bare path is: the reference has no use for a
/// query there. Those exchanges share one key that takes any query; the exact keys of the
/// queries that were captured still come first.
fn any_query(cands: &mut [Cand]) {
    let answer = |c: &Cand| {
        format!(
            "{}\n{}\n{}\n{:?}",
            yaml(&c.emitted.response),
            yaml(&c.vars),
            yaml(&c.before_body),
            c.sets
        )
    };
    let bare: HashSet<(&[u8], &[u8], String)> = cands
        .iter()
        .filter_map(|c| match &c.key {
            KeyPlan::Exact { method, target } => Some((&method[..], &target[..], answer(c))),
            _ => None,
        })
        .collect();
    // Per method and path: the query shapes asked, and whether each was answered as the bare
    // path.
    let mut asked: BTreeMap<(Vec<u8>, String), (BTreeSet<String>, bool)> = BTreeMap::new();
    for c in cands.iter() {
        if let KeyPlan::Param {
            method,
            path,
            query: Some(query),
            blind_query: true,
            ..
        } = &c.key
        {
            let same = bare.contains(&(&method[..], path.as_bytes(), answer(c)));
            let seen = asked
                .entry((method.clone(), path.clone()))
                .or_insert((BTreeSet::new(), true));
            seen.0.insert(query.clone());
            seen.1 &= same;
        }
    }
    for c in cands.iter_mut() {
        let KeyPlan::Param {
            method,
            path,
            blind_query: true,
            ..
        } = &c.key
        else {
            continue;
        };
        let (method, path) = (method.clone(), path.clone());
        if asked
            .get(&(method.clone(), path.clone()))
            .is_some_and(|(shapes, same)| *same && shapes.len() >= 2)
        {
            c.key = KeyPlan::AnyQuery { method, path };
        }
    }
}

/// Compiles `sources` into a bundle.
pub async fn compile(
    sources: &[Source],
    cfg: &CompilerConfig,
    env: Arc<dyn Env>,
) -> Result<Compiled, CompileError> {
    cfg.validate()?;
    if sources.is_empty() {
        return Err(CompileError::Invalid("nothing to compile".into()));
    }
    // What the gate measures generalisation with must never reach the compiler.
    if let Some(s) = sources
        .iter()
        .find(|s| s.analysis.corpus.held_out || s.captures.meta.iter().any(|m| m.corpus.held_out))
    {
        return Err(CompileError::Invalid(format!(
            "probe set {} is held out: only the gate replays it",
            s.analysis.corpus.set
        )));
    }
    let (profile_id, product, source_spec) = identity(cfg, sources)?;
    let mut errors: Vec<ProbeError> = Vec::new();
    let mut skipped: Vec<ProbeReport> = Vec::new();
    // Captures no analysis was made from are evidence of other instances of the reference.
    let (own, other_instances) = instances::split(sources);
    let sources: &[Source] = &own;
    // 0. The connection policy the captures show (limits, request-line grammar, version
    // syntax, timeouts, lingering close, request maximum, half close).
    let mut derived = policy::derive(sources, cfg.idle_close_ms.saturating_mul(1000));
    // 1. Prepare probes.
    let mut probes: Vec<ProbeIr<'_>> = Vec::new();
    for (si, s) in sources.iter().enumerate() {
        for m in &s.analysis.probes {
            match plan::prepare(
                si,
                &s.analysis,
                &s.captures,
                m,
                cfg.idle_close_ms.saturating_mul(1000),
                &derived.policy,
            ) {
                Ok(p) => probes.push(p),
                Err(e) => {
                    let only = |prefix: &str| {
                        e.len() == 1 && e.iter().all(|x| x.message.starts_with(prefix))
                    };
                    if only(plan::NOT_COMPILED) || only(plan::POLICY_ONLY) {
                        skipped.push(ProbeReport {
                            set: s.analysis.corpus.set.clone(),
                            probe: m.probe.clone(),
                            tier: if only(plan::POLICY_ONLY) {
                                "policy".into()
                            } else {
                                "skipped".into()
                            },
                            routes: Vec::new(),
                            errors: e.iter().map(|x| x.message.clone()).collect(),
                        });
                    } else {
                        errors.extend(e);
                    }
                }
            }
        }
    }
    // 2. Generators and emission.
    let mut cands: Vec<Cand> = Vec::new();
    let mut globals = plan::Globals::default();
    let echo: Vec<HashSet<String>> = sources
        .iter()
        .map(|s| plan::echo_sources(&s.analysis))
        .collect();
    let mut failed_probes: HashSet<usize> = HashSet::new();
    let mut echoed: Vec<repeats::Echoed> = Vec::new();
    for r in repeats::repeated_literals(&probes) {
        let shown = repeats::echoed_by_a_sibling(&probes, &r).filter(|_| cfg.echo_written_values);
        if let Some(e) = shown {
            echoed.push(e);
            continue;
        }
        if failed_probes.insert(r.probe)
            && let Some(p) = probes.get(r.probe)
        {
            errors.push(ProbeError {
                set: p.set.clone(),
                probe: p.model.probe.clone(),
                field: None,
                message: r.message(),
            });
        }
    }
    let instance_values = instances::find(&probes, &other_instances);
    let named_hosts = hosts::find(&probes);
    for (pi, p) in probes.iter().enumerate() {
        if failed_probes.contains(&pi) {
            continue;
        }
        let an = &sources[p.src].analysis;
        match plan::cands_of(
            pi,
            p,
            an,
            &echo[p.src],
            &echoed,
            &instance_values,
            &named_hosts,
            cfg.inline_body_max,
            &mut globals,
        )
        .await
        {
            Ok(c) => cands.extend(c),
            Err(e) => {
                failed_probes.insert(pi);
                errors.extend(e);
            }
        }
    }
    any_query(&mut cands);
    // Values computed from the request count, and the edits of the last request allowed.
    let counted = counted::apply(&mut cands, &probes, &mut derived.policy);
    if let Some(lr) = &counted.last_request {
        derived.json.insert("last_request".into(), lr.clone());
    }
    // Interim responses: one engine policy when every `Expect: 100-continue` request was
    // answered alike, else per route.
    let (interim_policy, per_route_interim) = match interim_policy(&probes) {
        InterimEvidence::None => (None, false),
        InterimEvidence::Policy(p) => (Some(p), false),
        InterimEvidence::PerRoute => (None, true),
    };
    if !errors.is_empty() && !cfg.partial {
        return Err(CompileError::Probes(errors));
    }
    // Reference-specific values: request features that hold one cannot become conditions
    // (a condition cannot compare with a fact).
    let ref_values: Vec<Vec<u8>> = {
        let targets: Vec<&TargetDef> = sources
            .iter()
            .flat_map(|s| s.captures.meta.iter().map(|m| m.target.as_ref()))
            .collect();
        persona::needles(&targets, &certificates(sources), cfg.leftover_min_len)
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| {
                !cfg.allow_literals
                    .iter()
                    .any(|a| a.as_bytes() == n.as_slice())
            })
            .collect()
    };
    // Connection policy from evidence only: the keep-alive idle timeout when the reference
    // closed idle connections (shortest observed gap, whole milliseconds).
    let keepalive_idle_ms = probes
        .iter()
        .filter_map(|p| p.idle_gap_us)
        .min()
        .map(|us| us / 1000);
    let mut connection_policy = match keepalive_idle_ms {
        Some(ms) => serde_json::json!({ "timeouts": { "keepalive_idle": { "after_ms": ms } } }),
        None => serde_json::Value::Object(Default::default()),
    };
    policy::merge(&mut connection_policy, derived.json.clone());
    if let (Some(ip), Some(obj)) = (interim_policy, connection_policy.as_object_mut()) {
        obj.insert("interim".into(), ip);
    }
    let mut warnings = Vec::new();
    warnings.extend(instance_values.notes.iter().cloned());
    warnings.extend(named_hosts.notes.iter().cloned());
    let mut flow_report;
    let mut proposals;
    let mut attempt = 0;
    // Each failed attempt removes at least one probe; conflicts remove members one route at a
    // time, so a partial compile may take several attempts.
    const MAX_ATTEMPTS: u32 = 8;
    // Latency classes of one answer that no request feature tells apart: each maps to the
    // class it was merged into (see `merged_latency`).
    let mut latency_alias: HashMap<String, String> = HashMap::new();
    let mut latency_notes: Vec<String> = Vec::new();
    loop {
        attempt += 1;
        let live: Vec<usize> = (0..cands.len())
            .filter(|&i| !failed_probes.contains(&cands[i].probe))
            .collect();
        // 3. Routes, deduplicated.
        let mut routes: Vec<RouteOut> = Vec::new();
        let mut cand_route: HashMap<(usize, usize), usize> = HashMap::new();
        let mut sigs: HashMap<String, usize> = HashMap::new();
        for &ci in &live {
            let c = &cands[ci];
            let p = &probes[c.probe];
            let (matcher, conds) = c.key.matcher();
            let events: Vec<EventSpec> = c
                .sets
                .iter()
                .map(|(ev, _, _)| EventSpec {
                    flow: SESSION_FLOW.into(),
                    event: ev.clone(),
                })
                .collect();
            let mut spec = RouteSpec {
                id: ident(&format!("{}.{}.{}", p.set, p.model.probe, c.exchange)),
                layer: None,
                matcher,
                when: if conds.is_empty() {
                    None
                } else {
                    Some(ConditionSpec::All(conds))
                },
                priority: 0,
                response: c.emitted.response.clone(),
                latency: Some(c.latency.clone()),
                vars: c.vars.clone(),
                events,
                signature: None,
                stage: None,
                handoff: false,
                evidence: Some(format!(
                    "{}#{}",
                    p.runs.first().map_or("", |r| r.run.run.as_str()),
                    c.exchange
                )),
                before_body: c.before_body.map(|body| BeforeBodySpec { body }),
                forms: Vec::new(),
            };
            let answer_sig = format!(
                "{}\n{}\n{}\n{}\n{:?}\n{}",
                c.key.id(),
                yaml(&spec.response),
                yaml(&spec.vars),
                yaml(&spec.when),
                c.sets,
                yaml(&spec.before_body)
            );
            // The reference's response time belongs to the request: the same answer given at
            // different speeds is two routes, unless no request feature separates them.
            let latency = merged_latency(&latency_alias, &answer_sig, &c.latency);
            let sig = format!("{answer_sig}\n{latency}");
            spec.latency = Some(latency);
            if let Some(&ri) = sigs.get(&sig) {
                routes[ri].members.push((c.probe, c.exchange));
                cand_route.insert((c.probe, c.exchange), ri);
                continue;
            }
            sigs.insert(sig, routes.len());
            cand_route.insert((c.probe, c.exchange), routes.len());
            routes.push(RouteOut {
                spec,
                members: vec![(c.probe, c.exchange)],
                cand: ci,
                tier: c.key.tier().into(),
                key: c.key.id(),
                answer_sig,
            });
        }
        // Requests beyond a head size limit reach the runtime as unparseable, with the method
        // and target tokens of their request line: routes of well-formed requests must not
        // answer them before the class route of the limit does.
        if routes.iter().any(|r| r.key.starts_with("limit ")) {
            for r in &mut routes {
                if r.key.starts_with("limit ") {
                    continue;
                }
                let parsed = r.members.iter().all(|&(pi, k)| {
                    probes
                        .get(pi)
                        .and_then(|p| p.exchanges.first())
                        .and_then(|ex| ex.get(k))
                        .is_some_and(|e| e.parsed)
                });
                // A route with unparseable members (none of them beyond a limit: those have
                // routes of their own) still must not answer a request beyond a limit.
                let not = ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(if parsed {
                    "unparseable".into()
                } else {
                    "limit".into()
                })));
                r.spec.when = Some(match r.spec.when.take() {
                    Some(ConditionSpec::All(mut v)) => {
                        v.push(not);
                        ConditionSpec::All(v)
                    }
                    Some(c) => ConditionSpec::All(vec![c, not]),
                    None => not,
                });
            }
        }
        // A request cut by a timer of the reference gets the timer's answer, whatever it asks
        // for: no route of a whole request may take it.
        if routes.iter().any(|r| r.key.starts_with("timeout ")) {
            for r in &mut routes {
                if r.key.starts_with("timeout ") {
                    continue;
                }
                let not = ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(
                    plan::TIMEOUT_ANOMALY.into(),
                )));
                r.spec.when = Some(match r.spec.when.take() {
                    Some(ConditionSpec::All(mut v)) => {
                        v.push(not);
                        ConditionSpec::All(v)
                    }
                    Some(c) => ConditionSpec::All(vec![c, not]),
                    None => not,
                });
            }
        }
        // Unique identifiers.
        let mut seen: HashSet<String> = HashSet::new();
        for r in &mut routes {
            let mut id = r.spec.id.clone();
            let mut n = 1;
            while !seen.insert(id.clone()) {
                n += 1;
                id = ident(&format!("{}-{n}", r.spec.id));
            }
            r.spec.id = id;
        }
        // The request forms each route was captured with. Routes of size limits and timers answer
        // what the engine refused or cut, whatever its form.
        for r in &mut routes {
            if !r.key.starts_with("limit ") && !r.key.starts_with("timeout ") {
                r.spec.forms = forms::forms_of(&r.members, &probes, &cfg.forms);
            }
        }
        // 4. Routes that share a key.
        let mut flow_states: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut fr = Vec::new();
        let conflicts = discriminate::discriminate(
            &mut routes,
            &probes,
            &cand_route,
            &cfg.forms,
            &ref_values,
            &mut flow_states,
            &mut fr,
        );
        validators::narrow(&mut routes, &probes);
        validators::hold_partial(&mut routes, &probes);
        // Routes that differ only by latency and that no request feature separates are one
        // route after all: compile again with those two latency classes merged.
        let mut merged = false;
        for c in &conflicts {
            let (Some(a), Some(b)) = (routes.get(c.route), c.twin.and_then(|t| routes.get(t)))
            else {
                continue;
            };
            let (Some(la), Some(lb)) = (a.spec.latency.as_deref(), b.spec.latency.as_deref())
            else {
                continue;
            };
            if a.answer_sig != b.answer_sig {
                continue;
            }
            let ra = merged_latency(&latency_alias, &a.answer_sig, la);
            let rb = merged_latency(&latency_alias, &a.answer_sig, lb);
            if ra != rb {
                let member = |r: &RouteOut| {
                    r.members
                        .first()
                        .and_then(|&(pi, k)| {
                            probes
                                .get(pi)
                                .map(|p| format!("{}/{}#{k}", p.set, p.model.probe))
                        })
                        .unwrap_or_default()
                };
                latency_notes.push(format!(
                    "latency class {ra} merged into {rb}: the same answer, and no request feature tells {} from {}",
                    member(a),
                    member(b)
                ));
                latency_alias.insert(format!("{}\n{ra}", a.answer_sig), rb);
                merged = true;
            }
        }
        if merged {
            attempt -= 1;
            continue;
        }
        if !conflicts.is_empty() {
            let mut errs = Vec::new();
            for c in &conflicts {
                let Some(route) = routes.get(c.route) else {
                    continue;
                };
                let msg = &c.reason;
                for &(pi, _) in c.members.iter().filter_map(|&m| route.members.get(m)) {
                    failed_probes.insert(pi);
                    if let Some(p) = probes.get(pi) {
                        errs.push(ProbeError {
                            set: p.set.clone(),
                            probe: p.model.probe.clone(),
                            field: None,
                            message: msg.clone(),
                        });
                    }
                }
            }
            errors.extend(errs);
            if !cfg.partial {
                return Err(CompileError::Probes(errors));
            }
            if attempt < MAX_ATTEMPTS {
                continue;
            }
        }
        flow_report = fr;
        flow_report.extend(derived.reports.iter().cloned());
        flow_report.extend(counted.reports.iter().cloned());
        if let Some(ms) = keepalive_idle_ms {
            let from: Vec<String> = probes
                .iter()
                .filter(|p| p.idle_gap_us.is_some())
                .map(|p| format!("{}/{}", p.set, p.model.probe))
                .collect();
            flow_report.push(FlowReport {
                kind: "connection-policy".into(),
                detail: format!(
                    "keep-alive idle timeout {ms} ms (shortest gap from the last response byte to the server's FIN in {})",
                    from.join(", ")
                ),
            });
        }
        if let Some(ip) = connection_policy.get("interim") {
            let from: Vec<String> = probes
                .iter()
                .filter(|p| p.interim.iter().any(|i| !i.is_empty()))
                .map(|p| format!("{}/{}", p.set, p.model.probe))
                .collect();
            let only_body = ip
                .get("only_with_body")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let ver = ip
                .get("min_version")
                .map(|v| format!("HTTP/{}.{}", v["major"], v["minor"]))
                .unwrap_or_else(|| "any".into());
            flow_report.push(FlowReport {
                kind: "connection-policy".into(),
                detail: format!(
                    "interim 100 Continue for Expect: 100-continue ({}, version {ver} and later) from {}",
                    if only_body { "requests declaring a body" } else { "any request" },
                    from.join(", ")
                ),
            });
        }
        // State transitions for history conditions.
        for r in &mut routes {
            if flow_states.contains_key(&r.spec.id) {
                r.spec.events.push(EventSpec {
                    flow: SESSION_FLOW.into(),
                    event: flow_name("enter-", &r.spec.id),
                });
            }
        }
        // 5. Assemble.
        let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut blob_src: BTreeMap<String, (usize, BlobOut)> = BTreeMap::new();
        let mut facts = Facts::default();
        let mut variables: IndexMap<String, VariableSpec> = IndexMap::new();
        let mut transitions = Vec::new();
        let mut flow_vars: IndexMap<String, FlowVarSpec> = IndexMap::new();
        let mut fact_errors = Vec::new();
        for r in &routes {
            let c = &cands[r.cand];
            for b in &c.emitted.blobs {
                blobs
                    .entry(b.sha256.clone())
                    .or_insert_with(|| b.bytes.clone());
                blob_src
                    .entry(b.sha256.clone())
                    .or_insert_with(|| (r.cand, b.clone()));
            }
            for f in &c.facts {
                if let Err(e) = facts.add(f) {
                    fact_errors.push(e);
                }
            }
            for (n, v) in &c.profile_vars {
                variables.insert(n.clone(), v.clone());
            }
            for (ev, var, value) in &c.sets {
                flow_vars.insert(var.clone(), FlowVarSpec::Text(ByteLit(Vec::new())));
                transitions.push(TransitionSpec {
                    on: ev.clone(),
                    from: Vec::new(),
                    guard: None,
                    to: None,
                    actions: vec![ActionSpec::Set(SetActionSpec {
                        var: var.clone(),
                        value: TemplateSource::Text(value.clone()),
                    })],
                });
                flow_report.push(FlowReport {
                    kind: "issued-value".into(),
                    detail: format!("route {} issues the value later routes read as flow.{SESSION_FLOW}.vars.{var}", r.spec.id),
                });
            }
        }
        // Facts a condition compares a form value with (the accounts of the instance).
        let mut asked: BTreeSet<String> = BTreeSet::new();
        for r in &routes {
            condition_facts(r.spec.when.as_ref(), &mut asked);
        }
        for path in asked {
            let values = sources
                .iter()
                .flat_map(|s| s.captures.meta.iter())
                .find_map(|m| m.target.facts.get(&path));
            let value = match values.map(Vec::as_slice) {
                Some([one]) => serde_json::Value::from(one.clone()),
                Some(many) => serde_json::Value::from(many.to_vec()),
                None => {
                    fact_errors.push(format!("the reference target has no persona fact {path:?}"));
                    continue;
                }
            };
            let need = generate::FactNeed {
                path,
                value,
                note: "values a form field was captured with".into(),
            };
            if let Err(e) = facts.add(&need) {
                fact_errors.push(e);
            }
        }
        if !fact_errors.is_empty() {
            return Err(CompileError::Invalid(fact_errors.join("\n")));
        }
        let mut states: IndexMap<String, FlowStateSpec> = IndexMap::new();
        states.insert("start".into(), FlowStateSpec::default());
        for (rid, sts) in &flow_states {
            for st in sts {
                states.insert(st.clone(), FlowStateSpec::default());
                if !transitions
                    .iter()
                    .any(|t: &TransitionSpec| t.on == flow_name("enter-", rid))
                {
                    transitions.push(TransitionSpec {
                        on: flow_name("enter-", rid),
                        from: Vec::new(),
                        guard: None,
                        to: Some(st.clone()),
                        actions: Vec::new(),
                    });
                }
            }
        }
        let flows = if transitions.is_empty() {
            Vec::new()
        } else {
            vec![FlowSpec {
                id: SESSION_FLOW.into(),
                scope: FlowScopeSpec::Session,
                initial: "start".into(),
                ttl_secs: None,
                vars: flow_vars,
                states,
                transitions,
            }]
        };
        // A route whose members belong to several latency classes (merged because no request
        // feature tells them apart) answers with the pooled samples of all of them.
        let mut pools: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in &mut routes {
            let classes: BTreeSet<String> = r
                .members
                .iter()
                .filter_map(|&(pi, _)| probes.get(pi))
                .map(|p| plan::latency_class(&p.model.route_class))
                .collect();
            if classes.len() > 1 && r.spec.latency.is_some() {
                let name = pooled_class(&classes);
                r.spec.latency = Some(name.clone());
                pools.insert(name, classes);
            }
        }
        let used: BTreeSet<String> = routes
            .iter()
            .filter_map(|r| r.spec.latency.clone())
            .collect();
        let lat = latency(&probes, &used, &pools);
        for r in &mut routes {
            if r.spec
                .latency
                .as_ref()
                .is_some_and(|l| !lat.classes.contains_key(l))
            {
                r.spec.latency = None;
            }
        }
        let head = head::evidence(&probes);
        // The ports the compiled requests went to, in the clear and over TLS.
        let ports_of = |tls: bool| -> Vec<u16> {
            probes
                .iter()
                .filter_map(|p| p.runs.first())
                .filter(|r| r.run.tls.is_empty() != tls)
                .map(|r| r.run.target.port)
                .collect::<BTreeSet<u16>>()
                .into_iter()
                .collect()
        };
        let surfaces: Vec<SurfaceSpec> = [false, true]
            .into_iter()
            .filter_map(|tls| {
                let ports = ports_of(tls);
                (!ports.is_empty()).then(|| SurfaceSpec {
                    proto: if tls { "https" } else { "http" }.into(),
                    transport: TransportSpec::Tcp,
                    ports,
                    tls,
                    tls_persona: tls.then(|| cfg.tls_persona.clone()).flatten(),
                    options: serde_json::Value::Null,
                })
            })
            .collect();
        let profile = ProfileSpec {
            format: PROFILE_FORMAT.into(),
            id: profile_id.clone(),
            product: product.clone(),
            source: source_spec.clone(),
            surfaces,
            connection_policy: connection_policy.clone(),
            fidelity_gate: FidelityGateSpec {
                tool_parity: cfg.gate.tool_parity,
                byte_parity: cfg.gate.byte_parity,
                detector_hits: cfg.gate.detector_hits,
                consistency_contradictions: cfg.gate.consistency_contradictions,
                fingerprints_equal: cfg.gate.fingerprints_equal,
                timing_test: cfg.gate.timing_test,
                held_out_parity: cfg.gate.held_out_parity,
                measured: None,
            },
            encoders: IndexMap::new(),
            variables,
            texts: IndexMap::new(),
            latency: lat,
            layers: Vec::new(),
            credentials: Vec::new(),
            honeytokens: Vec::new(),
            miss: MissSpec::default(),
            limits: LimitsSpec::default(),
            // A `HEAD` is answered by the routes captured with `HEAD`: taking a `GET`'s answer
            // for one would answer a form nobody captured.
            head_as_get: head.as_get && !cfg.forms.enabled,
            canonical: Default::default(),
        };
        let persona_json = facts.to_json().map_err(CompileError::Invalid)?;
        let layouts: Vec<Layout> = (0..sources.len())
            .map(|si| {
                probes
                    .iter()
                    .enumerate()
                    .filter(|(pi, p)| p.src == si && !failed_probes.contains(pi))
                    .map(|(_, p)| {
                        let n = p.exchanges.first().map_or(0, Vec::len);
                        let steps = (0..n).map(|k| p.msgs.get(k).map(|m| m.step)).collect();
                        (p.model.probe.clone(), steps)
                    })
                    .collect()
            })
            .collect();
        let mut asm = Assembly {
            profile,
            routes: routes.iter().map(|r| r.spec.clone()).collect(),
            flows,
            blobs,
            coverage: None,
            per_route_interim,
            interim: BTreeMap::new(),
        };
        // 6. Generalisation (validated through the runtime), then the self-check.
        let mut tiers: HashMap<(usize, usize), String> = HashMap::new();
        for r in &routes {
            for m in &r.members {
                tiers.insert(*m, r.tier.clone());
            }
        }
        let mut route_members: Vec<RouteMembers> = routes
            .iter()
            .map(|r| (r.spec.id.clone(), r.members.clone(), r.tier.clone()))
            .collect();
        if per_route_interim {
            let mut refused = Vec::new();
            for (rid, members, _) in &route_members {
                match interim::route_interim(rid, members, &probes) {
                    Ok(Some(spec)) => {
                        asm.interim.insert(rid.clone(), spec);
                    }
                    Ok(None) => {}
                    Err(why) => refused.extend(members.iter().map(|&(pi, _)| (pi, why.clone()))),
                }
            }
            if !refused.is_empty() {
                for (pi, message) in refused {
                    if let Some(p) = probes.get(pi)
                        && failed_probes.insert(pi)
                    {
                        errors.push(ProbeError {
                            set: p.set.clone(),
                            probe: p.model.probe.clone(),
                            field: None,
                            message,
                        });
                    }
                }
                if !cfg.partial || attempt >= MAX_ATTEMPTS {
                    return Err(CompileError::Probes(errors));
                }
                continue;
            }
        }
        if !asm.interim.is_empty() {
            flow_report.push(FlowReport {
                kind: "interim".into(),
                detail: format!(
                    "100 Continue is sent by {} routes and not by the others: the reference does \
                     not send it to every request that asks",
                    asm.interim.len()
                ),
            });
        }
        // Every attempt: an earlier attempt's routes are gone, its proposals with them.
        {
            let g = general::generalise(
                &mut asm,
                &mut route_members,
                &probes,
                &cands,
                &cand_route,
                sources,
                &layouts,
                &persona_json,
                &failed_probes,
                cfg,
                env.clone(),
            )
            .await?;
            proposals = g;
        }
        surface::keep_to_surface(&mut asm.routes, &route_members, &probes);
        for (_, members, tier) in &route_members {
            for m in members {
                tiers.insert(*m, tier.clone());
            }
        }
        // Forms nobody captured, from the changes captured pairs show.
        let derived = {
            let latency: HashMap<(usize, usize), Option<String>> = route_members
                .iter()
                .flat_map(|(rid, members, _)| {
                    let class = asm
                        .routes
                        .iter()
                        .find(|r| &r.id == rid)
                        .and_then(|r| r.latency.clone());
                    members.iter().map(move |m| (*m, class.clone()))
                })
                .collect();
            let classes: Vec<(String, usize, emit::Emitted)> = proposals
                .iter()
                .filter(|g| g.accepted)
                .filter_map(|g| Some((g.route.clone(), g.exemplar_cand?, g.emitted.clone()?)))
                .collect();
            let live: Vec<usize> = (0..cands.len())
                .filter(|&i| !failed_probes.contains(&cands[i].probe))
                .collect();
            derive::derive(&derive::Input {
                probes: &probes,
                cands: &cands,
                live: &live,
                routes: &asm.routes,
                latency: &latency,
                classes: &classes,
                cfg,
            })
        };
        asm.profile.canonical = derived.canonical.clone();
        let mut derived_provenance = Vec::new();
        for d in derived.routes {
            if per_route_interim {
                match interim::route_interim(&d.spec.id, &d.interim_from, &probes) {
                    Ok(Some(spec)) => {
                        asm.interim.insert(d.spec.id.clone(), spec);
                    }
                    Ok(None) => {}
                    // What precedes the answer is not known: the form stays unanswered.
                    Err(_) => continue,
                }
            }
            for (ci, b) in &d.blobs {
                asm.blobs
                    .entry(b.sha256.clone())
                    .or_insert_with(|| b.bytes.clone());
                blob_src
                    .entry(b.sha256.clone())
                    .or_insert_with(|| (*ci, b.clone()));
            }
            asm.routes.push(d.spec);
            derived_provenance.push(d.provenance);
        }
        let diffs = replay_all(&asm, &persona_json, sources, &layouts, None, env.clone()).await?;
        let mut check_errs = Vec::new();
        let mut newly_failed = Vec::new();
        for (si, d) in diffs.iter().enumerate() {
            for p in d.probes.iter().filter(|p| !p.passed) {
                let msg = format!(
                    "{}/{}: {}",
                    sources[si].analysis.corpus.set,
                    p.probe,
                    first_difference(p)
                );
                check_errs.push(msg.clone());
                if let Some(pi) = probes
                    .iter()
                    .position(|x| x.src == si && x.model.probe == p.probe)
                {
                    newly_failed.push(pi);
                    errors.push(ProbeError {
                        set: sources[si].analysis.corpus.set.clone(),
                        probe: p.probe.clone(),
                        field: None,
                        message: format!("self-check: {}", first_difference(p)),
                    });
                }
            }
        }
        if !check_errs.is_empty() {
            if !cfg.partial || attempt >= MAX_ATTEMPTS {
                return Err(CompileError::SelfCheck(check_errs));
            }
            failed_probes.extend(newly_failed);
            continue;
        }
        // 7. Provenance.
        let mut prov = Provenance {
            schema: provenance::PROVENANCE_SCHEMA.into(),
            ..Provenance::default()
        };
        let run_ref = |pi: usize| -> RunRef {
            let p = &probes[pi];
            let r = p.runs.first();
            RunRef {
                source: p.src,
                capture: p.meta.id.clone(),
                run: r.map_or_else(String::new, |r| r.run.run.clone()),
            }
        };
        for (rid, members, tier) in &route_members {
            let Some(r) = routes.iter().find(|r| &r.spec.id == rid) else {
                // A generalised route: its provenance comes from its exemplar candidate.
                if let Some(gp) = proposals.iter().find(|g| &g.route == rid && g.accepted)
                    && let (Some(&ci), Some(em)) = (gp.exemplar_cand.as_ref(), gp.emitted.as_ref())
                {
                    let c = &cands[ci];
                    prov.routes.push(route_prov(
                        rid,
                        tier,
                        members,
                        &probes,
                        run_ref(c.probe),
                        em,
                    ));
                    for b in &em.blobs {
                        blob_src
                            .entry(b.sha256.clone())
                            .or_insert_with(|| (ci, b.clone()));
                    }
                }
                continue;
            };
            let c = &cands[r.cand];
            prov.routes.push(route_prov(
                rid,
                tier,
                members,
                &probes,
                run_ref(c.probe),
                &c.emitted,
            ));
        }
        prov.routes.append(&mut derived_provenance);
        for (sha, (ci, b)) in &blob_src {
            if !asm.blobs.contains_key(sha) {
                continue;
            }
            let rr = run_ref(cands[*ci].probe);
            prov.blobs.push(BlobProvenance {
                sha256: sha.clone(),
                len: b.bytes.len(),
                spans: b
                    .spans
                    .iter()
                    .map(|(off, rx)| BlobSpan {
                        off: *off,
                        len: rx.len(),
                        run: rr.clone(),
                        rx: [rx.start, rx.end],
                    })
                    .collect(),
            });
        }
        let rx_of = |rr: &RunRef| -> Option<Vec<u8>> {
            sources
                .get(rr.source)?
                .captures
                .runs
                .iter()
                .find(|r| r.run.run == rr.run)
                .map(|r| r.rx.clone())
        };
        provenance::verify(&prov, &asm.routes, &asm.blobs, &rx_of)
            .map_err(CompileError::Provenance)?;
        // 8. Persona separation: no reference-specific literal in compiled responses.
        let targets: Vec<&TargetDef> = sources
            .iter()
            .flat_map(|s| s.captures.meta.iter().map(|m| m.target.as_ref()))
            .collect();
        let certs = certificates(sources);
        let needles = persona::needles(&targets, &certs, cfg.leftover_min_len);
        let pre_files = asm.files()?;
        let scanned: BTreeMap<String, Vec<u8>> = pre_files
            .iter()
            .filter(|(k, _)| {
                k.starts_with("routes/")
                    || k.starts_with("flows/")
                    || k.starts_with("blobs/")
                    || k.as_str() == "profile.yaml"
            })
            .map(|(k, v)| (k.clone(), v.to_vec()))
            .collect();
        let hits = persona::scan(&scanned, &needles, &cfg.allow_literals);
        if !hits.is_empty() {
            return Err(CompileError::Leftover(hits));
        }
        // 9. Coverage, report, sidecar.
        let mut probe_reports: Vec<ProbeReport> = skipped.clone();
        for (pi, p) in probes.iter().enumerate() {
            let failed = failed_probes.contains(&pi);
            let mut rids = Vec::new();
            let mut tier = "exact";
            for (rid, members, t) in &route_members {
                if members.iter().any(|(mp, _)| *mp == pi) {
                    rids.push(rid.clone());
                    tier = match (tier, t.as_str()) {
                        (_, "class") | ("class", _) => "class",
                        (_, "parametric") | ("parametric", _) => "parametric",
                        _ => "exact",
                    };
                }
            }
            probe_reports.push(ProbeReport {
                set: p.set.clone(),
                probe: p.model.probe.clone(),
                tier: if failed { "failed".into() } else { tier.into() },
                routes: rids,
                errors: errors
                    .iter()
                    .filter(|e| e.set == p.set && e.probe == p.model.probe)
                    .map(|e| e.to_string())
                    .collect(),
            });
        }
        for e in &errors {
            if !probe_reports
                .iter()
                .any(|r| r.set == e.set && r.probe == e.probe)
            {
                probe_reports.push(ProbeReport {
                    set: e.set.clone(),
                    probe: e.probe.clone(),
                    tier: "failed".into(),
                    routes: Vec::new(),
                    errors: vec![e.to_string()],
                });
            }
        }
        let unproven = sources
            .iter()
            .flat_map(|s| {
                s.analysis.fields.iter().filter_map(|f| match &f.class {
                    crate::analysis::model::FieldClass::State {
                        source: crate::analysis::model::StateSource::Condition { by_label },
                    } => Some(format!(
                        "{}/{} {}: differs by history ({} labels) without a request shown to set it",
                        s.analysis.corpus.set,
                        f.probe,
                        f.segment,
                        by_label.len()
                    )),
                    _ => None,
                })
            })
            .collect();
        let cov = coverage::coverage(sources, &probe_reports, &route_members, &flow_report);
        asm.coverage = Some(serde_json::json!({
            "schema": coverage::COVERAGE_SCHEMA,
            "required_facts": facts.required(),
            "coverage": cov,
            "tiers": probe_reports.iter().map(|p| (format!("{}/{}", p.set, p.probe), p.tier.clone())).collect::<BTreeMap<_, _>>(),
        }));
        if let Some(answer) = &cfg.miss.answer {
            let first_route = |pi: usize| {
                route_members
                    .iter()
                    .find(|(_, members, _)| members.contains(&(pi, 0)))
                    .map(|(rid, _, _)| rid.clone())
            };
            let probe = probes
                .iter()
                .position(|p| answer.split_once('/') == Some((&p.set, &p.model.probe)))
                .filter(|pi| !failed_probes.contains(pi));
            let Some((pi, rid)) = probe.and_then(|pi| Some((pi, first_route(pi)?))) else {
                return Err(CompileError::Invalid(format!(
                    "miss.answer: probe {answer} has no compiled route"
                )));
            };
            // The same request over TLS may get another page (one that names its port).
            let over_tls = surface::over_tls(&probes, pi, |i| {
                !failed_probes.contains(&i) && first_route(i).is_some()
            });
            match over_tls.and_then(first_route) {
                Some(tls) => {
                    asm.profile.miss.tls_fallback = Some(tls).filter(|t| *t != rid);
                }
                None if probes
                    .iter()
                    .any(|p| p.runs.first().is_some_and(|r| !r.run.tls.is_empty())) =>
                {
                    flow_report.push(FlowReport {
                        kind: "miss".into(),
                        detail: format!(
                            "the request of {answer} was not captured over TLS: a miss there \
                             is answered with the page captured in clear"
                        ),
                    });
                }
                None => {}
            }
            asm.profile.miss.fallback = Some(rid);
        }
        let files = asm.files()?;
        Bundle::from_files(files.clone(), &LoadOptions::default())
            .map_err(|e| CompileError::Bundle(e.to_string()))?;
        let digest = sha256_hex(
            files
                .get("manifest.yaml")
                .map(|b| b.as_ref())
                .unwrap_or(&[]),
        );
        prov.bundle_digest = digest.clone();
        if attempt > 1 {
            warnings.push(format!(
                "{} probe(s) dropped (partial compile)",
                failed_probes.len()
            ));
        }
        warnings.extend(latency_notes.iter().cloned());
        warnings.push(format!(
            "head-as-get: {}: {}",
            if head.as_get { "set" } else { "not set" },
            head.note
        ));
        let report = CompileReport {
            schema: COMPILE_SCHEMA.into(),
            profile: profile_id.clone(),
            digest,
            routes: asm.routes.len(),
            probes: probe_reports,
            proposals: proposals.clone(),
            flows: flow_report.clone(),
            unproven,
            required_facts: facts.required(),
            warnings: warnings.clone(),
            errors: errors.clone(),
            runtime_needs: runtime_needs(&errors),
            derivation: derived.report.clone(),
        };
        let mut sidecar = BTreeMap::new();
        sidecar.insert(
            format!("{SIDECAR_DIR}/provenance.json"),
            serde_json::to_vec(&prov).map_err(LabError::from)?,
        );
        sidecar.insert(
            format!("{SIDECAR_DIR}/compile.json"),
            serde_json::to_vec_pretty(&report).map_err(LabError::from)?,
        );
        sidecar.insert(
            format!("{SIDECAR_DIR}/coverage.json"),
            serde_json::to_vec_pretty(&cov).map_err(LabError::from)?,
        );
        let reference = sources
            .first()
            .and_then(|s| s.captures.meta.first())
            .map_or_else(String::new, |m| m.target.ref_id.clone());
        sidecar.insert(
            format!("{SIDECAR_DIR}/persona-illustrative.yaml"),
            persona::illustrative_yaml(&facts, &reference)
                .map_err(CompileError::Invalid)?
                .into_bytes(),
        );
        let srcs = learn::SourcesFile::of(sources, cfg);
        sidecar.insert(
            format!("{SIDECAR_DIR}/sources.json"),
            serde_json::to_vec_pretty(&srcs).map_err(LabError::from)?,
        );
        return Ok(Compiled {
            files,
            sidecar,
            provenance: prov,
            report,
            persona: persona_json,
            layouts,
            routes: asm.routes.clone(),
        });
    }
}

fn route_prov(
    rid: &str,
    tier: &str,
    members: &[(usize, usize)],
    probes: &[ProbeIr<'_>],
    exemplar: RunRef,
    em: &emit::Emitted,
) -> RouteProvenance {
    let mut off = 0usize;
    let mut wire = Vec::new();
    let mut generators = BTreeMap::new();
    for s in &em.wire {
        if let provenance::SpanKind::Field { field, class, expr } = &s.kind {
            generators.insert(expr.clone(), format!("{field}: {class}"));
        }
        wire.push(WireSpan {
            off,
            len: s.rx.len(),
            rx: [s.rx.start, s.rx.end],
            kind: s.kind.clone(),
            from: None,
        });
        off += s.rx.len();
    }
    RouteProvenance {
        route: rid.to_owned(),
        tier: tier.to_owned(),
        members: members
            .iter()
            .filter_map(|(pi, k)| probes.get(*pi).map(|p| p.member(*k)))
            .collect(),
        exemplar,
        wire,
        generators,
        derived: None,
    }
}

/// DER certificates the reference presented (TLS captures).
fn certificates(sources: &[Source]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for s in sources {
        for m in &s.captures.meta {
            let has_tls = s.captures.runs.iter().any(|r| !r.run.tls.is_empty());
            if !has_tls {
                continue;
            }
            let Ok(cap) = crate::capture::store::Capture::load(&m.dir) else {
                continue;
            };
            let mut seen = HashSet::new();
            for r in &cap.runs {
                for t in &r.tls {
                    for c in &t.certs {
                        if seen.insert(c.sha256.clone())
                            && let Ok(b) = cap.blob(c)
                        {
                            out.push(b);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Writes a compiled bundle to `out`: the bundle files and the sidecar. `out` must not exist,
/// be empty, or hold an earlier compiler output (it is then replaced).
pub fn write_bundle(c: &Compiled, out: &Path) -> Result<(), LabError> {
    if out.exists() {
        let marker = out.join(SIDECAR_DIR).join("provenance.json");
        let empty = std::fs::read_dir(out)
            .map_err(|e| LabError::io(out, e))?
            .next()
            .is_none();
        if !empty && !marker.is_file() {
            return Err(LabError::Invalid(format!(
                "{} exists and is not a compiler output; refusing to overwrite it",
                out.display()
            )));
        }
        if !empty {
            std::fs::remove_dir_all(out).map_err(|e| LabError::io(out, e))?;
        }
    }
    for (name, data) in c
        .files
        .iter()
        .map(|(k, v)| (k.clone(), v.to_vec()))
        .chain(c.sidecar.clone())
    {
        let path = out.join(&name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| LabError::io(parent, e))?;
        }
        std::fs::write(&path, &data).map_err(|e| LabError::io(&path, e))?;
    }
    Ok(())
}

/// Loads the provenance sidecar of a bundle directory.
pub fn load_provenance(bundle: &Path) -> Result<Provenance, LabError> {
    let p = bundle.join(SIDECAR_DIR).join("provenance.json");
    let text = std::fs::read_to_string(&p).map_err(|e| LabError::io(&p, e))?;
    Ok(serde_json::from_str(&text)?)
}

/// Route identifier, the (probe, exchange) pairs it answers, and its tier.
pub type RouteMembers = (String, Vec<(usize, usize)>, String);

/// Exemplar match key of a route, for reports.
pub fn route_key(r: &RouteSpec) -> String {
    match &r.matcher {
        MatchSpec::Exact(e) => format!(
            "{} {}",
            String::from_utf8_lossy(e.method.as_bytes()),
            String::from_utf8_lossy(e.target.as_bytes())
        ),
        MatchSpec::ExactRendered(e) => format!(
            "{} {}",
            String::from_utf8_lossy(e.method.as_bytes()),
            yaml(&e.target).trim()
        ),
        MatchSpec::Parametric(p) => format!(
            "{:?} {}",
            p.method
                .as_ref()
                .and_then(|m| m.equals.as_ref())
                .map(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
            p.path
        ),
        MatchSpec::Class(_) => format!("class {}", yaml(&r.when).trim()),
    }
}

#[cfg(test)]
mod derive_tests;
#[cfg(test)]
mod tests;
