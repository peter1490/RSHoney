//! `build`: load a compiled bundle with the real loader, serve it with the real runtime behind
//! the real HTTP engine on an ephemeral loopback port, replay the corpus with the capture rig,
//! run the differ and the gate, and record in the bundle what was measured
//! (`fidelity_gate.measured`, see [`rsh_profile::record_gate`]). HTTP over TCP and, with a
//! captured TLS persona ([`BuildOptions::tls_persona`]), over TLS: the replica then serves
//! HTTPS through `rsh-tls` under a certificate shaped like the reference's, and the TLS
//! fingerprints are compared. Tool parity and detectors are not measured here; cross-protocol
//! consistency needs two services. Response times are compared only on request
//! ([`BuildOptions::timing`]); otherwise timing is recorded as not measured.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::Env;
use rsh_profile::{
    Bundle, CheckRecord, CheckState, GateCheck, GateMeasurement, GatePolicy, LoadOptions,
    MeasuredCorpus, MeasuredReference, MeasuredTlsPersona, record_gate,
};
use serde::{Deserialize, Serialize};

use crate::analysis::{AnalyzeOptions, analyze};
use crate::capture::model::{Condition, ConditionKind};
use crate::capture::view::Captures;
use crate::capture::{CaptureOptions, capture};
use crate::compiler::{
    CompileError, CompileReport, SIDECAR_DIR, Source, candidate_target, first_difference,
    lab_runtime,
};
use crate::corpus::{Probe, ProbeSet, RecvSpec, Step, TransportKind, Until, essence, load_set};
use crate::differ::{DiffOptions, DiffReport, diff};
use crate::error::LabError;
use crate::fingerprints::{FingerprintReport, Observed, compare_consistency, compare_fingerprints};
use crate::replica;
use crate::score::{ComponentState, GateConfig, GateVerdict, Measured, ScoreReport, score_with};
use crate::target::TargetDef;
use crate::tlsref::certificate;

/// Schema of the build report.
pub const BUILD_SCHEMA: &str = "rsh-lab/build@1";

/// Loopback exchanges used to measure the replica's own first-byte floor.
pub const CALIBRATION_EXCHANGES: usize = 32;

/// Calibration exchanges made through the capture rig before each repetition of a replay.
pub const RIG_CALIBRATION_EXCHANGES: u32 = 32;

/// Probe id of the rig calibration exchanges (never part of a corpus: ids are kebab-case
/// without `.`).
pub const CALIBRATION_PROBE: &str = "rsh-lab.calibration";

/// Gate components `build` never measures (tools, detectors), measures only over TLS
/// (fingerprints) or only with two services (consistency): waived for the per-set verdict and
/// listed as not measured. A measured fingerprint or consistency result is never waived.
pub const NOT_MEASURED: [&str; 4] = ["tools", "fingerprints", "detectors", "consistency"];

/// Build options.
#[derive(Clone, Debug)]
pub struct BuildOptions {
    /// Probe set directories or files; each source's set is looked up by name.
    pub corpora: Vec<PathBuf>,
    /// Repetitions per probe.
    pub reps: u32,
    pub interval_ms: u64,
    /// Persona facts (nested JSON); default: the bundle's illustrative persona.
    pub persona: Option<serde_json::Value>,
    /// Where the replica captures are written.
    pub captures_out: PathBuf,
    pub diff: DiffOptions,
    /// Gate; [`NOT_MEASURED`] components are added to `waive`.
    pub gate: GateConfig,
    /// Per-class floors: a timing class whose answers showed at least
    /// `class_floor_min_samples` floor samples pads to its own floor (the median of its samples)
    /// instead of the base floor. Off: one floor for every answer.
    pub class_floors: bool,
    /// Fewest floor samples a class needs for a floor of its own.
    pub class_floor_min_samples: usize,
    /// Compare response times (the timing part of the gate). Off: no floor calibration, no
    /// timing test, and timing is recorded as not measured.
    pub timing: bool,
    /// Write the measurement into the bundle. Off: the bundle is left as it is.
    pub record: bool,
    /// Capture directories of held-out sets (`held_out: true`), taken from the reference. The
    /// compiler refuses such captures; only the gate replays them (`generalisation`). Their
    /// sets are looked up in `corpora`.
    pub held_out: Vec<PathBuf>,
    /// TLS persona (YAML, `rsh-tls`) captured for the product: the replica serves the
    /// reference's TLS services with it, under a certificate shaped like the reference's.
    /// Without it, probes of TLS services are not replayed.
    pub tls_persona: Option<PathBuf>,
}

impl BuildOptions {
    pub fn new(corpora: Vec<PathBuf>, captures_out: PathBuf) -> Self {
        Self {
            corpora,
            reps: 5,
            interval_ms: 0,
            persona: None,
            captures_out,
            diff: DiffOptions::default(),
            gate: GateConfig::default(),
            class_floors: true,
            class_floor_min_samples: DEFAULT_CLASS_FLOOR_MIN_SAMPLES,
            timing: false,
            record: true,
            held_out: Vec::new(),
            tls_persona: None,
        }
    }
}

/// The services that a probe of `sources` reached over TLS (from the first byte or after a
/// STARTTLS step).
fn tls_services<'a>(sources: impl Iterator<Item = &'a Source>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for s in sources {
        for p in &s.analysis.probes {
            if p.transport == TransportKind::Tls
                || s.captures
                    .runs_of(&p.probe)
                    .iter()
                    .any(|r| !r.run.tls.is_empty())
            {
                out.insert(p.service.clone());
            }
        }
    }
    out
}

/// The probes of `raw` (plain bytes sent to a TLS port) whose every reference run was
/// answered with a TLS flight, and the flights' shapes: these are compared by shape.
fn flights(s: &Source, raw: &BTreeSet<String>) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for probe in raw {
        let Some(model) = s.analysis.probes.iter().find(|p| &p.probe == probe) else {
            continue;
        };
        let shapes: Option<BTreeSet<String>> = s
            .captures
            .runs_of(probe)
            .iter()
            .flat_map(|r| {
                model
                    .responses
                    .iter()
                    .map(|resp| crate::tlsref::flight_shape(r.step_rx(resp.step)))
            })
            .collect();
        if let Some(shapes) = shapes.filter(|s| !s.is_empty()) {
            out.insert(probe.clone(), shapes);
        }
    }
    out
}

/// The certificate chain the reference sent, and the server name it was asked for: the first
/// handshake of `sources` that carries one, a named one first.
fn reference_chain<'a>(
    sources: impl Iterator<Item = &'a Source> + Clone,
) -> Result<(Vec<Vec<u8>>, Vec<String>), CompileError> {
    for named in [true, false] {
        for s in sources.clone() {
            for m in &s.captures.meta {
                let cap =
                    crate::capture::store::Capture::load(&m.dir).map_err(CompileError::Lab)?;
                for t in cap.runs.iter().filter_map(|r| r.tls.first()) {
                    if t.certs.is_empty() || (named && t.sni.is_none()) {
                        continue;
                    }
                    let chain = t
                        .certs
                        .iter()
                        .map(|c| cap.blob(c))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(CompileError::Lab)?;
                    return Ok((chain, t.sni.iter().cloned().collect()));
                }
            }
        }
    }
    Err(CompileError::Invalid(
        "a TLS persona was given but no capture holds a server certificate".into(),
    ))
}

/// A TLS persona read from its file, checked against the bundle it is to serve.
struct LoadedPersona {
    persona: rsh_tls::TlsPersona,
    /// What the measurement records: the surfaces' name for it and the file's digest.
    record: MeasuredTlsPersona,
}

/// Reads the TLS persona of `path` for `bundle`. The persona must be the one every TLS surface
/// of the bundle names (`surfaces[].tls_persona`, `product/version` for the persona named
/// `product-version`): a measurement taken with another one says nothing about the bundle.
fn load_tls_persona(bundle: &Bundle, path: &Path) -> Result<LoadedPersona, CompileError> {
    let bytes = std::fs::read(path).map_err(|e| LabError::io(path, e))?;
    let persona: rsh_tls::TlsPersona = serde_yaml_ng::from_slice(&bytes)
        .map_err(|e| CompileError::Invalid(format!("{}: {e}", path.display())))?;
    persona
        .validate()
        .map_err(|e| CompileError::Invalid(format!("{}: {:?}", path.display(), e.problems)))?;
    let named: BTreeSet<&str> = bundle
        .surfaces()
        .iter()
        .filter(|s| s.tls)
        .filter_map(|s| s.tls_persona.as_deref())
        .collect();
    let mut names = named.iter();
    let (Some(&name), None) = (names.next(), names.next()) else {
        return Err(CompileError::Invalid(format!(
            "{}: a TLS persona needs a bundle whose TLS surfaces name one persona \
             (`tls_persona` of the compiler configuration); this one names {named:?}",
            path.display()
        )));
    };
    if persona.name != name && persona.name != name.replace('/', "-") {
        return Err(CompileError::Invalid(format!(
            "{}: the persona is `{}`, and the bundle's TLS surfaces name `{name}`",
            path.display(),
            persona.name
        )));
    }
    let record = MeasuredTlsPersona {
        name: name.to_owned(),
        sha256: crate::util::sha256_hex(&bytes),
    };
    Ok(LoadedPersona { persona, record })
}

/// The replica's TLS side: `persona` under a certificate shaped like the reference's.
fn replica_tls<'a>(
    persona: rsh_tls::TlsPersona,
    sources: impl Iterator<Item = &'a Source> + Clone,
    env: &dyn Env,
) -> Result<replica::ReplicaTls, CompileError> {
    let (chain, names) = reference_chain(sources)?;
    let identity = certificate::identity_of(&chain, names, env).map_err(CompileError::Lab)?;
    Ok(replica::ReplicaTls {
        persona: Arc::new(persona),
        identity: Arc::new(identity),
    })
}

/// Default of [`BuildOptions::class_floor_min_samples`]: a warm-up and one repetition of a
/// five-probe class, or four repetitions of a two-probe class.
pub const DEFAULT_CLASS_FLOOR_MIN_SAMPLES: usize = 8;

/// Per-probe outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub set: String,
    pub probe: String,
    /// `exact`, `parametric`, `class`, or `failed` (did not pass the differ, or not compiled).
    pub tier: String,
    /// Compiled tier, kept when `tier` is `failed`.
    pub compiled: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<String>,
}

/// Per-set outcome.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetOutcome {
    pub set: String,
    /// Replica capture of the first repetition.
    pub captures: PathBuf,
    /// Replica captures of every repetition, in order (one per repetition, each preceded by
    /// its own floor calibration).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rep_captures: Vec<PathBuf>,
    pub probes: usize,
    pub byte_parity: String,
    pub timing: String,
    pub verdict: GateVerdict,
    pub components: Vec<String>,
}

/// The build report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BuildReport {
    pub schema: String,
    pub bundle: PathBuf,
    pub bundle_digest: String,
    pub replica: String,
    /// The replica's measured first-byte floor, subtracted from every sampled latency (µs):
    /// the median of the per-repetition floors.
    pub floor_us: u64,
    /// The floor measured through the capture rig before each repetition, in order (µs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub floors_us: Vec<u64>,
    /// Floor in use minus the rig floor, per repetition (µs, in order). The floor in use is the
    /// median floor the replica's own answers showed in the warm-up and earlier repetitions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub floor_corrections_us: Vec<i64>,
    /// Per repetition, the median of (first byte measured by the rig − target delay of that
    /// answer) (µs): how closely the replica met its targets; 0 is exact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub residuals_us: Vec<i64>,
    /// Per timing class (the differ's route class), over every repetition: number of answers
    /// paired and the median of (first byte − target delay) (µs). A class far from 0 is one
    /// whose answers cost the replica more or less than the floor.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub residuals_by_class_us: BTreeMap<String, (usize, i64)>,
    /// `per-class` (classes with enough samples pad to their own floor) or `global`.
    #[serde(default)]
    pub floor_mode: String,
    /// Per timing class with a floor of its own, in the last repetition: floor samples it was
    /// computed from and its floor minus the base floor (µs).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub class_floors_us: BTreeMap<String, (usize, i64)>,
    pub sets: Vec<SetOutcome>,
    /// The held-out sets (the `generalisation` check); not part of `verdict` or `probes`.
    #[serde(default)]
    pub held_out: Vec<SetOutcome>,
    #[serde(default)]
    pub held_out_probes: Vec<ProbeOutcome>,
    pub probes: Vec<ProbeOutcome>,
    /// Probes not replayed (non-TCP transports): not measured.
    pub skipped: Vec<String>,
    pub not_measured: Vec<String>,
    pub answers: u64,
    pub misses: u64,
    pub verdict: GateVerdict,
    /// Whether response times were compared.
    #[serde(default)]
    pub timing: bool,
    /// What was recorded in the bundle for each check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<(GateCheck, CheckState, String)>,
    /// The release gate (every check) on the recorded measurement: `passed`, `not measured` or
    /// `failed`, with one line per check that is not passed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_gate: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_reasons: Vec<String>,
    /// A signature over the previous manifest was removed when the measurement was recorded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signature_removed: bool,
}

impl BuildReport {
    pub fn passed(&self) -> bool {
        self.verdict == GateVerdict::Pass
    }
}

/// Everything a build produced.
#[derive(Clone, Debug)]
pub struct BuildOutcome {
    pub report: BuildReport,
    pub diffs: Vec<DiffReport>,
    pub scores: Vec<ScoreReport>,
}

/// Reads the bundle's illustrative persona (`.lab/persona-illustrative.yaml`).
pub fn illustrative_persona(bundle: &Path) -> Result<serde_json::Value, LabError> {
    let p = bundle.join(SIDECAR_DIR).join("persona-illustrative.yaml");
    let text = std::fs::read_to_string(&p).map_err(|e| LabError::io(&p, e))?;
    let v: serde_json::Value = serde_yaml_ng::from_str(&text)?;
    Ok(if v.is_null() {
        serde_json::json!({})
    } else {
        v
    })
}

/// Reads a persona file (YAML or JSON, nested facts; a top-level `facts:` key is unwrapped).
pub fn load_persona(path: &Path) -> Result<serde_json::Value, LabError> {
    let text = std::fs::read_to_string(path).map_err(|e| LabError::io(path, e))?;
    let v: serde_json::Value = serde_yaml_ng::from_str(&text)?;
    Ok(match v.get("facts") {
        Some(f) if v.as_object().is_some_and(|o| o.len() == 1) => f.clone(),
        _ => v,
    })
}

fn compile_report(bundle: &Path) -> Option<CompileReport> {
    let p = bundle.join(SIDECAR_DIR).join("compile.json");
    let text = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&text).ok()
}

fn find_set(corpora: &[PathBuf], set: &str) -> Result<ProbeSet, LabError> {
    let mut tried = Vec::new();
    for c in corpora {
        let candidates: Vec<PathBuf> = if c.join(set).is_dir() {
            vec![c.join(set), c.clone()]
        } else {
            vec![c.clone()]
        };
        for p in candidates {
            if let Ok(s) = load_set(&p) {
                if s.set == set {
                    return Ok(s);
                }
                tried.push(format!("{} ({})", p.display(), s.set));
            }
        }
    }
    Err(LabError::Invalid(format!(
        "probe set {set:?} not found in the given corpora{}",
        if tried.is_empty() {
            String::new()
        } else {
            format!(" (found: {})", tried.join(", "))
        }
    )))
}

/// The held-out captures of [`BuildOptions::held_out`], one source per set, analysed here:
/// the compiler never reads them.
fn held_out_sources(dirs: &[PathBuf]) -> Result<Vec<Source>, CompileError> {
    let mut by_set: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for dir in dirs {
        let caps = Captures::load(std::slice::from_ref(dir))?;
        for m in &caps.meta {
            if !m.corpus.held_out {
                return Err(CompileError::Invalid(format!(
                    "{}: probe set {} is not held out (`held_out: true`)",
                    dir.display(),
                    m.corpus.set
                )));
            }
            by_set
                .entry(m.corpus.set.clone())
                .or_default()
                .push(dir.clone());
        }
    }
    by_set
        .into_values()
        .map(|dirs| {
            let captures = Captures::load(&dirs)?;
            let analysis = analyze(&captures, &AnalyzeOptions::default())?;
            Ok(Source {
                analysis,
                captures,
                analysis_path: None,
                capture_dirs: dirs,
            })
        })
        .collect()
}

/// A held-out probe that asks what a probe of a compiled set asks ([`essence`]) would measure
/// what the compiler remembers, not what it generalises.
fn refuse_repeats(
    held: &ProbeSet,
    compiled: &[ProbeSet],
    hosts: &[String],
) -> Result<(), CompileError> {
    for p in &held.probes {
        let mine = essence(p, hosts);
        for set in compiled {
            if let Some(q) = set
                .probes
                .iter()
                .find(|q| q.transport == p.transport && essence(q, hosts) == mine)
            {
                return Err(CompileError::Invalid(format!(
                    "held-out probe {}/{} asks what {}/{} asks: it is not held out",
                    held.set, p.id, set.set, q.id
                )));
            }
        }
    }
    Ok(())
}

/// A held-out capture measures the bundle only when it was taken from the same product and
/// version as the captures the bundle was compiled from.
fn refuse_other_product(held: &Source, sources: &[Source]) -> Result<(), CompileError> {
    let product = |s: &Source| -> BTreeSet<Option<(String, String)>> {
        s.captures
            .meta
            .iter()
            .map(|m| {
                let p = m.target.product.as_ref()?;
                let text = |k: &str| Some(p.get(k)?.as_str()?.to_ascii_lowercase());
                Some((text("name")?, text("version")?))
            })
            .collect()
    };
    let mine: BTreeSet<_> = sources.iter().flat_map(&product).collect();
    if let Some(other) = product(held).iter().find(|p| !mine.contains(*p)) {
        let words = |p: &Option<(String, String)>| {
            p.as_ref().map_or_else(
                || "an unnamed product".to_owned(),
                |(n, v)| format!("{n} {v}"),
            )
        };
        return Err(CompileError::Invalid(format!(
            "held-out set {} was captured from {}; the bundle comes from {}",
            held.analysis.corpus.set,
            words(other),
            mine.iter().map(words).collect::<Vec<_>>().join(", ")
        )));
    }
    Ok(())
}

/// Loads `bundle_dir` and starts its replica as [`build`] does, for programs that need it to
/// stay up (external tools): the plain port, and the TLS port when `tls_persona` is given and
/// `sources` reached a service over TLS. `persona` defaults to the bundle's illustrative one.
pub async fn serve(
    bundle_dir: &Path,
    sources: &[Source],
    persona: Option<serde_json::Value>,
    tls_persona: Option<&Path>,
    env: Arc<dyn Env>,
) -> Result<replica::Replica, CompileError> {
    let bundle = Bundle::load_dir(bundle_dir, &LoadOptions::default())
        .map_err(|e| CompileError::Bundle(e.to_string()))?;
    let persona = persona.unwrap_or_else(|| {
        illustrative_persona(bundle_dir).unwrap_or_else(|_| serde_json::json!({}))
    });
    let policy = replica::policy_of(&bundle).map_err(CompileError::Bundle)?;
    let tls = tls_persona
        .map(|path| load_tls_persona(&bundle, path))
        .transpose()?;
    let runtime = Arc::new(lab_runtime(Arc::new(bundle), persona, env.clone())?);
    let tls = match tls {
        Some(p) if !tls_services(sources.iter()).is_empty() => {
            Some(replica_tls(p.persona, sources.iter(), env.as_ref())?)
        }
        _ => None,
    };
    replica::start(runtime, policy, "rsh-lab", env, tls)
        .await
        .map_err(|e| CompileError::Lab(LabError::Invalid(format!("replica: {e}"))))
}

/// Builds `bundle` (a compiled bundle directory) and gates it against `sources`.
pub async fn build(
    bundle_dir: &Path,
    sources: &[Source],
    opts: &BuildOptions,
    env: Arc<dyn Env>,
) -> Result<BuildOutcome, CompileError> {
    if let Some(s) = sources.iter().find(|s| s.analysis.corpus.held_out) {
        return Err(CompileError::Invalid(format!(
            "probe set {} is held out: it cannot be a source of the profile",
            s.analysis.corpus.set
        )));
    }
    let held = held_out_sources(&opts.held_out)?;
    for h in &held {
        refuse_other_product(h, sources)?;
    }
    let hosts: Vec<String> = sources
        .iter()
        .flat_map(|s| s.captures.meta.iter().filter_map(|m| m.target.host.clone()))
        .collect();
    let compiled_sets: Vec<ProbeSet> = sources
        .iter()
        .map(|s| find_set(&opts.corpora, &s.analysis.corpus.set))
        .collect::<Result<_, _>>()?;
    let bundle = Bundle::load_dir(bundle_dir, &LoadOptions::default())
        .map_err(|e| CompileError::Bundle(e.to_string()))?;
    let digest = crate::util::sha256_hex(
        &std::fs::read(bundle_dir.join("manifest.yaml"))
            .map_err(|e| LabError::io(bundle_dir, e))?,
    );
    let persona = match &opts.persona {
        Some(p) => p.clone(),
        None => illustrative_persona(bundle_dir).unwrap_or_else(|_| serde_json::json!({})),
    };
    let policy = replica::policy_of(&bundle).map_err(CompileError::Bundle)?;
    let tls = opts
        .tls_persona
        .as_deref()
        .map(|path| load_tls_persona(&bundle, path))
        .transpose()?;
    let bundle = Arc::new(bundle);
    let runtime = Arc::new(lab_runtime(bundle.clone(), persona.clone(), env.clone())?);
    let tls_services = tls_services(sources.iter().chain(held.iter()));
    let (tls, tls_record) = match tls {
        Some(p) if !tls_services.is_empty() => (
            Some(replica_tls(
                p.persona,
                sources.iter().chain(held.iter()),
                env.as_ref(),
            )?),
            Some(p.record),
        ),
        _ => (None, None),
    };
    let rep = replica::start(runtime, policy, "rsh-lab", env.clone(), tls)
        .await
        .map_err(|e| CompileError::Lab(LabError::Invalid(format!("replica: {e}"))))?;
    let floor = if opts.timing {
        rep.calibrate(CALIBRATION_EXCHANGES).await.map_err(|e| {
            CompileError::Lab(LabError::Invalid(format!("replica calibration: {e}")))
        })?
    } else {
        std::time::Duration::ZERO
    };
    let mut diff_opts = opts.diff.clone();
    diff_opts.timing = opts.timing && opts.diff.timing;
    let addr = rep.addr();
    // A probe that needs a fresh server restarts the replica, never the reference.
    let fresh = {
        let (bundle, persona, env) = (bundle.clone(), persona.clone(), env.clone());
        rep.fresh_server(move || {
            lab_runtime(bundle.clone(), persona.clone(), env.clone()).map_err(|e| e.to_string())
        })
    };
    let compiled = compile_report(bundle_dir);
    let tier_of = |set: &str, probe: &str| -> String {
        compiled
            .as_ref()
            .and_then(|c| c.probes.iter().find(|p| p.set == set && p.probe == probe))
            .map_or_else(|| "uncompiled".to_owned(), |p| p.tier.clone())
    };
    let mut gate = opts.gate.clone();
    for n in NOT_MEASURED {
        if !gate.waive.iter().any(|w| w == n) {
            gate.waive.push(n.to_owned());
        }
    }
    std::fs::create_dir_all(&opts.captures_out).map_err(|e| LabError::io(&opts.captures_out, e))?;
    let mut sets = Vec::new();
    let mut floors: Vec<u64> = Vec::new();
    let mut corrections: Vec<i64> = Vec::new();
    let mut residuals: Vec<i64> = Vec::new();
    let mut by_class: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut class_floors_out: BTreeMap<String, (usize, i64)> = BTreeMap::new();
    let mut probes_out = Vec::new();
    let mut skipped = Vec::new();
    let mut diffs = Vec::new();
    let mut scores = Vec::new();
    let mut evidence = Evidence::default();
    let mut held_sets = Vec::new();
    let mut held_probes = Vec::new();
    // Answers and misses of the compiled sets, before the held-out ones are replayed.
    let mut counted = None;
    for (s, held_out) in sources
        .iter()
        .map(|s| (s, false))
        .chain(held.iter().map(|s| (s, true)))
    {
        if held_out {
            counted.get_or_insert_with(|| rep.counts());
        }
        let timing = opts.timing && !held_out;
        let an = &s.analysis;
        let set = find_set(&opts.corpora, &an.corpus.set)?;
        if set.sha256 != an.corpus.sha256 {
            return Err(CompileError::Invalid(format!(
                "probe set {} has sha256 {}, the analysis was built from {}",
                set.set, set.sha256, an.corpus.sha256
            )));
        }
        if held_out {
            refuse_repeats(&set, &compiled_sets, &hosts)?;
        }
        let Some(m0) = s.captures.meta.first() else {
            continue;
        };
        // Same requests as the reference: `{{target.host}}` keeps the reference's value; only
        // the address changes.
        let mut target = candidate_target(&m0.target, &persona, "replica");
        let names: Vec<String> = target.services.keys().cloned().collect();
        for name in names {
            let vhost = target.services.get(&name).map(|s| target.host_for(s));
            if let Some(svc) = target.services.get_mut(&name) {
                svc.vhost = vhost;
                svc.host = "127.0.0.1".into();
                svc.port = match rep.tls_addr() {
                    Some(tls) if tls_services.contains(&name) => tls.port(),
                    _ => addr.port(),
                };
            }
        }
        let mut selected = Vec::new();
        // Plain requests to a TLS service: the TLS layer answers them, no route is compiled.
        let mut to_tls_layer = BTreeSet::new();
        for p in &an.probes {
            let tier = tier_of(&an.corpus.set, &p.probe);
            let tls_service = tls_services.contains(&p.service);
            let tls_layer = tls_service
                && rep.tls_addr().is_some()
                && p.transport == TransportKind::Tcp
                && s.captures
                    .runs_of(&p.probe)
                    .iter()
                    .all(|r| r.run.tls.is_empty());
            let why = if p.transport == TransportKind::Udp {
                Some("over udp")
            } else if tls_service && rep.tls_addr().is_none() {
                Some("on a TLS service, and no TLS persona was given")
            } else if p.responses.is_empty() {
                Some("without a receive step (no response is observed)")
            } else if tier == "skipped" && !tls_layer {
                Some("not compiled")
            } else {
                None
            };
            match why {
                Some(why) => {
                    skipped.push(format!("{}/{}", an.corpus.set, p.probe));
                    let why = if held_out {
                        format!("{why} (held out)")
                    } else {
                        why.to_owned()
                    };
                    *evidence.skipped.entry(why).or_insert(0) += 1;
                }
                None => {
                    if tls_layer {
                        to_tls_layer.insert(p.probe.clone());
                    }
                    selected.push(p.probe.clone());
                }
            }
        }
        // What was captured must be what its target definition declares.
        for m in &s.captures.meta {
            if let Some(running) = &m.running {
                crate::reference::confirm(&m.target, running).map_err(CompileError::Lab)?;
            }
        }
        evidence.reference(s);
        if selected.is_empty() {
            evidence.corpus(held_out, &set, 0, 0, 0);
            continue;
        }
        if !held_out {
            evidence.services.extend(
                an.probes
                    .iter()
                    .filter(|p| selected.contains(&p.probe))
                    .filter_map(|p| set.probes.iter().find(|q| q.id == p.probe))
                    .map(|q| q.service.clone()),
            );
        }
        let mut copts = CaptureOptions::new(Condition {
            kind: ConditionKind::Immediate,
            label: "replica".into(),
            note: Some(format!("rsh-lab build of {}", bundle_dir.display())),
        });
        copts.reps = 1;
        copts.interval_ms = opts.interval_ms;
        copts.probes = selected.clone();
        copts.fresh = Some(fresh.clone());
        // One capture per repetition. The floor (overhead the rig sees on top of a padded
        // answer) is measured on the replica's real answers: after each repetition, every
        // answer's first byte seen by the rig minus its target delay, plus the floor then in
        // use, is one sample of the true floor; the next repetition uses the median of all
        // samples so far. A warm-up repetition, captured and discarded, supplies the first
        // samples; it runs on the floor measured through the rig on a fixed reply, which is
        // measured before every repetition and reported.
        let mut dirs = Vec::new();
        if timing {
            let mut insitu: Vec<i64> = Vec::new();
            // Per timing class: floor samples; per route: how many answers of each class it gave.
            let mut insitu_by_class: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            let mut route_classes: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
            let class_of = |probe: &str| -> Option<String> {
                an.probes
                    .iter()
                    .find(|p| p.probe == probe)
                    .map(|p| p.route_class.clone())
            };
            let warmup_root = opts.captures_out.join(".warmup");
            for k in 0..=opts.reps.max(1) {
                let warmup = k == 0;
                let f = calibrate_with_rig(
                    &rep,
                    &set,
                    &target,
                    &tls_services,
                    env.clone(),
                    &opts.captures_out,
                )
                .await?;
                let f_us = i64::try_from(f.as_micros()).unwrap_or(i64::MAX);
                let used_us = median_i64(&insitu).unwrap_or(f_us).max(0);
                let corr = used_us.saturating_sub(f_us);
                rep.set_floor(std::time::Duration::from_micros(
                    u64::try_from(used_us).unwrap_or(0),
                ));
                let floors_now = if opts.class_floors {
                    class_floor_corrections(
                        &insitu_by_class,
                        used_us,
                        opts.class_floor_min_samples.max(1),
                    )
                } else {
                    BTreeMap::new()
                };
                rep.set_route_floors(route_corrections(&route_classes, &floors_now));
                let _ = rep.take_first_answers();
                let root = if warmup {
                    warmup_root.as_path()
                } else {
                    opts.captures_out.as_path()
                };
                let dir = capture(&set, &target, &copts, env.clone(), root).await?;
                let paired = answer_residuals(&dir, &rep.take_first_answers())?;
                let res: Vec<i64> = paired.iter().map(|a| a.residual_us).collect();
                // Floor each answer actually had: its residual plus the floor it was padded with.
                for a in &paired {
                    let had = a
                        .residual_us
                        .saturating_add(i64::try_from(a.floor_us).unwrap_or(i64::MAX));
                    insitu.push(had);
                    if let Some(c) = class_of(&a.probe) {
                        insitu_by_class.entry(c.clone()).or_default().push(had);
                        *route_classes
                            .entry(a.route.clone())
                            .or_default()
                            .entry(c)
                            .or_default() += 1;
                    }
                }
                if warmup {
                    let _ = std::fs::remove_dir_all(&warmup_root);
                    continue;
                }
                class_floors_out = floors_now;
                for a in &paired {
                    if let Some(c) = class_of(&a.probe) {
                        by_class.entry(c).or_default().push(a.residual_us);
                    }
                }
                floors.push(u64::try_from(f_us).unwrap_or(0));
                corrections.push(corr);
                residuals.push(median_i64(&res).unwrap_or(0));
                dirs.push(dir);
            }
        } else {
            for _ in 0..opts.reps.max(1) {
                dirs.push(capture(&set, &target, &copts, env.clone(), &opts.captures_out).await?);
            }
        }
        let Some(dir) = dirs.first().cloned() else {
            continue;
        };
        let caps = Captures::load(&dirs)?;
        // Byte parity and timing over the replayed probes only: skipped probes are not
        // measured, and their response times must not enter a shared route class.
        let mut replayed = an.clone();
        replayed.probes.retain(|p| selected.contains(&p.probe));
        replayed.fields.retain(|f| selected.contains(&f.probe));
        let mut set_diff_opts = diff_opts.clone();
        set_diff_opts.timing &= !held_out;
        set_diff_opts.tls_flights = flights(s, &to_tls_layer);
        let d = diff(&replayed, &caps, &set_diff_opts);
        let prints = if rep.tls_addr().is_some() && !held_out {
            let ids: BTreeSet<String> = selected.iter().cloned().collect();
            let mut reference = Observed::load(&s.capture_dirs)?;
            let mut candidate = Observed::load(&dirs)?;
            reference.retain_probes(&ids);
            candidate.retain_probes(&ids);
            Some(compare_fingerprints(&reference, &candidate))
        } else {
            None
        };
        let sc = score_with(
            &d,
            None,
            Measured {
                fingerprints: prints.as_ref(),
                consistency: None,
            },
            &gate,
        );
        if let Some(f) = &prints {
            evidence
                .fingerprints
                .push((an.corpus.set.clone(), f.clone()));
        }
        for p in &d.probes {
            if !selected.contains(&p.probe) {
                continue;
            }
            let compiled_tier = if to_tls_layer.contains(&p.probe) {
                "tls".to_owned()
            } else {
                tier_of(&an.corpus.set, &p.probe)
            };
            let tier = if p.passed
                && matches!(
                    compiled_tier.as_str(),
                    "exact" | "parametric" | "class" | "policy" | "tls"
                ) {
                compiled_tier.clone()
            } else {
                "failed".to_owned()
            };
            let compiled_tier = if held_out {
                "held-out".to_owned()
            } else {
                compiled_tier
            };
            let tier = if held_out && p.passed {
                "held-out".to_owned()
            } else {
                tier
            };
            if held_out {
                &mut held_probes
            } else {
                &mut probes_out
            }
            .push(ProbeOutcome {
                set: an.corpus.set.clone(),
                probe: p.probe.clone(),
                tier,
                compiled: compiled_tier,
                first_difference: (!p.passed).then(|| first_difference(p)),
            });
        }
        let replayed_ok = d
            .probes
            .iter()
            .filter(|p| p.passed && selected.contains(&p.probe))
            .count();
        evidence.corpus(held_out, &set, selected.len(), replayed_ok, dirs.len());
        if held_out {
            evidence.held_out_reference_ok &= d.reference_ok;
        } else {
            evidence.reference_ok &= d.reference_ok;
            evidence.timing.push(d.timing_passed);
            evidence
                .reference_captures
                .extend(s.capture_dirs.iter().cloned());
            evidence.replica_captures.extend(dirs.iter().cloned());
        }
        let outcome = SetOutcome {
            set: an.corpus.set.clone(),
            captures: dir,
            rep_captures: dirs,
            probes: selected.len(),
            byte_parity: format!("{}/{}", d.byte_parity.passed, d.byte_parity.total),
            timing: match d.timing_passed {
                Some(true) => "passed".into(),
                Some(false) => "failed".into(),
                None => "not measured".into(),
            },
            verdict: sc.verdict,
            components: sc
                .components
                .iter()
                .map(|c| {
                    format!(
                        "{}: {}",
                        c.name,
                        match c.state {
                            ComponentState::Passed => "passed",
                            ComponentState::Failed => "failed",
                            ComponentState::NotMeasured => "not measured",
                            ComponentState::Waived => "not measured (waived)",
                        }
                    )
                })
                .collect(),
        };
        if held_out {
            held_sets.push(outcome);
        } else {
            sets.push(outcome);
            diffs.push(d);
            scores.push(sc);
        }
    }
    let (answers, misses) = counted.unwrap_or_else(|| rep.counts());
    rep.stop();
    let verdict = if sets.is_empty() {
        GateVerdict::Incomplete
    } else if sets.iter().any(|s| s.verdict == GateVerdict::Fail) {
        GateVerdict::Fail
    } else if sets.iter().all(|s| s.verdict == GateVerdict::Pass) {
        GateVerdict::Pass
    } else {
        GateVerdict::Incomplete
    };
    let mut measurement = evidence.measure(opts, env.as_ref(), answers, misses)?;
    measurement.tls_personas = tls_record.into_iter().collect();
    // What was replayed, not what the directory holds by now.
    bundle
        .content_sha256()
        .clone_into(&mut measurement.content_sha256);
    let checks: Vec<(GateCheck, CheckState, String)> = GateCheck::ALL
        .into_iter()
        .filter_map(|c| {
            measurement
                .checks
                .get(&c)
                .map(|r| (c, r.state, r.detail.clone()))
        })
        .collect();
    let not_measured: Vec<String> = measurement.not_measured.clone();
    let mut digest = digest;
    let mut release_gate = String::new();
    let mut release_reasons = Vec::new();
    let mut signature_removed = false;
    if opts.record {
        let recorded = record_gate(bundle_dir, measurement)
            .map_err(|e| CompileError::Bundle(e.to_string()))?;
        signature_removed = recorded.signature_removed;
        digest = recorded.digest;
        let bundle = Bundle::load_dir(bundle_dir, &LoadOptions::default())
            .map_err(|e| CompileError::Bundle(e.to_string()))?;
        let release = bundle.gate_verdict(&GatePolicy::default());
        release_gate = match release.status {
            rsh_profile::GateStatus::Passed => "passed",
            rsh_profile::GateStatus::NotMeasured => "not measured",
            rsh_profile::GateStatus::Incomplete => "incomplete",
            rsh_profile::GateStatus::Failed(_) => "failed",
        }
        .to_owned();
        release_reasons = release.reasons();
        update_provenance_digest(bundle_dir, &digest)?;
    }
    Ok(BuildOutcome {
        report: BuildReport {
            schema: BUILD_SCHEMA.into(),
            bundle: bundle_dir.to_path_buf(),
            bundle_digest: digest,
            replica: addr.to_string(),
            floor_us: {
                let mut f = floors.clone();
                f.sort_unstable();
                f.get(f.len() / 2)
                    .copied()
                    .unwrap_or_else(|| u64::try_from(floor.as_micros()).unwrap_or(u64::MAX))
            },
            floors_us: floors,
            floor_corrections_us: corrections,
            residuals_us: residuals,
            residuals_by_class_us: by_class
                .iter()
                .map(|(c, v)| (c.clone(), (v.len(), median_i64(v).unwrap_or(0))))
                .collect(),
            floor_mode: if !opts.timing {
                String::new()
            } else if opts.class_floors {
                "per-class".into()
            } else {
                "global".into()
            },
            class_floors_us: class_floors_out,
            sets,
            held_out: held_sets,
            held_out_probes: held_probes,
            probes: probes_out,
            skipped,
            not_measured,
            answers,
            misses,
            verdict,
            timing: opts.timing,
            checks,
            release_gate,
            release_reasons,
            signature_removed,
        },
        diffs,
        scores,
    })
}

/// The provenance sidecar names the bundle it explains: keep it naming this one.
fn update_provenance_digest(bundle_dir: &Path, digest: &str) -> Result<(), CompileError> {
    let Ok(mut prov) = crate::compiler::load_provenance(bundle_dir) else {
        return Ok(());
    };
    prov.bundle_digest = digest.to_owned();
    let path = bundle_dir.join(SIDECAR_DIR).join("provenance.json");
    let text = serde_json::to_vec(&prov).map_err(LabError::from)?;
    std::fs::write(&path, text).map_err(|e| LabError::io(&path, e))?;
    Ok(())
}

/// What the replay of every source showed, turned into the measurement recorded in the bundle.
struct Evidence {
    /// Fingerprint comparison of each replayed set, when a TLS surface was.
    fingerprints: Vec<(String, FingerprintReport)>,
    references: Vec<MeasuredReference>,
    corpus: Vec<MeasuredCorpus>,
    held_out: Vec<MeasuredCorpus>,
    held_out_reference_ok: bool,
    skipped: BTreeMap<String, usize>,
    services: BTreeSet<String>,
    reference_ok: bool,
    /// `timing_passed` of each replayed set.
    timing: Vec<Option<bool>>,
    reference_captures: Vec<PathBuf>,
    replica_captures: Vec<PathBuf>,
}

impl Default for Evidence {
    fn default() -> Self {
        Self {
            fingerprints: Vec::new(),
            references: Vec::new(),
            corpus: Vec::new(),
            held_out: Vec::new(),
            held_out_reference_ok: true,
            skipped: BTreeMap::new(),
            services: BTreeSet::new(),
            reference_ok: true,
            timing: Vec::new(),
            reference_captures: Vec::new(),
            replica_captures: Vec::new(),
        }
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn check(state: CheckState, value: Option<f64>, detail: impl Into<String>) -> CheckRecord {
    CheckRecord {
        state,
        value,
        detail: detail.into(),
    }
}

fn passed_if(ok: bool) -> CheckState {
    if ok {
        CheckState::Passed
    } else {
        CheckState::Failed
    }
}

/// The reference installations a set of captures was taken from, one entry per
/// (reference, variant, image), appended to `into`. An image is named only when Docker said,
/// while capturing, that it was what answered.
pub(crate) fn add_references(into: &mut Vec<MeasuredReference>, captures: &Captures) {
    for m in &captures.meta {
        let product = m.target.product.as_ref();
        let text = |key: &str| {
            product
                .and_then(|p| p.get(key))
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        };
        let r = MeasuredReference {
            id: m.target.ref_id.clone(),
            variant: Some(m.target.variant.clone()),
            version: text("version"),
            image: m
                .running
                .as_ref()
                .map(|r| match crate::reference::declared_image(&m.target) {
                    Some(d) if d.contains('@') => d.to_owned(),
                    _ => format!("{}@{}", r.name, r.id),
                }),
            captured: Some(m.created_at.clone()),
        };
        if !into
            .iter()
            .any(|x| x.id == r.id && x.variant == r.variant && x.image == r.image)
        {
            into.push(r);
        }
    }
}

impl Evidence {
    /// Fingerprints over every replayed set: measured only when a TLS surface was.
    fn fingerprint_check(&self) -> CheckRecord {
        let (mut checked, mut passed) = (0usize, 0usize);
        let mut kinds = BTreeSet::new();
        let mut failed = BTreeSet::new();
        for (set, f) in &self.fingerprints {
            checked += f.checked;
            passed += f.passed;
            kinds.extend(f.kinds.iter().cloned());
            failed.extend(
                f.items
                    .iter()
                    .filter(|i| !i.passed)
                    .map(|i| format!("{set}/{} {}", i.probe, i.kind)),
            );
        }
        if checked == 0 {
            return check(
                CheckState::NotMeasured,
                None,
                "no TLS or SSH surface was replayed; TCP/IP fingerprints are not compared",
            );
        }
        let kinds: Vec<String> = kinds.into_iter().collect();
        let mut detail = format!(
            "{passed}/{checked} probe fingerprints equal ({}; JA4S not computed; TCP/IP not \
             compared)",
            kinds.join(", ")
        );
        if let Some(first) = failed.iter().next() {
            detail.push_str(&format!("; first difference: {first}"));
        }
        check(
            passed_if(passed == checked),
            Some(passed as f64 / checked as f64),
            detail,
        )
    }

    fn reference(&mut self, s: &Source) {
        add_references(&mut self.references, &s.captures);
    }

    fn corpus(
        &mut self,
        held_out: bool,
        set: &ProbeSet,
        replayed: usize,
        passed: usize,
        reps: usize,
    ) {
        let into = if held_out {
            &mut self.held_out
        } else {
            &mut self.corpus
        };
        into.push(MeasuredCorpus {
            set: set.set.clone(),
            version: set.version,
            sha256: set.sha256.clone(),
            probes: count(set.probes.len()),
            replayed: count(replayed),
            passed: count(passed),
            repetitions: count(reps),
        });
    }

    fn measure(
        &self,
        opts: &BuildOptions,
        env: &dyn Env,
        answers: u64,
        misses: u64,
    ) -> Result<GateMeasurement, CompileError> {
        let mut checks = indexmap::IndexMap::new();
        let left_out: usize = self.skipped.values().sum();
        checks.insert(
            GateCheck::Bytes,
            parity(
                &self.corpus,
                self.reference_ok,
                "no probe was replayed",
                |passed, replayed| {
                    let mut detail = format!(
                        "{passed}/{replayed} probes byte-identical after normalisation; replica \
                         answers {answers}, misses {misses}"
                    );
                    if left_out > 0 {
                        detail.push_str(&format!("; {left_out} more probes were not replayed"));
                    }
                    detail
                },
            ),
        );
        checks.insert(
            GateCheck::Generalisation,
            parity(
                &self.held_out,
                self.held_out_reference_ok,
                "no held-out probe set was replayed",
                |passed, replayed| {
                    format!(
                        "{passed}/{replayed} held-out probes, which the compiler never saw, \
                         byte-identical after normalisation"
                    )
                },
            ),
        );
        checks.insert(
            GateCheck::Tools,
            check(CheckState::NotMeasured, None, "build runs no external tool"),
        );
        checks.insert(GateCheck::Fingerprints, self.fingerprint_check());
        checks.insert(
            GateCheck::Detectors,
            check(
                CheckState::NotMeasured,
                None,
                "rsh-lab runs no honeypot detector",
            ),
        );
        let consistency = if self.services.len() < 2 {
            check(
                CheckState::NotMeasured,
                None,
                "one service was replayed: no cross-service relation to compare",
            )
        } else {
            let reference = Observed::load(&self.reference_captures)?;
            let replica = Observed::load(&self.replica_captures)?;
            let c = compare_consistency(&reference, &replica);
            if c.checked == 0 {
                check(
                    CheckState::NotMeasured,
                    None,
                    "the services of the reference share no fact",
                )
            } else {
                check(
                    passed_if(c.passed == c.checked),
                    Some((c.checked - c.passed) as f64),
                    format!(
                        "{}/{} relations between {} services kept",
                        c.passed,
                        c.checked,
                        self.services.len()
                    ),
                )
            }
        };
        checks.insert(GateCheck::Consistency, consistency);
        let timing = if !opts.timing || !opts.diff.timing {
            check(
                CheckState::NotMeasured,
                None,
                "response times were not measured",
            )
        } else if self.timing.contains(&Some(false)) {
            check(CheckState::Failed, None, "a timing family failed")
        } else if self.timing.is_empty() || self.timing.iter().any(Option::is_none) {
            check(
                CheckState::NotMeasured,
                None,
                "not enough samples in every replayed set",
            )
        } else {
            check(
                CheckState::Passed,
                None,
                format!(
                    "timing families of {} set(s) passed at family-wise level {}",
                    self.timing.len(),
                    opts.diff.timing_alpha
                ),
            )
        };
        checks.insert(GateCheck::Timing, timing);
        // What was compared over the replayed corpus covers only what was replayed.
        let incomplete = self.corpus.iter().any(|c| c.replayed < c.probes);
        for c in [
            GateCheck::Consistency,
            GateCheck::Fingerprints,
            GateCheck::Timing,
        ] {
            if incomplete
                && let Some(r) = checks.get_mut(&c)
                && r.state == CheckState::Passed
            {
                r.state = CheckState::Incomplete;
                r.detail.push_str("; over part of the corpus only");
            }
        }
        let mut not_measured: Vec<String> = GateCheck::ALL
            .into_iter()
            .filter_map(|c| {
                checks
                    .get(&c)
                    .filter(|r| r.state == CheckState::NotMeasured)
                    .map(|r| format!("{c}: {}", r.detail))
            })
            .collect();
        for (why, n) in &self.skipped {
            not_measured.push(format!("{n} probe(s) {why} not replayed"));
        }
        for r in self.references.iter().filter(|r| r.image.is_none()) {
            not_measured.push(format!(
                "reference {} {}: its image was not confirmed with Docker",
                r.id,
                r.variant.as_deref().unwrap_or("")
            ));
        }
        Ok(GateMeasurement {
            at: crate::capture::rfc3339(env),
            by: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
            // Filled by the caller, which holds the bundle.
            content_sha256: String::new(),
            references: self.references.clone(),
            // Filled by the caller, which loaded them.
            tls_personas: Vec::new(),
            corpus: self.corpus.clone(),
            held_out: self.held_out.clone(),
            checks,
            not_measured,
        })
    }
}

/// The record of a byte-parity check over `sets`: passed only when every probe of every set was
/// replayed and matched.
fn parity(
    sets: &[MeasuredCorpus],
    reference_ok: bool,
    none: &str,
    detail: impl Fn(u64, u64) -> String,
) -> CheckRecord {
    let replayed: u64 = sets.iter().map(|c| u64::from(c.replayed)).sum();
    let passed: u64 = sets.iter().map(|c| u64::from(c.passed)).sum();
    if replayed == 0 {
        return check(CheckState::NotMeasured, None, none);
    }
    let mut detail = detail(passed, replayed);
    if !reference_ok {
        detail.push_str("; the reference analysis has unexplained issues");
    }
    let state = if passed != replayed || !reference_ok {
        CheckState::Failed
    } else if let Some(c) = sets.iter().find(|c| c.replayed < c.probes) {
        detail.push_str(&format!(
            "; only {} of the {} probes of set {} were replayed",
            c.replayed, c.probes, c.set
        ));
        CheckState::Incomplete
    } else {
        CheckState::Passed
    };
    check(state, Some(passed as f64 / replayed as f64), detail)
}

/// Median of signed values (upper median), `None` when empty.
fn median_i64(v: &[i64]) -> Option<i64> {
    let mut v = v.to_vec();
    v.sort_unstable();
    v.get(v.len() / 2).copied()
}

/// Most answers paired per repetition.
const MAX_RESIDUALS: usize = 1 << 20;

/// One answer paired with the rig's measurement of it.
struct Paired {
    probe: String,
    /// First byte measured by the rig minus the target delay (µs).
    residual_us: i64,
    /// Floor the replica padded this answer with (µs).
    floor_us: u64,
    route: String,
}

/// Per timing class with at least `min` floor samples: its floor (median sample) minus the
/// base floor `base_us`, with the number of samples.
fn class_floor_corrections(
    samples: &BTreeMap<String, Vec<i64>>,
    base_us: i64,
    min: usize,
) -> BTreeMap<String, (usize, i64)> {
    samples
        .iter()
        .filter(|(_, v)| v.len() >= min)
        .filter_map(|(c, v)| {
            median_i64(v).map(|m| (c.clone(), (v.len(), m.max(0).saturating_sub(base_us))))
        })
        .collect()
}

/// Floor correction per route: that of the timing class it answered most often (ties: the
/// first class by name); routes of a class without a floor of its own get none.
fn route_corrections(
    route_classes: &BTreeMap<String, BTreeMap<String, usize>>,
    class_floors: &BTreeMap<String, (usize, i64)>,
) -> std::collections::HashMap<String, i64> {
    let mut out = std::collections::HashMap::new();
    for (route, classes) in route_classes {
        let mut best: Option<(&String, usize)> = None;
        for (c, n) in classes {
            if best.is_none_or(|(_, bn)| *n > bn) {
                best = Some((c, *n));
            }
        }
        if let Some((c, _)) = best
            && let Some((_, corr)) = class_floors.get(c)
        {
            out.insert(route.clone(), *corr);
        }
    }
    out
}

/// For every run of the capture in `dir` whose client address has a noted first answer: the
/// probe, the first byte time the rig measured for its first answered `recv` step minus that
/// answer's target (µs), the floor it was padded with and the route.
fn answer_residuals(
    dir: &Path,
    delays: &std::collections::HashMap<std::net::SocketAddr, replica::FirstAnswer>,
) -> Result<Vec<Paired>, CompileError> {
    let caps = Captures::load(&[dir.to_path_buf()])?;
    let mut out = Vec::new();
    for r in &caps.runs {
        if out.len() >= MAX_RESIDUALS {
            break;
        }
        let Some(target) = r
            .run
            .client
            .as_deref()
            .and_then(|c| c.parse::<std::net::SocketAddr>().ok())
            .and_then(|a| delays.get(&a))
        else {
            continue;
        };
        let Some(measured) = r
            .run
            .steps
            .iter()
            .filter(|s| s.kind == "recv")
            .find_map(|s| s.response_us)
        else {
            continue;
        };
        let m = i64::try_from(measured).unwrap_or(i64::MAX);
        let t = i64::try_from(target.delay_us).unwrap_or(i64::MAX);
        out.push(Paired {
            probe: r.run.probe.clone(),
            residual_us: m.saturating_sub(t),
            floor_us: target.floor_us,
            route: target.route.clone(),
        });
    }
    Ok(out)
}

/// Measures the replica's first-byte floor as the capture rig sees it: `RIG_CALIBRATION_EXCHANGES`
/// runs of a one-request probe against the replica in calibration mode (fixed reply padded to
/// [`replica::CALIBRATION_DELAY`]); the floor is their median first-byte time minus that delay.
/// The calibration capture is deleted once read.
async fn calibrate_with_rig(
    rep: &replica::Replica,
    set: &ProbeSet,
    target: &TargetDef,
    tls_services: &BTreeSet<String>,
    env: Arc<dyn Env>,
    scratch: &Path,
) -> Result<std::time::Duration, CompileError> {
    // The calibration request is plain: it goes to a plain service.
    let service = set
        .probes
        .iter()
        .find(|p| p.transport == TransportKind::Tcp && !tls_services.contains(&p.service))
        .map_or_else(|| "http".to_owned(), |p| p.service.clone());
    let probe = Probe {
        id: CALIBRATION_PROBE.into(),
        description: Some("replica floor calibration".into()),
        tags: Vec::new(),
        transport: TransportKind::Tcp,
        service,
        steps: vec![
            Step::SendBytes(b"GET / HTTP/1.1\r\nHost: calibration\r\n\r\n".to_vec()),
            Step::Recv(RecvSpec {
                until: Until::Close,
                timeout_ms: 5000,
                ..RecvSpec::default()
            }),
        ],
        file: PathBuf::new(),
        fresh_server: false,
    };
    let cal = ProbeSet {
        set: format!("{}-calibration", set.set),
        version: 1,
        format: 1,
        description: None,
        held_out: false,
        probes: vec![probe],
        files: Vec::new(),
        sha256: String::new(),
    };
    let mut copts = CaptureOptions::new(Condition {
        kind: ConditionKind::Immediate,
        label: "calibration".into(),
        note: None,
    });
    copts.reps = RIG_CALIBRATION_EXCHANGES;
    let root = scratch.join(".calibration");
    rep.set_calibrating(true);
    let dir = capture(&cal, target, &copts, env, &root).await;
    rep.set_calibrating(false);
    let dir = dir?;
    let caps = Captures::load(std::slice::from_ref(&dir));
    let _ = std::fs::remove_dir_all(&root);
    let caps = caps?;
    let mut v: Vec<u64> = caps
        .runs
        .iter()
        .filter_map(|r| r.run.step(1).and_then(|s| s.response_us))
        .collect();
    v.sort_unstable();
    let Some(&median) = v.get(v.len() / 2) else {
        return Err(CompileError::Lab(LabError::Invalid(
            "replica calibration: no answer through the rig".into(),
        )));
    };
    Ok(std::time::Duration::from_micros(median).saturating_sub(replica::CALIBRATION_DELAY))
}

/// Markdown rendering of a build report.
pub fn markdown(r: &BuildReport) -> String {
    let mut s = String::from("# Build\n\n");
    let floor = if r.timing {
        format!(" (floor {} µs)", r.floor_us)
    } else {
        String::new()
    };
    s.push_str(&format!(
        "Bundle `{}` (manifest {}), replica {}{floor}: **{:?}**. Runtime answers {}, misses {}.\n\n",
        r.bundle.display(),
        r.bundle_digest.get(..12).unwrap_or("-"),
        r.replica,
        r.verdict,
        r.answers,
        r.misses
    ));
    if !r.timing {
        s.push_str(
            "Timing: not measured (response times were not compared; run with `--timing`).\n\n",
        );
    }
    if !r.checks.is_empty() {
        s.push_str("| check | recorded in the bundle | detail |\n|---|---|---|\n");
        for (c, state, detail) in &r.checks {
            s.push_str(&format!(
                "| {c} | {state} | {} |\n",
                detail.replace('|', "\\|")
            ));
        }
        s.push('\n');
    }
    if !r.release_gate.is_empty() {
        s.push_str(&format!("Release gate: **{}**.\n\n", r.release_gate));
    }
    if !r.floors_us.is_empty() {
        s.push_str(&format!(
            "Floor measured through the capture rig before each repetition (µs): {}.\n\n",
            r.floors_us
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !r.floor_corrections_us.is_empty() {
        let join = |v: &[i64]| v.iter().map(i64::to_string).collect::<Vec<_>>().join(", ");
        s.push_str(&format!(
            "Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): {}.\n\nMedian of first byte measured minus target delay, per repetition (µs): {}.\n\n",
            join(&r.floor_corrections_us),
            join(&r.residuals_us)
        ));
    }
    if !r.residuals_by_class_us.is_empty() {
        let mut v: Vec<(&String, &(usize, i64))> = r.residuals_by_class_us.iter().collect();
        v.sort_by_key(|(c, (_, m))| (std::cmp::Reverse(m.unsigned_abs()), (*c).clone()));
        s.push_str(&format!(
            "Timing classes furthest from their targets (answers, median first byte − target, µs): {}.\n\n",
            v.iter()
                .take(10)
                .map(|(c, (n, m))| format!("{c} ({n}, {m})"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if r.floor_mode == "per-class" {
        let mut v: Vec<(&String, &(usize, i64))> = r.class_floors_us.iter().collect();
        v.sort_by_key(|(c, (_, m))| (std::cmp::Reverse(m.unsigned_abs()), (*c).clone()));
        s.push_str(&format!(
            "Floors: per class. {} classes padded to a floor of their own in the last repetition; largest corrections to the base floor (floor samples, µs): {}.\n\n",
            r.class_floors_us.len(),
            if v.is_empty() {
                "none".to_owned()
            } else {
                v.iter()
                    .take(10)
                    .map(|(c, (n, m))| format!("{c} ({n}, {m:+})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ));
    } else if !r.floor_mode.is_empty() {
        s.push_str("Floors: one base floor for every answer.\n\n");
    }
    for set in &r.sets {
        s.push_str(&format!(
            "- {}: byte parity {}, timing {}, gate {:?} ({})\n",
            set.set,
            set.byte_parity,
            set.timing,
            set.verdict,
            set.components.join("; ")
        ));
    }
    let mut tiers: BTreeMap<&str, usize> = BTreeMap::new();
    for p in &r.probes {
        *tiers.entry(p.tier.as_str()).or_insert(0) += 1;
    }
    s.push_str(&format!(
        "\nProbes: {}.\n",
        tiers
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let failed: Vec<&ProbeOutcome> = r.probes.iter().filter(|p| p.tier == "failed").collect();
    if !failed.is_empty() {
        s.push_str("\n| probe | compiled | first difference |\n|---|---|---|\n");
        for p in failed {
            s.push_str(&format!(
                "| {}/{} | {} | {} |\n",
                p.set,
                p.probe,
                p.compiled,
                p.first_difference
                    .as_deref()
                    .unwrap_or("-")
                    .replace('|', "\\|")
            ));
        }
    }
    if !r.skipped.is_empty() {
        s.push_str(&format!(
            "\nNot replayed (not HTTP over TCP): {}\n",
            r.skipped.len()
        ));
    }
    if !r.held_out.is_empty() {
        s.push_str("\n## Held-out probes\n\nProbes the compiler never saw.\n\n");
        for set in &r.held_out {
            s.push_str(&format!("- {}: byte parity {}\n", set.set, set.byte_parity));
        }
        let differing: Vec<&ProbeOutcome> = r
            .held_out_probes
            .iter()
            .filter(|p| p.first_difference.is_some())
            .collect();
        if !differing.is_empty() {
            s.push_str("\n| probe | first difference |\n|---|---|\n");
            for p in differing {
                s.push_str(&format!(
                    "| {}/{} | {} |\n",
                    p.set,
                    p.probe,
                    p.first_difference
                        .as_deref()
                        .unwrap_or("-")
                        .replace('|', "\\|")
                ));
            }
        }
    }
    s.push_str(&format!("\nNot measured: {}.\n", r.not_measured.join("; ")));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_not_replayed_is_said_and_is_not_a_pass() {
        let mut e = Evidence::default();
        e.corpus.push(MeasuredCorpus {
            set: "s".into(),
            version: 1,
            sha256: "0".repeat(64),
            probes: 3,
            replayed: 2,
            passed: 2,
            repetitions: 1,
        });
        e.skipped.insert("over tls".into(), 1);
        let opts = BuildOptions::new(Vec::new(), PathBuf::new());
        let m = e.measure(&opts, &rsh_base::SystemEnv::new(), 2, 0).unwrap();
        let named = "1 probe(s) over tls not replayed";
        assert!(
            m.not_measured.iter().any(|n| n == named),
            "{:?}",
            m.not_measured
        );
        for (check, record) in &m.checks {
            // Two of the three probes matched: over part of a set that is no pass.
            if *check == GateCheck::Bytes {
                assert_eq!(record.state, CheckState::Incomplete);
                assert!(record.detail.contains("1 more probes were not replayed"));
                assert!(record.detail.contains("only 2 of the 3 probes"));
            } else {
                assert_eq!(record.state, CheckState::NotMeasured, "{check}");
            }
        }
    }

    #[test]
    fn a_check_passes_only_over_every_probe_of_its_sets() {
        let set = |probes, replayed, passed| MeasuredCorpus {
            set: "s".into(),
            version: 1,
            sha256: "0".repeat(64),
            probes,
            replayed,
            passed,
            repetitions: 1,
        };
        let state =
            |sets: &[MeasuredCorpus], ok| parity(sets, ok, "none", |_, _| String::new()).state;
        assert_eq!(state(&[set(3, 3, 3)], true), CheckState::Passed);
        assert_eq!(state(&[set(100, 1, 1)], true), CheckState::Incomplete);
        assert_eq!(
            state(&[set(3, 3, 3), set(2, 0, 0)], true),
            CheckState::Incomplete
        );
        assert_eq!(state(&[set(3, 2, 1)], true), CheckState::Failed);
        assert_eq!(state(&[set(3, 3, 3)], false), CheckState::Failed);
        assert_eq!(state(&[set(3, 0, 0)], true), CheckState::NotMeasured);
        assert_eq!(state(&[], true), CheckState::NotMeasured);
    }

    #[test]
    fn a_held_out_capture_of_another_product_or_version_is_refused() {
        use crate::analysis::tests::{T0, meta, one, run};
        let source = |product: Option<(&str, &str)>| {
            let mut captures = Captures::default();
            let mut m = meta("a", "A", ConditionKind::Immediate, &[]);
            Arc::make_mut(&mut m.target).product = product
                .map(|(name, version)| serde_json::json!({"name": name, "version": version}));
            captures.meta.push(m);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned();
            captures.runs.push(run(
                0,
                1,
                "p",
                T0,
                &one("GET / HTTP/1.1\r\n\r\n", resp),
                &[],
            ));
            Source {
                analysis: analyze(&captures, &AnalyzeOptions::default()).unwrap(),
                captures,
                analysis_path: None,
                capture_dirs: Vec::new(),
            }
        };
        let sources = [source(Some(("nginx", "1.30.9")))];
        assert!(refuse_other_product(&source(Some(("Nginx", "1.30.9"))), &sources).is_ok());
        for other in [Some(("nginx", "1.28.3")), Some(("httpd", "1.30.9")), None] {
            let e = refuse_other_product(&source(other), &sources)
                .unwrap_err()
                .to_string();
            assert!(e.contains("the bundle comes from nginx 1.30.9"), "{e}");
        }
        // Targets that name no product (test fixtures) are held together.
        assert!(refuse_other_product(&source(None), &[source(None)]).is_ok());
    }

    #[test]
    fn a_held_out_probe_must_not_send_what_a_compiled_probe_sends() {
        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str, path: &str, held: bool| {
            let file = dir.path().join(format!("{name}.yaml"));
            std::fs::write(
                &file,
                format!(
                    "set: {name}\nversion: 1\nheld_out: {held}\nprobes:\n  - id: p-{name}\n    \
                     service: http\n    steps:\n      - send: \"GET {path} HTTP/1.1\\r\\n\\r\\n\"\n      \
                     - recv: {{ until: idle }}\n"
                ),
            )
            .unwrap();
            load_set(&file).unwrap()
        };
        let compiled = load("seen", "/", false);
        let fresh = load("held-new", "/other", true);
        assert!(fresh.held_out && !compiled.held_out);
        assert!(refuse_repeats(&fresh, std::slice::from_ref(&compiled), &[]).is_ok());
        let repeat = load("held-same", "/", true);
        let err = refuse_repeats(&repeat, std::slice::from_ref(&compiled), &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("not held out"), "{err}");
        // A near copy: the same request in another casing, from another client.
        let asked = |name: &str, held: bool, host: &str, extra: &str| {
            let file = dir.path().join(format!("{name}.yaml"));
            std::fs::write(
                &file,
                format!(
                    "set: {name}\nversion: 1\nheld_out: {held}\nprobes:\n  - id: p-{name}\n    \
                     service: http\n    steps:\n      - send: \"GET /a HTTP/1.1\\r\\nHost: \
                     {host}\\r\\n{extra}\\r\\n\"\n      - recv: {{ until: idle }}\n"
                ),
            )
            .unwrap();
            load_set(&file).unwrap()
        };
        let compiled = asked(
            "probed",
            false,
            "{{target.host}}",
            "Connection: close\\r\\n",
        );
        let copy = asked(
            "held-cased",
            true,
            "WWW.EXAMPLE.TEST:80",
            "User-Agent: Wget/1\\r\\nConnection: Close\\r\\n",
        );
        let hosts = ["www.example.test".to_owned()];
        assert!(refuse_repeats(&copy, std::slice::from_ref(&compiled), &hosts).is_err());
        let other = asked(
            "held-other",
            true,
            "{{target.host}}",
            "Connection: keep-alive\\r\\n",
        );
        assert!(refuse_repeats(&other, std::slice::from_ref(&compiled), &hosts).is_ok());
    }

    #[test]
    fn signed_median_is_the_upper_median() {
        assert_eq!(median_i64(&[]), None);
        assert_eq!(median_i64(&[5]), Some(5));
        assert_eq!(median_i64(&[-30, 10, -5]), Some(-5));
        assert_eq!(median_i64(&[4, -2, 8, 1]), Some(4));
        assert_eq!(median_i64(&[i64::MIN, i64::MAX]), Some(i64::MAX));
    }
}
