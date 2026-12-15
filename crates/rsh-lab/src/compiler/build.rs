//! `build`: load a compiled bundle with the real loader, serve it with the real runtime behind
//! the real HTTP engine on an ephemeral loopback port, replay the corpus with the capture rig,
//! then run the differ and the gate. HTTP over TCP only: TLS, fingerprints, tool parity,
//! detectors and cross-protocol consistency are reported as not measured.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::Env;
use rsh_profile::{Bundle, LoadOptions};
use serde::{Deserialize, Serialize};

use crate::capture::model::{Condition, ConditionKind};
use crate::capture::view::Captures;
use crate::capture::{CaptureOptions, capture};
use crate::compiler::{
    CompileError, CompileReport, SIDECAR_DIR, Source, candidate_target, first_difference,
    lab_runtime,
};
use crate::corpus::{ProbeSet, load_set};
use crate::differ::{DiffOptions, DiffReport, diff};
use crate::error::LabError;
use crate::replica;
use crate::score::{ComponentState, GateConfig, GateVerdict, ScoreReport, score};

/// Schema of the build report.
pub const BUILD_SCHEMA: &str = "rsh-lab/build@1";

/// Loopback exchanges used to measure the replica's own first-byte floor.
pub const CALIBRATION_EXCHANGES: usize = 32;

/// Gate components `build` cannot measure; waived and listed as not measured.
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
        }
    }
}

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
    pub captures: PathBuf,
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
    /// The replica's measured first-byte floor, subtracted from every sampled latency (µs).
    pub floor_us: u64,
    pub sets: Vec<SetOutcome>,
    pub probes: Vec<ProbeOutcome>,
    /// Probes not replayed (non-TCP transports): not measured.
    pub skipped: Vec<String>,
    pub not_measured: Vec<String>,
    pub answers: u64,
    pub misses: u64,
    pub verdict: GateVerdict,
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

/// Builds `bundle` (a compiled bundle directory) and gates it against `sources`.
pub async fn build(
    bundle_dir: &Path,
    sources: &[Source],
    opts: &BuildOptions,
    env: Arc<dyn Env>,
) -> Result<BuildOutcome, CompileError> {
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
    let runtime = Arc::new(lab_runtime(Arc::new(bundle), persona.clone(), env.clone())?);
    let rep = replica::start(runtime, policy, "rsh-lab", env.clone())
        .await
        .map_err(|e| CompileError::Lab(LabError::Invalid(format!("replica: {e}"))))?;
    let floor = rep
        .calibrate(CALIBRATION_EXCHANGES)
        .await
        .map_err(|e| CompileError::Lab(LabError::Invalid(format!("replica calibration: {e}"))))?;
    let addr = rep.addr();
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
    let mut probes_out = Vec::new();
    let mut skipped = Vec::new();
    let mut diffs = Vec::new();
    let mut scores = Vec::new();
    for s in sources {
        let an = &s.analysis;
        let set = find_set(&opts.corpora, &an.corpus.set)?;
        if set.sha256 != an.corpus.sha256 {
            return Err(CompileError::Invalid(format!(
                "probe set {} has sha256 {}, the analysis was built from {}",
                set.set, set.sha256, an.corpus.sha256
            )));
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
                svc.port = addr.port();
            }
        }
        let mut selected = Vec::new();
        for p in &an.probes {
            let tier = tier_of(&an.corpus.set, &p.probe);
            if tier == "skipped" || p.transport != crate::corpus::TransportKind::Tcp {
                skipped.push(format!("{}/{}", an.corpus.set, p.probe));
            } else {
                selected.push(p.probe.clone());
            }
        }
        if selected.is_empty() {
            continue;
        }
        let mut copts = CaptureOptions::new(Condition {
            kind: ConditionKind::Immediate,
            label: "replica".into(),
            note: Some(format!("rsh-lab build of {}", bundle_dir.display())),
        });
        copts.reps = opts.reps;
        copts.interval_ms = opts.interval_ms;
        copts.probes = selected.clone();
        let dir = capture(&set, &target, &copts, env.clone(), &opts.captures_out).await?;
        let caps = Captures::load(std::slice::from_ref(&dir))?;
        // Byte parity and timing over the replayed probes only: skipped probes are not
        // measured, and their response times must not enter a shared route class.
        let mut replayed = an.clone();
        replayed.probes.retain(|p| selected.contains(&p.probe));
        replayed.fields.retain(|f| selected.contains(&f.probe));
        let d = diff(&replayed, &caps, &opts.diff);
        let sc = score(&d, None, &gate);
        for p in &d.probes {
            if !selected.contains(&p.probe) {
                continue;
            }
            let compiled_tier = tier_of(&an.corpus.set, &p.probe);
            let tier =
                if p.passed && matches!(compiled_tier.as_str(), "exact" | "parametric" | "class") {
                    compiled_tier.clone()
                } else {
                    "failed".to_owned()
                };
            probes_out.push(ProbeOutcome {
                set: an.corpus.set.clone(),
                probe: p.probe.clone(),
                tier,
                compiled: compiled_tier,
                first_difference: (!p.passed).then(|| first_difference(p)),
            });
        }
        sets.push(SetOutcome {
            set: an.corpus.set.clone(),
            captures: dir,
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
        });
        diffs.push(d);
        scores.push(sc);
    }
    let (answers, misses) = rep.counts();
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
    let mut not_measured: Vec<String> = NOT_MEASURED.iter().map(|s| (*s).to_owned()).collect();
    not_measured.push("tls".into());
    Ok(BuildOutcome {
        report: BuildReport {
            schema: BUILD_SCHEMA.into(),
            bundle: bundle_dir.to_path_buf(),
            bundle_digest: digest,
            replica: addr.to_string(),
            floor_us: u64::try_from(floor.as_micros()).unwrap_or(u64::MAX),
            sets,
            probes: probes_out,
            skipped,
            not_measured,
            answers,
            misses,
            verdict,
        },
        diffs,
        scores,
    })
}

/// Markdown rendering of a build report.
pub fn markdown(r: &BuildReport) -> String {
    let mut s = String::from("# Build\n\n");
    s.push_str(&format!(
        "Bundle `{}` (manifest {}), replica {} (floor {} µs): **{:?}**. Runtime answers {}, misses {}.\n\n",
        r.bundle.display(),
        r.bundle_digest.get(..12).unwrap_or("-"),
        r.replica,
        r.floor_us,
        r.verdict,
        r.answers,
        r.misses
    ));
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
    s.push_str(&format!("\nNot measured: {}.\n", r.not_measured.join(", ")));
    s
}
