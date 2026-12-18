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
use crate::corpus::{Probe, ProbeSet, RecvSpec, Step, TransportKind, Until, load_set};
use crate::differ::{DiffOptions, DiffReport, diff};
use crate::error::LabError;
use crate::replica;
use crate::score::{ComponentState, GateConfig, GateVerdict, ScoreReport, score};
use crate::target::TargetDef;

/// Schema of the build report.
pub const BUILD_SCHEMA: &str = "rsh-lab/build@1";

/// Loopback exchanges used to measure the replica's own first-byte floor.
pub const CALIBRATION_EXCHANGES: usize = 32;

/// Calibration exchanges made through the capture rig before each repetition of a replay.
pub const RIG_CALIBRATION_EXCHANGES: u32 = 32;

/// Probe id of the rig calibration exchanges (never part of a corpus: ids are kebab-case
/// without `.`).
pub const CALIBRATION_PROBE: &str = "rsh-lab.calibration";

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
    /// Per-class floors: a timing class whose answers showed at least
    /// `class_floor_min_samples` floor samples pads to its own floor (the median of its samples)
    /// instead of the base floor. Off: one floor for every answer.
    pub class_floors: bool,
    /// Fewest floor samples a class needs for a floor of its own.
    pub class_floor_min_samples: usize,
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
        }
    }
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
    let mut floors: Vec<u64> = Vec::new();
    let mut corrections: Vec<i64> = Vec::new();
    let mut residuals: Vec<i64> = Vec::new();
    let mut by_class: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut class_floors_out: BTreeMap<String, (usize, i64)> = BTreeMap::new();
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
        copts.reps = 1;
        copts.interval_ms = opts.interval_ms;
        copts.probes = selected.clone();
        // One capture per repetition. The floor (overhead the rig sees on top of a padded
        // answer) is measured on the replica's real answers: after each repetition, every
        // answer's first byte seen by the rig minus its target delay, plus the floor then in
        // use, is one sample of the true floor; the next repetition uses the median of all
        // samples so far. A warm-up repetition, captured and discarded, supplies the first
        // samples; it runs on the floor measured through the rig on a fixed reply, which is
        // measured before every repetition and reported.
        let mut dirs = Vec::new();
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
            let f =
                calibrate_with_rig(&rep, &set, &target, env.clone(), &opts.captures_out).await?;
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
        let Some(dir) = dirs.first().cloned() else {
            continue;
        };
        let caps = Captures::load(&dirs)?;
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
            let tier = if p.passed
                && matches!(
                    compiled_tier.as_str(),
                    "exact" | "parametric" | "class" | "policy"
                ) {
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
            floor_mode: if opts.class_floors {
                "per-class".into()
            } else {
                "global".into()
            },
            class_floors_us: class_floors_out,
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
    env: Arc<dyn Env>,
    scratch: &Path,
) -> Result<std::time::Duration, CompileError> {
    let service = set
        .probes
        .iter()
        .find(|p| p.transport == TransportKind::Tcp)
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
    s.push_str(&format!("\nNot measured: {}.\n", r.not_measured.join(", ")));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_median_is_the_upper_median() {
        assert_eq!(median_i64(&[]), None);
        assert_eq!(median_i64(&[5]), Some(5));
        assert_eq!(median_i64(&[-30, 10, -5]), Some(-5));
        assert_eq!(median_i64(&[4, -2, 8, 1]), Some(4));
        assert_eq!(median_i64(&[i64::MIN, i64::MAX]), Some(i64::MAX));
    }
}
