//! Score and drift jobs: the published bundle served by the real runtime, replayed with the
//! corpus it was compiled with, and compared with a reference's answers ([`compiler::build`],
//! which changes nothing in the bundle here). Response times are not measured.
//!
//! A **score** uses the captures the bundle was compiled from when this checkout still has
//! them, and captures the reference again otherwise. A **drift check** always captures again:
//! the question is what the reference answers today.
//!
//! [`compiler::build`]: crate::compiler::build

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::Env;
use rsh_profile::{CheckState, GateCheck};

use super::JobError;
use super::candidate::analyze_options;
use super::refs::{Lab, Published, Reference, plain_name};
use super::wire::{
    ByteParity, Corpus, CorpusVersion, Finding, Layer, LayerState, MeasureReport, Probe,
    Provenance, SetScore, SetVerdict,
};
use crate::analysis::analyze;
use crate::capture::model::{Condition, ConditionKind};
use crate::capture::store::Capture;
use crate::capture::view::Captures;
use crate::capture::{CaptureOptions, capture};
use crate::compiler::Source;
use crate::compiler::build::{BuildOptions, BuildOutcome, build};
use crate::corpus::{ProbeSet, load_set};
use crate::differ::ProbeDiff;
use crate::score::GateVerdict;

/// Repetitions of a set whose captures say nothing.
const DEFAULT_REPS: u32 = 5;
/// Most repetitions of a set.
const MAX_REPS: u32 = 10;
/// Most probes of a report.
const MAX_PROBES: usize = 500;
/// Most differing probes listed with their differences.
const MAX_FAILED: usize = 100;
/// Most differences listed per probe.
const MAX_FINDINGS: usize = 5;
/// Most characters of one field of a difference.
const MAX_FIELD: usize = 160;

/// A probe set the measurement replays.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Wanted {
    set: String,
    reps: u32,
    held_out: bool,
}

/// What a capture used says about itself.
struct Used {
    capture_id: String,
    image: String,
    image_digest: String,
}

/// The reference's side of a measurement.
struct Evidence {
    sources: Vec<Source>,
    held_out: Vec<PathBuf>,
    used: Vec<Used>,
    /// The captures are the ones the bundle was compiled from.
    recorded: bool,
}

/// What to measure.
pub(super) struct Measure<'a> {
    pub lab: &'a Lab,
    pub published: &'a Published,
    pub reference: &'a Reference,
    /// A drift check: the reference is always captured again.
    pub fresh: bool,
    /// The probe sets the control plane knows.
    pub corpora: &'a [Corpus],
    /// Repetitions, instead of those the bundle's captures used.
    pub reps: Option<u32>,
    /// The job's directory.
    pub dir: &'a Path,
    pub env: Arc<dyn Env>,
}

fn refused(e: impl std::fmt::Display) -> JobError {
    JobError::refused(cut(&e.to_string(), 400))
}

fn busy(e: impl std::fmt::Display) -> JobError {
    JobError::busy(cut(&e.to_string(), 400))
}

fn cut(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The sets the bundle was compiled with, and those held out from the compiler.
fn wanted(measure: &Measure<'_>) -> Result<Vec<Wanted>, JobError> {
    let records = &measure.published.captures;
    let reps = |set: &str, held_out: bool| {
        records
            .iter()
            .rev()
            .find(|c| c.set == set && c.held_out == held_out)
            .map_or(DEFAULT_REPS, |c| c.reps)
    };
    let mut out: Vec<Wanted> = Vec::new();
    for s in measure.lab.sources(measure.published)?.sources {
        if !out.iter().any(|w| w.set == s.set) {
            out.push(Wanted {
                reps: reps(&s.set, false),
                set: s.set,
                held_out: false,
            });
        }
    }
    if out.is_empty() {
        return Err(refused("the bundle does not say what it was compiled from"));
    }
    for c in records.iter().filter(|c| c.held_out) {
        if !out.iter().any(|w| w.set == c.set) {
            out.push(Wanted {
                set: c.set.clone(),
                reps: c.reps,
                held_out: true,
            });
        }
    }
    for w in &mut out {
        if !plain_name(&w.set) {
            return Err(refused("a probe set of the bundle has no plain name"));
        }
        // Two repetitions at least: with one, nothing can be seen to vary.
        w.reps = measure.reps.unwrap_or(w.reps).clamp(2, MAX_REPS);
    }
    Ok(out)
}

fn used(cap: &Capture, reference: &str) -> Option<Used> {
    let m = &cap.manifest;
    if m.target.ref_id != reference {
        return None;
    }
    let running = m.running.as_ref()?;
    running.id.starts_with("sha256:").then(|| Used {
        capture_id: m.capture_id.clone(),
        image: running.name.clone(),
        image_digest: running.id.clone(),
    })
}

/// The captures the bundle was compiled from, if this checkout has all of them.
fn recorded(measure: &Measure<'_>, sets: &[Wanted]) -> Option<Evidence> {
    let root = measure.lab.root();
    let sources_file = measure.lab.sources(measure.published).ok()?;
    let mut sources = Vec::new();
    let mut held_out = Vec::new();
    let mut out = Vec::new();
    let mut add = |dir: &Path| -> Option<()> {
        let cap = Capture::load(dir).ok()?;
        out.push(used(&cap, &measure.reference.name)?);
        Some(())
    };
    for entry in &sources_file.sources {
        let dirs: Vec<PathBuf> = entry.captures.iter().map(|c| root.join(c)).collect();
        for d in &dirs {
            add(d)?;
        }
        sources.push(Source::load(&root.join(&entry.analysis), &dirs).ok()?);
    }
    for w in sets.iter().filter(|w| w.held_out) {
        let mut ids: Vec<&str> = measure
            .published
            .captures
            .iter()
            .filter(|c| c.set == w.set && c.held_out && plain_name(&c.capture_id))
            .map(|c| c.capture_id.as_str())
            .collect();
        let id = ids.pop()?;
        let dir = root.join("lab/out/captures").join(id);
        add(&dir)?;
        held_out.push(dir);
    }
    Some(Evidence {
        sources,
        held_out,
        used: out,
        recorded: true,
    })
}

/// Captures the reference, started for this and taken down after unless it was running.
async fn captured(
    measure: &Measure<'_>,
    sets: &[(Wanted, ProbeSet)],
) -> Result<Evidence, JobError> {
    let reference = measure.reference;
    let opts = analyze_options(reference)?;
    let root = measure.dir.join("captures");
    std::fs::create_dir_all(&root).map_err(busy)?;
    let stack = measure
        .lab
        .up(reference, rsh_base::unix_seconds(measure.env.as_ref()))
        .await?;
    let mut sources = Vec::new();
    let mut held_out = Vec::new();
    let mut out = Vec::new();
    let mut failed = None;
    for (w, set) in sets {
        let mut copts = CaptureOptions::new(Condition {
            kind: ConditionKind::Immediate,
            label: "immediate".into(),
            note: Some("a lab job of the control plane".into()),
        });
        copts.reps = w.reps;
        let dir = match capture(set, &reference.target, &copts, measure.env.clone(), &root).await {
            Ok(dir) => dir,
            Err(e) => {
                failed = Some(busy(format!("capturing {}: {e}", w.set)));
                break;
            }
        };
        let cap = Capture::load(&dir).map_err(busy)?;
        match used(&cap, &reference.target.ref_id) {
            Some(u) => out.push(u),
            None => {
                failed = Some(busy(
                    "what the reference runs could not be confirmed with Docker",
                ));
                break;
            }
        }
        if w.held_out {
            held_out.push(dir);
            continue;
        }
        let dirs = [dir];
        let analysis = analyze(&Captures::load(&dirs).map_err(busy)?, &opts).map_err(busy)?;
        let path = root.join(format!("analysis-{}.json", w.set));
        std::fs::write(&path, serde_json::to_string(&analysis).map_err(busy)?).map_err(busy)?;
        sources.push(Source::load(&path, &dirs).map_err(busy)?);
    }
    stack.down().await;
    match failed {
        Some(e) => Err(e),
        None => Ok(Evidence {
            sources,
            held_out,
            used: out,
            recorded: false,
        }),
    }
}

fn layer_state(state: CheckState) -> LayerState {
    match state {
        CheckState::Passed => LayerState::Passed,
        CheckState::Failed => LayerState::Failed,
        // Over part of its probe set: not a pass, whatever that part showed.
        CheckState::NotMeasured | CheckState::Incomplete => LayerState::NotMeasured,
    }
}

fn ratio(passed: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        passed as f64 / total as f64
    }
}

fn probe(set: &str, p: &ProbeDiff, findings: usize) -> Probe {
    let text = |v: &Option<String>| v.as_deref().map(|s| cut(s, MAX_FIELD));
    Probe {
        probe: cut(&format!("{set}/{}", p.probe), MAX_FIELD),
        route_class: Some(cut(&p.route_class, MAX_FIELD)),
        passed: p.passed,
        findings: p
            .findings
            .iter()
            .take(findings)
            .map(|f| Finding {
                check: f.check.to_string(),
                step: f.step.and_then(|s| u32::try_from(s).ok()),
                run: f.run.as_deref().and_then(|r| r.parse().ok()),
                segment: text(&f.segment),
                field: text(&f.field),
                message: cut(&f.message, MAX_FIELD),
                expected: text(&f.expected),
                actual: text(&f.actual),
            })
            .collect(),
    }
}

/// One set of the report. `counts` is the build's `identical/compared`: a set in which
/// nothing was compared does not pass.
fn set_score(set: &str, counts: &str, verdict: GateVerdict, held_out: bool) -> SetScore {
    let (identical, compared) = counts
        .split_once('/')
        .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)))
        .unwrap_or((0, 0));
    SetScore {
        set: set.to_owned(),
        probes: compared,
        byte_parity: ratio(identical, compared),
        verdict: match verdict {
            GateVerdict::Pass if compared == 0 => SetVerdict::Incomplete,
            GateVerdict::Pass if identical == compared => SetVerdict::Pass,
            GateVerdict::Pass | GateVerdict::Fail => SetVerdict::Fail,
            GateVerdict::Incomplete => SetVerdict::Incomplete,
        },
        held_out,
    }
}

/// The report of a build: its checks as layers, its diffs as probes.
fn report(outcome: &BuildOutcome, provenance: Provenance, detail: String) -> MeasureReport {
    let r = &outcome.report;
    let mut parity = ByteParity::default();
    let mut failed = Vec::new();
    let mut passed = Vec::new();
    for d in &outcome.diffs {
        parity.passed += d.byte_parity.passed as u64;
        parity.failed += d.byte_parity.failed as u64;
        parity.total += d.byte_parity.total as u64;
        for p in &d.probes {
            if p.passed {
                passed.push((d.corpus.set.as_str(), p));
            } else {
                failed.push((d.corpus.set.as_str(), p));
            }
        }
    }
    parity.ratio = ratio(parity.passed, parity.total);
    let all = failed.len() + passed.len();
    let probes: Vec<Probe> = failed
        .into_iter()
        .enumerate()
        .map(|(i, (set, p))| probe(set, p, if i < MAX_FAILED { MAX_FINDINGS } else { 0 }))
        .chain(passed.into_iter().map(|(set, p)| probe(set, p, 0)))
        .take(MAX_PROBES)
        .collect();
    let layers = r
        .checks
        .iter()
        .map(|(check, state, detail)| {
            let value = match check {
                GateCheck::Bytes if *state != CheckState::NotMeasured => Some(parity.ratio),
                _ => None,
            };
            let detail = if *state == CheckState::Incomplete {
                format!("incomplete: {detail}")
            } else {
                detail.clone()
            };
            Layer {
                name: check.to_string(),
                state: layer_state(*state),
                value,
                threshold: None,
                detail: cut(&detail, 400),
            }
        })
        .collect();
    let compiled = r.sets.iter().map(|s| (s, false));
    let sets: Vec<SetScore> = compiled
        .chain(r.held_out.iter().map(|s| (s, true)))
        .map(|(s, held_out)| set_score(&s.set, &s.byte_parity, s.verdict, held_out))
        .collect();
    let weight: u64 = r.sets.iter().map(|s| s.probes as u64).sum();
    // No score when nothing was compared: there is nothing it would be a score of.
    let measured = weight > 0 && parity.total > 0;
    let score = (measured && outcome.scores.len() == r.sets.len()).then(|| {
        let sum: f64 = outcome
            .scores
            .iter()
            .zip(&r.sets)
            .map(|(score, set)| score.score * set.probes as f64)
            .sum();
        (sum / weight as f64 * 10.0).round() / 10.0
    });
    MeasureReport {
        provenance,
        score,
        layers,
        sets,
        byte_parity: parity,
        omitted: all.saturating_sub(probes.len()) as u64,
        probes,
        detail: Some(cut(&detail, 450)),
    }
}

/// Measures the published bundle against the reference.
pub(super) async fn measure(m: Measure<'_>) -> Result<MeasureReport, JobError> {
    let mut sets = Vec::new();
    for w in wanted(&m)? {
        let set = load_set(&m.lab.root().join("lab/corpus").join(&w.set))
            .map_err(|e| refused(format!("probe set {}: {e}", w.set)))?;
        sets.push((w, set));
    }
    let evidence = match (!m.fresh)
        .then(|| {
            let wanted: Vec<Wanted> = sets.iter().map(|(w, _)| w.clone()).collect();
            recorded(&m, &wanted)
        })
        .flatten()
    {
        Some(e) => e,
        None => captured(&m, &sets).await?,
    };
    let dirs: Vec<PathBuf> = sets
        .iter()
        .map(|(w, _)| m.lab.root().join("lab/corpus").join(&w.set))
        .collect();
    let mut options = BuildOptions::new(dirs, m.dir.join("replica"));
    options.reps = m.reps.unwrap_or(DEFAULT_REPS).clamp(1, MAX_REPS);
    options.timing = false;
    options.record = false;
    options.held_out = evidence.held_out.clone();
    let outcome = build(
        &m.published.bundle,
        &evidence.sources,
        &options,
        m.env.clone(),
    )
    .await
    .map_err(refused)?;

    let mut versions = BTreeMap::new();
    let mut notes = vec![if evidence.recorded {
        "compared with the captures the bundle was compiled from".to_owned()
    } else {
        "compared with fresh captures of the reference".to_owned()
    }];
    notes.push("response times are not measured".to_owned());
    for (w, set) in &sets {
        versions.insert(set.set.clone(), (set.version, set.sha256.clone()));
        let known = m.corpora.iter().find(|c| c.set == w.set);
        if known.is_some_and(|c| {
            c.version != set.version || c.sha256.as_ref().is_some_and(|s| *s != set.sha256)
        }) {
            notes.push(format!("the control plane knows another {}", w.set));
        }
    }
    let first = evidence
        .used
        .first()
        .ok_or_else(|| refused("nothing was captured"))?;
    if evidence
        .used
        .iter()
        .any(|u| u.image_digest != first.image_digest)
    {
        return Err(refused(
            "the captures were not all taken from the same image",
        ));
    }
    let provenance = Provenance {
        reference: m.reference.name.clone(),
        image: first.image.clone(),
        image_digest: first.image_digest.clone(),
        capture_ids: evidence.used.iter().map(|u| u.capture_id.clone()).collect(),
        corpora: versions
            .into_iter()
            .map(|(set, (version, sha256))| CorpusVersion {
                set,
                version,
                sha256: Some(sha256),
            })
            .collect(),
    };
    Ok(report(&outcome, provenance, notes.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_check_is_not_a_pass() {
        assert_eq!(layer_state(CheckState::Incomplete), LayerState::NotMeasured);
        assert_eq!(
            layer_state(CheckState::NotMeasured),
            LayerState::NotMeasured
        );
        assert_eq!(layer_state(CheckState::Failed), LayerState::Failed);
        assert_eq!(ratio(0, 0), 0.0);
        assert_eq!(ratio(3, 4), 0.75);
    }

    /// A set says how many probes were compared, and passes only if all of them were
    /// identical.
    #[test]
    fn a_set_is_what_was_compared() {
        let of = |counts, verdict| {
            let s = set_score("http-core", counts, verdict, true);
            assert!(s.held_out);
            (s.probes, s.byte_parity, s.verdict)
        };
        assert_eq!(of("4/4", GateVerdict::Pass), (4, 1.0, SetVerdict::Pass));
        assert_eq!(of("3/4", GateVerdict::Pass), (4, 0.75, SetVerdict::Fail));
        assert_eq!(
            of("0/0", GateVerdict::Pass),
            (0, 0.0, SetVerdict::Incomplete)
        );
        assert_eq!(of("junk", GateVerdict::Fail), (0, 0.0, SetVerdict::Fail));
    }
}
